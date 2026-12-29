"""Recover post-apply S3 verification only. Never apply or mutate AWS."""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location("bootstrap",Path(__file__).with_name("stage6-s3-bootstrap-remediation.py"))
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
m=b.m
require=b.require

def completed_apply(folder):
    hashes=m.native.complete_manifest(folder)
    j=json.loads((folder/"results.json").read_text())
    for k in ("apply_attempted","apply_succeeded"):
        require(j.get(k) is True, "Apply not confirmed; stop for manual recovery")
    for k in ("live_verified","actual_state_object_migrated","formal_acceptance"):
        require(j.get(k) is False, "Unexpected journal stage")
    require(j.get("retention_days")==b.DAYS,"Retention differs")
    require("bootstrap-after.tfstate" in hashes and "apply.stdout" in hashes
            and re.search(r"Apply complete! Resources: 8 added, 1 changed, 0 destroyed\.",(folder/"apply.stdout").read_text()),
            "Exact completed Terraform apply not recorded")
    # Only recover the precise expected empty successful sink logging response.
    require("sink-logging.stdout" in hashes and "sink-logging.stderr" in hashes and
            not (folder/"sink-logging.stdout").read_bytes().strip() and
            not (folder/"sink-logging.stderr").read_bytes().strip() and
            "state-head-after.stdout" not in hashes,
            "Not the expected empty sink-logging response; preserve archive")
    return hashes,j

def archived(folder,label):
    f=folder/(label+".stdout")
    require(f.is_file() and (folder/(label+".stderr")).is_file(),"Missing archived response: "+label)
    return json.loads(f.read_bytes())

def verify_archived_live(folder, account, bucket, alb, sink, key, owner):
    ident=archived(folder,"identity")
    require(ident["Account"]==account and ident["Arn"]==owner,"Archived identity differs")
    enc=archived(folder,"state-encryption")["ServerSideEncryptionConfiguration"]["Rules"]
    require(len(enc)==1 and enc[0]["BucketKeyEnabled"] is True and
            enc[0]["ApplyServerSideEncryptionByDefault"]=={"SSEAlgorithm":"aws:kms","KMSMasterKeyID":key},"State default encryption differs")
    logging=archived(folder,"state-logging")["LoggingEnabled"]
    require(logging["TargetBucket"]==sink and logging["TargetPrefix"]=="state/" and not logging.get("TargetGrants"),"State logging differs")
    sink_enc=archived(folder,"sink-encryption")["ServerSideEncryptionConfiguration"]["Rules"]
    require(len(sink_enc)==1 and sink_enc[0]["ApplyServerSideEncryptionByDefault"]=={"SSEAlgorithm":"AES256"},"Sink encryption differs")
    require(m.native.policy_equal(archived(folder,"sink-policy")["Policy"],b.sink_policy(account,bucket,alb,sink)),"Sink policy differs")
    block=archived(folder,"sink-public-block")["PublicAccessBlockConfiguration"]
    require(set(block)=={"BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets"} and
            all(v is True for v in block.values()),"Sink block differs")
    return archived(folder,"state-head-before")

def compare_head(before,after):
    require(before["ServerSideEncryption"]=="AES256" and before.get("VersionId") not in (None,"","null")
            and all(after.get(k)==before.get(k) for k in ("VersionId","ETag","ContentLength","ServerSideEncryption")), "Workload state object changed")

def main():
    require(len(sys.argv)==10,"Expected eight prior evidence directories plus attempted bootstrap remediation")
    root=Path.home()/".local/share/project1-security"
    folder=m.scope.checked_folder(Path(sys.argv[9]),root,"stage6-s3-bootstrap-remediation-")
    hashes,j=completed_apply(folder)
    s=m.native.preflight(sys.argv[1:5],root)
    p,r,scan_sha=m.draft.load_evidence(s,Path(sys.argv[5]),root)
    selected=m.draft.classify(s,p,r)
    ds=m.ready.check_saved_draft(Path(sys.argv[6]),root,selected,scan_sha)
    m.readiness_report(Path(sys.argv[7]),root,ds)
    drift=m.scope.checked_folder(Path(sys.argv[3]),root,"final-drift-")
    original=m.scope.digest_entry(drift,"bootstrap-before.tfstate","state-checksums.txt")
    raw,inputs,key,kj,old_plan=b.key_evidence(Path(sys.argv[8]),root,original,selected)
    require(j["key_evidence_folder"]==Path(sys.argv[8]).name and (folder/"bootstrap-before.tfstate").read_bytes()==raw,
            "Bootstrap apply pre-state or key evidence differs")
    account,bucket,alb=selected["account"],selected["state"],selected["logs"]
    sink=b.sink_name(bucket)
    inputs.update(project1_alb_log_bucket_name=alb,project1_s3_audit_retention_days=b.DAYS)
    require(json.loads((folder/"approved-inputs.tfvars.json").read_text())==inputs,"Approved inputs differ")
    old=json.loads(raw); newraw=(folder/"bootstrap-after.tfstate").read_bytes();new=json.loads(newraw)
    b.verify_plan(archived(folder,"show"),b.state_rows(old),inputs,key,sink)
    require(old["lineage"]==new["lineage"] and new["serial"]>old["serial"],"Bootstrap lineage or serial differs")
    vals=b.state_rows(new); oldvals=b.state_rows(old)
    require(set(vals)==set(oldvals)|b.NEW and all(all(vals[addr].get(f)==v[f] for f in ("id","arn") if f in v)
            for addr,v in oldvals.items()),"Post-apply state inventory or existing identity differs")
    b.expected_controls(vals,account,bucket,alb,sink,key)
    repo=Path(__file__).resolve().parents[2];boot=repo/"automation/terraform/bootstrap"
    state=boot/"terraform.tfstate";backend=repo/"automation/terraform/workload/.terraform/terraform.tfstate"
    require(all(x.is_file() and not x.is_symlink() for x in (state,backend)) and state.read_bytes()==newraw,"Current local state differs from completed apply")
    backend_raw=backend.read_bytes()
    m.scope.backend_identity(json.loads(backend_raw),bucket)
    require(m.sha(backend_raw)==json.loads((old_plan/"results.json").read_text())["workload_backend_sha256"],"Workload backend differs")
    b.source_guard(boot);b.local_backend_guard(boot)
    before=verify_archived_live(folder,account,bucket,alb,sink,key,inputs[m.VAR])
    print("Existing Terraform apply confirmed: 8 added, 1 changed, 0 destroyed; all saved checksums, plan and 17 managed resources verified.")
    print("Archived live encryption, logging, policy and public access blocks verified. Empty sink logging response isolated.")
    print("Only 3 read-only AWS calls now: exact identity, sink logging and workload state HEAD. No apply, no state contents, no Project 2.")
    require(input("Type VERIFY-PROJECT1-S3 to approve: ").strip()=="VERIFY-PROJECT1-S3","Owner declined read-only verification")
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage6-s3-bootstrap-recovery-",dir=root))
    print("Private evidence directory:",out,flush=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","AWS_ENDPOINT_URL","CHECKPOINT_"))}
    env.update(AWS_REGION=m.REGION,AWS_DEFAULT_REGION=m.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
    calls=0
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1
        q=subprocess.run(["aws",service,op,*args,"--region",m.REGION,"--output","json","--no-cli-pager","--no-paginate",
                          "--cli-connect-timeout","10","--cli-read-timeout","20"],env=env,capture_output=True,timeout=60)
        (out/(label+".stdout")).write_bytes(q.stdout);(out/(label+".stderr")).write_bytes(q.stderr)
        require(q.returncode==0,label+" failed; no mutation")
        return b.decode_aws_json(q.stdout,service,op)
    result={"source_folder":folder.name,"source_manifest_sha256":m.sha((folder/"checksums.txt").read_bytes()),
            "bootstrap_state_sha256":m.sha(newraw),"workload_backend_sha256":m.sha(backend_raw),
            "apply_verified":True,"live_verified":False,"actual_state_object_migrated":False,
            "formal_acceptance":False,"aws_mutations":False}
    try:
        i=aws("identity","sts","get-caller-identity")
        require(i["Account"]==account and i["Arn"]==inputs[m.VAR],"Current identity differs")
        lg=aws("sink-logging","s3api","get-bucket-logging","--bucket",sink,"--expected-bucket-owner",account)
        require(not lg.get("LoggingEnabled"),"Audit sink must not log itself")
        h=aws("state-head-after","s3api","head-object","--bucket",bucket,"--key",m.ready.STATE_PATH,"--expected-bucket-owner",account)
        compare_head(before,h)
        require(state.read_bytes()==newraw and backend.read_bytes()==backend_raw and m.native.complete_manifest(folder)==hashes,
                "State, backend or source evidence changed")
        result["live_verified"]=True
        print("BOOTSTRAP S3 REMEDIATION VERIFIED. Previous apply succeeded; parser failure resolved without re-apply.")
        print("State bucket default SSE-KMS, state logging and separate private audit sink verified; existing workload state version remains SSE-S3.")
        print("Next: explicit workload backend KMS and ALB access-bucket logging. No actual delivery proof or formal acceptance yet.")
    finally:
        result.update(aws_reads=calls,observed_at_utc=datetime.now(timezone.utc).isoformat())
        (out/"results.json").write_text(json.dumps(result,indent=2)+"\n")
        (out/"checksums.txt").write_text("".join(m.sha(f.read_bytes())+"  "+f.name+"\n" for f in sorted(out.iterdir()) if f.is_file() and f.name!="checksums.txt"))
if __name__=="__main__":
    try: main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print("STOP:",str(e) if type(e) is ValueError else type(e).__name__,"; no re-apply; retain private evidence.",file=sys.stderr)
        sys.exit(1)
