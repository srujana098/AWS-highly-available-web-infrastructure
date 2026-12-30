"""Offline original Prowler regression of three S3 checks on verified apply evidence.

No new AWS/Terraform calls, no image pull or network, no credentials in Docker.
This is a replay of archived post-apply metadata, not a new live scan.
"""
import copy
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import os
import importlib.util

spec=importlib.util.spec_from_file_location("workload",Path(__file__).with_name("stage6-s3-workload-remediation.py"))
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
r,b,m,require=w.r,w.b,w.m,w.require
p=m.draft.projection
IDS=("s3_bucket_kms_encryption","s3_bucket_secure_transport_policy","s3_bucket_server_access_logging_enabled")
CHECKS={k:p.CHECKS[k] for k in IDS}

def expected(selected):
    st,al=("arn:aws:s3:::"+selected[k] for k in ("state","logs"))
    return {
        IDS[0]:{st:"PASS",al:"FAIL"},
        IDS[1]:{st:"PASS",al:"FAIL"},
        IDS[2]:{st:"PASS",al:"PASS"},
    }

def replay_fields(project,selected,key,sink,bootstrap,workload):
    """Only replace encryption/logging fields with exact archived live values."""
    bs=copy.deepcopy(project["s3"])
    by={x["name"]:x for x in bs}
    require(len(bs)==2 and set(by)=={selected["state"],selected["logs"]},"Retest bucket inventory differs")
    st,al=by[selected["state"]],by[selected["logs"]]
    enc=r.archived(bootstrap,"state-encryption")["ServerSideEncryptionConfiguration"]["Rules"]
    enc2=r.archived(workload,"state-default-encryption")["ServerSideEncryptionConfiguration"]["Rules"]
    want={"SSEAlgorithm":"aws:kms","KMSMasterKeyID":key}
    require(len(enc)==len(enc2)==1 and enc[0]["ApplyServerSideEncryptionByDefault"]==enc2[0]["ApplyServerSideEncryptionByDefault"]==want,
            "State KMS proof differs")
    st["encryption"]="aws:kms"
    for target,folder,label,prefix in ((st,bootstrap,"state-logging","state/"),(al,workload,"alb-logging-after","alb-logs/")):
        lg=r.archived(folder,label)["LoggingEnabled"]
        require(lg["TargetBucket"]==sink and lg["TargetPrefix"]==prefix and not lg.get("TargetGrants"),"Logging proof differs")
        target["logging"]=True
    # ALB SSE-S3 and both exact TLS policies remain from the original live scan;
    # verified unchanged against the saved refreshed post-apply plan below.
    require(al["encryption"]=="AES256","ALB encryption differs")
    return bs

def verify_final_evidence(folder,baseline,selected,key,sink):
    hashes=m.native.complete_manifest(folder)
    j=json.loads((folder/"results.json").read_text())
    require(all(j.get(k) is True for k in ("backend_reconfigured","apply_attempted","apply_succeeded","state_kms_verified",
                "old_state_version_preserved","live_logging_verified","final_noop","unchanged_workload"))
            and j.get("formal_acceptance") is False and j.get("restore_only") is False,"No completed workload remediation")
    require("workload-logging.tfplan" in hashes and "apply.stdout" in hashes
            and "Apply complete! Resources: 1 added, 0 changed, 0 destroyed." in (folder/"apply.stdout").read_text(),
            "Exact apply not confirmed")
    st,al=selected["state"],selected["logs"]
    plan=r.archived(folder,"show");final=r.archived(folder,"final-show")
    w.verify_plan(plan,baseline,al,sink);w.verify_final(final,plan,al,sink)
    w.backend_guard(json.loads((folder/"backend-before.json").read_text()),json.loads((folder/"backend-after.json").read_text()),st,key)
    w.verify_state(json.loads((folder/"state-before.stdout").read_text()),json.loads((folder/"state-after.stdout").read_text()),baseline,al,sink)
    h,latest=r.archived(folder,"state-head-before"),r.archived(folder,"state-head-after")
    w.head_migration(h,latest,key);r.compare_head(h,r.archived(folder,"state-old-version"))
    require(r.archived(folder,"identity")["Account"]==selected["account"],"Workload account differs")
    return hashes

RUNNER=r"""
import copy,hashlib,importlib,importlib.util,json,sys,types
from pathlib import Path
p=json.load(sys.stdin)
prefix="prowler.providers.aws.services.s3."
def source(name,h):
    spec=importlib.util.find_spec(name)
    assert spec and spec.origin
    raw=Path(spec.origin).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==h
source(prefix+"s3_service",p["service_sha"])
source("prowler.lib.check.models",p["models_sha"])
for k,(_,h) in p["checks"].items(): source(prefix+k+"."+k,h)
from prowler.providers.aws.services.s3.s3_service import Bucket
clients={}
for client in ("s3_client","s3control_client"):
    name=prefix+client
    assert name not in sys.modules
    module=types.ModuleType(name)
    obj=types.SimpleNamespace(audit_config={},region="us-east-1",audited_account=p["account"])
    setattr(module,client,obj);sys.modules[name]=module;clients[client]=obj
def check(k,bs):
    clients["s3_client"].buckets={x["arn"]:Bucket(**x) for x in bs}
    clients["s3control_client"].account_public_access_block=None
    impl=importlib.import_module(prefix+k+"."+k)
    rows=getattr(impl,k)().execute()
    assert len(rows)==2 and {r.resource_arn for r in rows}=={x["arn"] for x in bs}
    assert all(r.check_metadata.CheckID==k and r.region=="us-east-1" and not r.muted and r.status in ("PASS","FAIL") for r in rows)
    return {r.resource_arn:r.status for r in rows}
actual={k:check(k,p["buckets"]) for k in p["checks"]}
negative={}
for k in p["checks"]:
    bs=copy.deepcopy(p["buckets"])
    for x in bs:
        if k=="s3_bucket_kms_encryption":x["encryption"]="AES256"
        elif k=="s3_bucket_secure_transport_policy":x["policy"]={}
        elif k=="s3_bucket_server_access_logging_enabled":x["logging"]=False
    found=check(k,bs)
    assert set(found.values())=={"FAIL"}
    negative[k]=len(found)
print(json.dumps(dict(actual=actual,negative_counts=negative,source_files_matched=5)))
"""

def result_guard(result,selected):
    require(set(result)=={"actual","negative_counts","source_files_matched"} and result["source_files_matched"]==5
            and result["negative_counts"]=={k:2 for k in IDS},"Retest provenance differs")
    want=expected(selected)
    require(set(result["actual"])==set(want),"Unexpected check IDs")
    for k,rows in result["actual"].items():
        require(set(rows)==set(want[k]) and set(rows.values())<={"PASS","FAIL"},"Unexpected bucket result")
    return result["actual"]==want

def main():
    require(len(sys.argv)==12,"Expected original ten evidence folders plus successful workload remediation folder")
    root=Path.home()/".local/share/project1-security"
    s=m.native.preflight(sys.argv[1:5],root)
    project,rep,scan=m.draft.load_evidence(s,Path(sys.argv[5]),root)
    selected=m.draft.classify(s,project,rep)
    ds=m.ready.check_saved_draft(Path(sys.argv[6]),root,selected,scan)
    m.readiness_report(Path(sys.argv[7]),root,ds)
    dr=m.scope.checked_folder(Path(sys.argv[3]),root,"final-drift-")
    old=m.scope.digest_entry(dr,"bootstrap-before.tfstate","state-checksums.txt")
    raw,inputs,key,_,_=b.key_evidence(Path(sys.argv[8]),root,old,selected)
    bootstrap=m.scope.checked_folder(Path(sys.argv[9]),root,"stage6-s3-bootstrap-remediation-")
    recovery=m.scope.checked_folder(Path(sys.argv[10]),root,"stage6-s3-bootstrap-recovery-")
    workload=m.scope.checked_folder(Path(sys.argv[11]),root,"stage6-s3-workload-remediation-")
    _,bj=r.completed_apply(bootstrap);m.native.complete_manifest(recovery)
    rr=json.loads((recovery/"results.json").read_text());wj=json.loads((workload/"results.json").read_text())
    require(rr.get("source_folder")==bootstrap.name and rr.get("source_manifest_sha256")==m.sha((bootstrap/"checksums.txt").read_bytes())
            and rr.get("apply_verified") is True and rr.get("live_verified") is True
            and rr.get("actual_state_object_migrated") is False and rr.get("formal_acceptance") is False
            and wj.get("source_recovery")==recovery.name and wj.get("source_recovery_manifest_sha256")==m.sha((recovery/"checksums.txt").read_bytes()),
            "Evidence chain differs")
    a,st,al=(selected[k] for k in ("account","state","logs"));sink=b.sink_name(st)
    require((bootstrap/"bootstrap-before.tfstate").read_bytes()==raw and bj["key_evidence_folder"]==Path(sys.argv[8]).name,"Key/boot chain differs")
    inputs.update(project1_alb_log_bucket_name=al,project1_s3_audit_retention_days=b.DAYS)
    b.verify_plan(r.archived(bootstrap,"show"),b.state_rows(json.loads(raw)),inputs,key,sink)
    newraw=(bootstrap/"bootstrap-after.tfstate").read_bytes()
    require(rr["bootstrap_state_sha256"]==m.sha(newraw),"Bootstrap state differs")
    b.expected_controls(b.state_rows(json.loads(newraw)),a,st,al,sink,key)
    oldhead=r.verify_archived_live(bootstrap,a,st,al,sink,key,inputs[m.VAR])
    r.compare_head(oldhead,r.archived(recovery,"state-head-after"));r.compare_head(oldhead,r.archived(workload,"state-head-before"))
    require(not b.decode_aws_json((recovery/"sink-logging.stdout").read_bytes(),"s3api","get-bucket-logging").get("LoggingEnabled"),"Unexpected sink logging")
    require(r.archived(workload,"identity")["Arn"]==inputs[m.VAR],"Workload owner differs")
    tagapply=m.scope.checked_folder(Path(sys.argv[2]),root,"stage6-ecs-cost-tag-apply-")
    baseline=json.loads((tagapply/"final-show.stdout").read_text())
    verify_final_evidence(workload,baseline,selected,key,sink)
    vals=w.managed(r.archived(workload,"final-show"))
    original={x["name"]:x for x in project["s3"]}
    encryption=[v["after"] for k,v in vals.items() if k.startswith("aws_s3_bucket_server_side_encryption_configuration.") and v["after"].get("bucket")==al]
    require(len(encryption)==1,"Exact ALB encryption configuration not found")
    require(m.native.policy_equal(vals["aws_s3_bucket_policy.access_logs"]["after"]["policy"],original[al]["policy"])
            and m.native.policy_equal(b.state_rows(json.loads(newraw))["aws_s3_bucket_policy.tls"]["policy"],original[st]["policy"])
            and encryption[0]["rule"][0]["apply_server_side_encryption_by_default"][0]["sse_algorithm"]=="AES256",
            "Original policies / ALB encryption not preserved")
    buckets=replay_fields(project,selected,key,sink,bootstrap,workload)
    docker=shutil.which("docker");require(docker is not None,"Local Docker unavailable")
    pin=subprocess.run([docker,"image","inspect",p.PIN,"--format","{{json .RepoDigests}}"],capture_output=True,timeout=30)
    require(pin.returncode==0 and any(v in (p.PIN,"docker.io/"+p.PIN) for v in json.loads(pin.stdout)),"Pinned cached image unavailable")
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage6-s3-targeted-retest-",dir=root))
    print("Post-apply evidence verified. Three S3 checks across two buckets; no new AWS calls.",flush=True)
    print("Private evidence directory:",out,flush=True)
    payload=dict(buckets=buckets,account=a,checks=CHECKS,service_sha=p.SERVICE_SHA["s3"],models_sha=p.batch.ecs.MODELS_SHA)
    name="project1-s3-targeted-retest-"+secrets.token_hex(8)
    try:
        proc=subprocess.run([docker,"run","--rm","-i","--pull=never","--network=none","--cap-drop=ALL",
            "--security-opt=no-new-privileges","--name",name,"--entrypoint","/home/prowler/.venv/bin/python",p.PIN,"-E","-c",RUNNER],
            input=json.dumps(payload).encode(),capture_output=True,timeout=180)
        (out/"scanner-stderr.txt").write_bytes(proc.stderr)
        (out/"scanner-stdout.txt").write_bytes(proc.stdout)
        require(proc.returncode==0,"Pinned scanner execution failed")
        result=json.loads(proc.stdout.decode().strip().splitlines()[-1])
        matched=result_guard(result,selected)
        (out/"results.json").write_text(json.dumps(dict(result,expected_match=matched,mode="archived_post_apply_replay",
            source_scan_sha256=scan,workload_manifest_sha256=m.sha((workload/"checksums.txt").read_bytes()),
            bootstrap_manifest_sha256=m.sha((bootstrap/"checksums.txt").read_bytes()),aws_reads=0,aws_mutations=False,
            delivery_verified=False,formal_acceptance=False),indent=2)+"\n")
        for k,rows in result["actual"].items():
            print(k,": state",rows["arn:aws:s3:::"+st],"| ALB logs",rows["arn:aws:s3:::"+al])
        require(matched,"Actual findings differ; preserve report for review")
        print("Three prior finding outcomes resolved in replay; two ALB compatibility failures remain visible, NOT waived.")
        print("Targeted scanner replay completed. No fresh live scan or log-delivery proof; no formal acceptance.")
    finally:
        subprocess.run([docker,"rm","-f",name],capture_output=True,timeout=30)
        (out/"checksums.txt").write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+f.name+"\n" for f in sorted(out.iterdir()) if f.is_file() and f.name!="checksums.txt"))

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as e:
        print("STOP:",str(e) if type(e) is ValueError else type(e).__name__,"; no new AWS calls. Preserve private evidence.",file=sys.stderr)
        sys.exit(1)
