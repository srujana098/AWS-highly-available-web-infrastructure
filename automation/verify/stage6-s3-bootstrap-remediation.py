"""Apply exact Project 1 bootstrap encryption + separate logging sink.
No workload apply or real remote state-object read/write in this step.
The later workload logging apply uses the exact new backend KMS ARN.
"""
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("keyapply", Path(__file__).with_name("stage6-s3-state-key-apply.py"))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
m = a.m
require = m.require
ENC = "aws_s3_bucket_server_side_encryption_configuration.state"
SINK = "project1_s3_audit"
NEW = {x+"."+SINK for x in ("aws_s3_bucket", "aws_s3_bucket_public_access_block",
       "aws_s3_bucket_ownership_controls", "aws_s3_bucket_versioning",
       "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_policy",
       "aws_s3_bucket_lifecycle_configuration")} | {"aws_s3_bucket_logging.state"}
SOURCE = {**m.SOURCE, "main.tf": "4fd72982f09276c0bee06a0789a7ac4d9fdc628e",
          "project1-s3-audit.tf": "74113dfd5ff7ac1fa0942ea2cfe60adf9c7c4e06"}
DAYS = 30

def source_guard(boot):
    actual = {p.name for p in boot.iterdir() if p.name.endswith((".tf", ".tf.json")) or p.name == ".terraform.lock.hcl"}
    require(actual == set(SOURCE), "Unexpected bootstrap source/override")
    for n, h in SOURCE.items():
        p = boot / n
        require(p.is_file() and not p.is_symlink() and m.blob_sha(p.read_bytes()) == h, "Bootstrap source differs")

def local_backend_guard(boot):
    meta=boot/".terraform/terraform.tfstate"
    if meta.exists():
        require(meta.is_file() and not meta.is_symlink(), "Unexpected bootstrap backend metadata file")
        b=json.loads(meta.read_text()).get("backend") or {}
        require(b.get("type") in (None,"local") and not (b.get("config") or {}).get("path")
                and not (b.get("config") or {}).get("workspace_dir"), "Unexpected bootstrap backend metadata")

def sink_name(bucket):
    return "project1-s3-access-audit-" + hashlib.sha256(bucket.encode()).hexdigest()[:16]

def sink_policy(account, state, alb, sink):
    arn = "arn:aws:s3:::" + sink
    rows = [{"Effect":"Allow", "Principal":{"Service":"logging.s3.amazonaws.com"}, "Action":"s3:PutObject",
             "Resource":arn+"/"+prefix+"*", "Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:s3:::"+b},
                 "StringEquals":{"aws:SourceAccount":account}}} for b,prefix in ((state,"state/"),(alb,"alb-logs/"))]
    rows.append({"Effect":"Deny", "Principal":"*", "Action":"s3:*", "Resource":[arn,arn+"/*"],
                 "Condition":{"Bool":{"aws:SecureTransport":"false","aws:PrincipalIsAWSService":"false"}}})
    return {"Version":"2012-10-17","Statement":rows}

def state_rows(state):
    result = {}
    for row in state["resources"]:
        if row["mode"] != "managed":
            continue
        require(not row.get("module") and len(row["instances"]) == 1, "Unexpected state scope")
        inst = row["instances"][0]
        require(not inst.get("deposed") and not inst.get("status"), "Unexpected tainted/deposed instance")
        addr = row["type"]+"."+row["name"] + ("["+str(inst["index_key"])+"]" if "index_key" in inst else "")
        require(addr not in result, "Duplicate resource")
        result[addr] = inst["attributes"]
    return result

def decode_aws_json(raw, service, operation):
    # AWS CLI can emit zero bytes for an S3 bucket with logging disabled.
    # This is allowed ONLY after a successful get-bucket-logging call.
    if service == "s3api" and operation == "get-bucket-logging" and not raw.strip():
        return {}
    value = json.loads(raw)
    require(isinstance(value, dict), "Unexpected AWS response shape")
    return value

def check_encryption(v, bucket, key=None):
    require(v["bucket"] == bucket and len(v["rule"]) == 1, "Encryption bucket or rule differs")
    rule = v["rule"][0]
    x = rule["apply_server_side_encryption_by_default"]
    require(len(x) == 1 and x[0]["sse_algorithm"] == ("aws:kms" if key else "AES256")
            and (x[0].get("kms_master_key_id") == key if key else not x[0].get("kms_master_key_id"))
            and (rule.get("bucket_key_enabled") is True if key else rule.get("bucket_key_enabled") in (False,None)), "Encryption settings differ")

def expected_controls(vals, account, state, alb, sink, key):
    check_encryption(vals[ENC], state, key)
    def v(t): return vals[t + "." + SINK]
    b = v("aws_s3_bucket")
    require(b["bucket"] == sink and b["force_destroy"] is False
            and b["tags_all"] == {"Project":m.PROJECT, "ManagedBy":"Terraform"}, "Audit bucket differs")
    for t in ("aws_s3_bucket_public_access_block","aws_s3_bucket_ownership_controls","aws_s3_bucket_versioning",
              "aws_s3_bucket_server_side_encryption_configuration","aws_s3_bucket_policy",
              "aws_s3_bucket_lifecycle_configuration"):
        require(v(t)["bucket"] == sink, "Audit control bucket differs")
    block = v("aws_s3_bucket_public_access_block")
    require(all(block[x] is True for x in ("block_public_acls","ignore_public_acls","block_public_policy","restrict_public_buckets")), "Audit bucket public block differs")
    require(v("aws_s3_bucket_ownership_controls")["rule"] == [{"object_ownership":"BucketOwnerEnforced"}], "Audit ownership differs")
    ver = v("aws_s3_bucket_versioning")["versioning_configuration"]
    require(len(ver)==1 and ver[0]["status"]=="Enabled", "Audit versioning differs")
    check_encryption(v("aws_s3_bucket_server_side_encryption_configuration"), sink)
    require(m.native.policy_equal(v("aws_s3_bucket_policy")["policy"], sink_policy(account,state,alb,sink)), "Audit policy differs")
    rules = v("aws_s3_bucket_lifecycle_configuration")["rule"]
    require(len(rules)==1 and rules[0]["id"]=="expire-audit-logs" and rules[0]["status"]=="Enabled"
            and len(rules[0]["expiration"])==len(rules[0]["noncurrent_version_expiration"])==1
            and rules[0]["expiration"][0]["days"]==DAYS
            and rules[0]["noncurrent_version_expiration"][0]["noncurrent_days"]==DAYS
            and rules[0]["abort_incomplete_multipart_upload"]==[{"days_after_initiation":7}]
            and not rules[0].get("transition") and not rules[0].get("noncurrent_version_transition"), "Audit retention differs")
    log = vals["aws_s3_bucket_logging.state"]
    require(log["bucket"]==state and log["target_bucket"]==sink and log["target_prefix"]=="state/"
            and not log.get("target_grant"), "State logging scope differs")

def verify_plan(plan, old, inputs, key, sink):
    require(plan.get("applyable") is True and plan.get("complete") is True and not plan.get("errored")
            and not plan.get("deferred_changes") and not plan.get("resource_drift"), "Incomplete plan or observed drift")
    require(set(plan["variables"])==set(inputs) and all(plan["variables"][k]["value"]==v for k,v in inputs.items()), "Plan inputs differ")
    rows = [r for r in plan["resource_changes"] if r["mode"]=="managed"]
    by = {r["address"]:r["change"] for r in rows}
    require(len(rows)==len(by)==17 and len(old)==9 and set(by)==set(old)|NEW,"Unexpected managed plan scope")
    for addr in old:
        c=by[addr]
        require(c["actions"]==(["update"] if addr==ENC else ["no-op"]) and not c.get("replace_paths")
                and not c.get("importing") and isinstance(c["before"],dict)
                and all(c["before"].get(f)==old[addr][f] for f in ("id","arn") if f in old[addr]), "Unexpected existing change")
        if addr==ENC:
            check_encryption(c["before"],inputs["state_bucket_name"])
            require({k for k in c["before"].keys()|c["after"].keys() if c["before"].get(k)!=c["after"].get(k)} <= {"rule"}, "Unexpected encryption config change")
        else:
            require(c["before"]==c["after"], "Existing resource changes despite no-op")
    for addr in NEW:
        c=by[addr]
        require(c["actions"]==["create"] and c["before"] is None and not c.get("replace_paths") and not c.get("importing"), "Unexpected audit resource action")
    m.caller_identity_evidence(plan,inputs["expected_account_id"],inputs[m.VAR])
    require(all(c["actions"]==["no-op"] for c in plan.get("output_changes",{}).values()), "Unexpected output change")
    expected_controls({k:c["after"] for k,c in by.items()},inputs["expected_account_id"],inputs["state_bucket_name"],inputs["project1_alb_log_bucket_name"],sink,key)

def key_evidence(folder, root, original, selected):
    folder=m.scope.checked_folder(folder,root,"stage6-s3-state-key-apply-")
    hashes=m.native.complete_manifest(folder)
    j=json.loads((folder/"results.json").read_text())
    require(all(j.get(k) is True for k in ("apply_attempted","apply_succeeded","live_key_verified"))
            and j.get("backend_changed") is False and j.get("state_object_written") is False
            and j.get("owner_ceiling_inr")=="1500" and len(j["probes"])==2
            and {p["bucket_key_enabled"] for p in j["probes"]}=={False,True}
            and all(p["get_verified"] is True and p["deleted"] is True and p["key"].startswith("project1/workload/.kms-probe/") for p in j["probes"]),
            "Key apply and probe evidence differs")
    plan=m.scope.checked_folder(root/j["plan_folder"],root,"stage6-s3-state-key-plan-")
    ph=m.native.complete_manifest(plan)
    require(ph["state-key.tfplan"]==j["plan_sha256"],"Saved key plan identity differs")
    inputs=json.loads((plan/"approved-inputs.tfvars.json").read_text())
    require(inputs["expected_account_id"]==selected["account"] and inputs["state_bucket_name"]==selected["state"],"Exact key inputs differ")
    before=json.loads((folder/"bootstrap-before.tfstate").read_text())
    after=(folder/"bootstrap-after.tfstate").read_bytes()
    require(m.ready.identity_map(before)==m.ready.identity_map(original) and before["lineage"]==original["lineage"],"Key pre-state scope differs")
    decoded=json.loads((plan/"show.stdout").read_text())
    m.verify_plan(decoded,before,selected["account"],selected["state"],inputs[m.VAR],review_exact_mirror=True)
    key=a.post_state(before,json.loads(after),decoded,selected["account"])
    return after,inputs,key,j,plan

def main():
    require(len(sys.argv)==9,"Usage: STAGE6_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DIR PROWLER_DIR S3_DRAFT_DIR READINESS_DIR KEY_APPLY_DIR")
    root=Path.home()/".local/share/project1-security"
    s=m.native.preflight(sys.argv[1:5],root)
    p,r,scan_sha=m.draft.load_evidence(s,Path(sys.argv[5]),root)
    selected=m.draft.classify(s,p,r)
    ds=m.ready.check_saved_draft(Path(sys.argv[6]),root,selected,scan_sha)
    m.readiness_report(Path(sys.argv[7]),root,ds)
    drift=m.scope.checked_folder(Path(sys.argv[3]),root,"final-drift-")
    original=m.scope.digest_entry(drift,"bootstrap-before.tfstate","state-checksums.txt")
    raw,inputs,key,j,old_plan=key_evidence(Path(sys.argv[8]),root,original,selected)
    account,bucket,alb=selected["account"],selected["state"],selected["logs"]
    sink=sink_name(bucket)
    require(sink not in (bucket,alb),"Logging loop")
    inputs.update(project1_alb_log_bucket_name=alb,project1_s3_audit_retention_days=DAYS)
    repo=Path(__file__).resolve().parents[2];boot=repo/"automation/terraform/bootstrap"
    state=boot/"terraform.tfstate"; backend=repo/"automation/terraform/workload/.terraform/terraform.tfstate"
    require(all(x.is_file() and not x.is_symlink() for x in (state,backend)) and state.read_bytes()==raw,"Local bootstrap state differs since key proof")
    backend_raw=backend.read_bytes()
    m.scope.backend_identity(json.loads(backend_raw),bucket)
    require(not json.loads(backend_raw)["backend"]["config"].get("kms_key_id"),"Backend already migrated")
    require(m.sha(backend_raw)==json.loads((old_plan/"results.json").read_text())["workload_backend_sha256"],"Workload backend differs")
    source_guard(boot)
    local_backend_guard(boot)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","AWS_ENDPOINT_URL","CHECKPOINT_"))}
    env.update(AWS_REGION=m.REGION,AWS_DEFAULT_REGION=m.REGION,AWS_PAGER="",AWS_CLI_AUTO_PROMPT="off",AWS_MAX_ATTEMPTS="1",
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        q=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(q.returncode==0,"Git check failed");return q.stdout.decode().strip()
    require(git("branch","--show-current")=="feature/terraform-docker-automation" and not git("status","--porcelain"),"Expected clean project feature branch")
    age=(datetime.now(timezone.utc)-datetime.fromisoformat(j["observed_at_utc"])).total_seconds()/3600
    require(0<=age<=4,"Cost estimate older than four hours; refresh before paid work")
    gross=Decimal(j["owner_estimate_inr"])+Decimal(str(age))*Decimal("15")
    require(gross<=Decimal("1450"),"Estimated remaining budget reserve inadequate")
    print("Key and two disposable-object proof checksums verified; current bootstrap state matches exactly.",flush=True)
    print("Plan one existing state default-encryption update to SSE-KMS plus eight private audit-bucket/logging controls; 30-day audit log retention.")
    print("Owner estimate with elapsed-work allowance:", format(gross, ".2f"), "INR (estimate; not an AWS hard cap).")
    print("This does NOT yet re-encrypt the existing workload state object. No workload mutation or Project 2 lookup.")
    require(input("Type PLAN-PROJECT1-S3-SECURITY to approve: ").strip()=="PLAN-PROJECT1-S3-SECURITY","Owner declined plan")
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage6-s3-bootstrap-remediation-",dir=root))
    print("Private evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    varsfile=out/"approved-inputs.tfvars.json";varsfile.write_text(json.dumps(inputs,indent=2)+"\n")
    journal={"key_evidence_folder":Path(sys.argv[8]).name,"retention_days":DAYS,"apply_attempted":False,
             "apply_succeeded":False,"live_verified":False,"actual_state_object_migrated":False,"formal_acceptance":False}
    def save(): (out/"results.json").write_text(json.dumps(journal,indent=2)+"\n")
    def call(label,args,codes=(0,),timeout=120):
        q=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(q.stdout);(out/(label+".stderr")).write_bytes(q.stderr)
        require(q.returncode in codes,label+" failed; keep evidence private");return q.stdout
    def tf(label,args,codes=(0,),timeout=120):return call(label,["terraform","-chdir="+str(boot),*args],codes,timeout)
    def aws(label,service,op,*args):
        return decode_aws_json(call(label,["aws",service,op,*args,"--region",m.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--cli-connect-timeout","10","--cli-read-timeout","20"]), service, op)
    def head(label): return aws(label,"s3api","head-object","--bucket",bucket,"--key",m.ready.STATE_PATH,"--expected-bucket-owner",account)
    save()
    try:
        ident=aws("identity","sts","get-caller-identity")
        require(ident["Account"]==account and ident["Arn"]==inputs[m.VAR],"Provider caller differs")
        v=json.loads(tf("version",["version","-json"]))
        require(re.fullmatch(r"1\.17\.(?:[2-9]|[1-9][0-9]+)",v["terraform_version"]) and
                v["provider_selections"]["registry.terraform.io/hashicorp/aws"]=="6.75.0","Pinned version differs")
        require(tf("workspace",["workspace","show"]).strip()==b"default","Unexpected workspace")
        vv=json.loads(tf("validate",["validate","-json"]))
        require(vv["valid"] is True and vv["error_count"]==vv["warning_count"]==0,"Schema validation differs")
        (out/"bootstrap-before.tfstate").write_bytes(raw)
        h=head("state-head-before")
        require(h["ServerSideEncryption"]=="AES256" and h.get("VersionId") not in (None,"","null"),"Existing state object metadata differs")
        saved=out/"s3-security.tfplan"
        tf("plan",["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode","-var-file="+str(varsfile),"-out="+str(saved)],(2,),360)
        plan=json.loads(tf("show",["show","-json",str(saved)]))
        verify_plan(plan,state_rows(json.loads(raw)),inputs,key,sink)
        digest=m.sha(saved.read_bytes())
        require(state.read_bytes()==raw and backend.read_bytes()==backend_raw,"State/backend changed during planning")
        print("Plan PASS: 8 creates, one existing state encryption update, eight existing no-ops; zero deletes/replacements.",flush=True)
        require(input("Type APPLY-PROJECT1-S3-SECURITY to approve 30-day retention and exact plan: ").strip()=="APPLY-PROJECT1-S3-SECURITY","Owner declined apply")
        require(0<=time.time()-saved.stat().st_mtime<=900 and m.sha(saved.read_bytes())==digest
                and state.read_bytes()==raw and backend.read_bytes()==backend_raw and not git("status","--porcelain"),"Fresh plan/source/state changed")
        source_guard(boot)
        local_backend_guard(boot)
        journal["apply_attempted"]=True;save()
        tf("apply",["apply","-input=false","-no-color","-lock-timeout=60s",str(saved)],timeout=420)
        journal["apply_succeeded"]=True;save()
        after=state.read_bytes();(out/"bootstrap-after.tfstate").write_bytes(after)
        old,new=json.loads(raw),json.loads(after)
        require(old["lineage"]==new["lineage"] and new["serial"]>old["serial"],"Post-apply local state lineage/serial differs")
        vals=state_rows(new)
        oldvals=state_rows(old)
        require(set(vals)==set(oldvals)|NEW and all(all(vals[addr].get(f)==v[f] for f in ("id","arn") if f in v)
                for addr,v in oldvals.items()),"Post-apply state inventory or existing identity differs")
        expected_controls(vals,account,bucket,alb,sink,key)
        require(backend.read_bytes()==backend_raw and vals[m.KEY]["arn"]==key,"Backend/key identity changed")
        # Actual S3 configuration, not only state/template.
        encryption=aws("state-encryption","s3api","get-bucket-encryption","--bucket",bucket,"--expected-bucket-owner",account)
        rules=encryption["ServerSideEncryptionConfiguration"]["Rules"]
        require(len(rules)==1 and rules[0]["BucketKeyEnabled"] is True and rules[0]["ApplyServerSideEncryptionByDefault"]=={"SSEAlgorithm":"aws:kms","KMSMasterKeyID":key},"Live state bucket default encryption differs")
        lg=aws("state-logging","s3api","get-bucket-logging","--bucket",bucket,"--expected-bucket-owner",account)
        require(lg["LoggingEnabled"]["TargetBucket"]==sink and lg["LoggingEnabled"]["TargetPrefix"]=="state/","Live state logging differs")
        enc=aws("sink-encryption","s3api","get-bucket-encryption","--bucket",sink,"--expected-bucket-owner",account)
        require(enc["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]=="AES256","Sink encryption differs")
        pol=aws("sink-policy","s3api","get-bucket-policy","--bucket",sink,"--expected-bucket-owner",account)
        require(m.native.policy_equal(pol["Policy"],sink_policy(account,bucket,alb,sink)),"Sink live policy differs")
        block=aws("sink-public-block","s3api","get-public-access-block","--bucket",sink,"--expected-bucket-owner",account)
        require(len(block["PublicAccessBlockConfiguration"])==4 and all(x is True for x in block["PublicAccessBlockConfiguration"].values()),"Sink public block differs")
        sinklogs=aws("sink-logging","s3api","get-bucket-logging","--bucket",sink,"--expected-bucket-owner",account)
        require(not sinklogs.get("LoggingEnabled"),"Audit sink self-logging would create loop")
        h2=head("state-head-after")
        require(all(h2.get(k)==h.get(k) for k in ("VersionId","ETag","ContentLength","ServerSideEncryption")),"Existing workload state object changed during bootstrap operation")
        journal["live_verified"]=True;save()
        print("BOOTSTRAP S3 SECURITY PASS: state bucket default SSE-KMS and state access logging enabled; exact separate private audit sink verified.")
        print("Existing workload state version unchanged. Next: configure backend KMS explicitly and apply exactly one ALB log bucket logging resource to rewrite state under KMS.")
    finally:
        journal["observed_at_utc"]=datetime.now(timezone.utc).isoformat();save()
        (out/"checksums.txt").write_text("".join(m.sha(f.read_bytes())+"  "+f.name+"\n" for f in sorted(out.iterdir()) if f.is_file() and f.name!="checksums.txt"))

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print("STOP:",str(e) if type(e) is ValueError else type(e).__name__,"; preserve evidence and check journal before retry.",file=sys.stderr)
        sys.exit(1)
