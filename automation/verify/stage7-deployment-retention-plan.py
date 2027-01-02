"""Plan only: one existing encrypted deployment log group, 7 -> 365 days."""
from copy import deepcopy
from datetime import datetime,timezone
from decimal import Decimal,InvalidOperation
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("recovery",HERE/"stage7-remediation-discovery-recovery.py")
rec=importlib.util.module_from_spec(spec);spec.loader.exec_module(rec)
c,d,r,p,require=rec.c,rec.d,rec.r,rec.p,rec.require
RECOVERY="stage7-remediation-recovery-ndssq7fv"
RECOVERY_COMMIT="b57710e23a1a8ac7bea181eaa9a7fb820983b337"
FILE="project1-deployment-events.tf.json"
ADDR="aws_cloudwatch_log_group.stage7_deployment_events"
GROUP="/aws/events/project1-deployment-failures"
APPROVAL="PLAN-PROJECT1-LOG-365-DAYS"
MARKER="stage7-deployment-retention-plan-attempt.txt"
OPS={("sts","get-caller-identity"),("s3api","head-object"),("logs","describe-log-groups")}
MAX_READS=4

def candidate_source(raw):
    old=json.loads(raw);edited=deepcopy(old)
    group=edited["resource"]["aws_cloudwatch_log_group"]["stage7_deployment_events"]
    require(group["name"]==GROUP and group["retention_in_days"]==7 and raw.count(b'"retention_in_days": 7,')==1,
            "Exact seven-day log group source required")
    group["retention_in_days"]=365
    result=raw.replace(b'"retention_in_days": 7,',b'"retention_in_days": 365,')
    require(json.loads(result)==edited,"Only the retention value may change")
    return result

def managed(plan):
    rows=[x for x in plan["resource_changes"] if x["mode"]=="managed"]
    result={x["address"]:x for x in rows}
    require(len(rows)==len(result) and len(result)==90,"Exact 90 managed resource inventory required")
    return result

def values(section):
    root=section["root_module"];require(not root.get("child_modules"),"Unexpected nested modules")
    rows=[z for z in root["resources"] if z["mode"]=="managed"]
    result={z["address"]:z["values"] for z in rows}
    require(len(rows)==len(result)==90,"Exact canonical resource inventory required")
    return result

def keyed(rows):
    result={z["address"]:z for z in rows}
    require(len(result)==len(rows),"Duplicate resource address")
    return result

def verify_plan(new,baseline):
    require(new.get("applyable") is True and new.get("complete") is True and new.get("errored") is False
            and not new.get("deferred_changes") and not new.get("action_invocations"),
            "Plan incomplete or unexpected action")
    require(baseline.get("complete") is True and baseline.get("errored") is False
            and not baseline.get("deferred_changes") and not baseline.get("action_invocations"),
            "Prior verified plan incomplete")
    require(new["variables"]==baseline["variables"],"Plan inputs differ")
    require(keyed(new.get("resource_drift",[]))==keyed(baseline.get("resource_drift",[])),
            "New refresh drift; preserve evidence")
    old=managed(baseline);rows=managed(new)
    require(set(old)==set(rows) and ADDR in rows
            and all(not x.get("previous_address") and not x.get("deposed") for x in new["resource_changes"]),
            "Managed addresses differ or moved")
    require(keyed([x for x in new["resource_changes"] if x["mode"]!="managed"])
            ==keyed([x for x in baseline["resource_changes"] if x["mode"]!="managed"]),
            "Non-managed resource changes differ")
    require(new.get("output_changes",{})==baseline.get("output_changes",{}),"Outputs changed")
    require(values(new["prior_state"]["values"])==values(baseline["prior_state"]["values"]),
            "Refreshed prior values differ from verified baseline")
    old_planned=values(baseline["planned_values"]);new_planned=values(new["planned_values"])
    expected=deepcopy(old_planned)
    require(expected[ADDR]["retention_in_days"]==7 and expected[ADDR]["name"]==GROUP,
            "Prior log retention differs")
    expected[ADDR]["retention_in_days"]=365
    require(new_planned==expected,"Planned values differ beyond retention")
    for address,x in rows.items():
        prev=old[address]["change"];chg=x["change"]
        require(prev["actions"]==["no-op"] and prev["before"]==prev["after"]
                and chg["before"]==prev["before"] and not chg.get("replace_paths") and not chg.get("importing")
                and not r.f.cp.unknown(chg.get("after_unknown")),"Unexpected resource change: "+address)
        require(chg["actions"]==(["update"] if address==ADDR else ["no-op"])
                and chg["after"]==expected[address],"Unexpected plan action or value: "+address)
    return {"updates":1,"noops":89,"creates":0,"deletes":0,"replacements":0}

def verify_recovery(root,folder,count,now):
    folder=p.m.scope.checked_folder(folder,root,"stage7-remediation-recovery-")
    marker=root/rec.MARKER
    require(folder.name==RECOVERY and marker.is_file() and not marker.is_symlink()
            and marker.read_text().strip()==RECOVERY
            and set(p.m.native.complete_manifest(folder))=={"results.json"},"Exact recovery archive required")
    j=json.loads((folder/"results.json").read_text())
    old=root/rec.ORIGINAL
    require(set(p.m.native.complete_manifest(old))=={"results.json"}
            and p.digest((old/"checksums.txt").read_bytes())==j["original_manifest_sha256"]
            and j["source_commit"]==RECOVERY_COMMIT and j["original_evidence"]==rec.ORIGINAL
            and j["offline_files"]==count==862 and j["aws_reads"]==5
            and j["state_unchanged_verified"] is True and all(j[k] is False for k in
                ("discovery_verified","aws_mutations","formal_acceptance","budget_email_delivery_verified")),
            "Recovery journal differs")
    h=p.digest((root/c.REGRESSION/"checksums.txt").read_bytes())
    require(j["regression_manifest_sha256"]==h,"Recovery historical manifest differs")
    partial=rec.verify_partial(json.loads((old/"results.json").read_text()),h,count,now)
    require(partial==j["archived_checks"] and j["checks"]["guardduty"]=={"verified":False,"read_error":"OTHER_AWS_READ_ERROR"},
            "Prior recovery results differ")
    cost=j["checks"]["cost"]
    require(cost=={"available":True,"estimated":True,"account_before_credit_refund_usd":"1.6995499864",
                   "project1_tagged_usd":"1.320076514","untagged_usd":"0.1101160032",
                   "project1_tag_returned":True,"complete_final_invoice":False},"Exact reported cost sample differs")
    d.time_gate(r.ep.utc(j["observed_at_utc"]),r.ep.utc(j["approved_at_utc"]))
    require(r.ep.utc(j["observed_at_utc"])<=now,"Recovery timestamp differs")
    return j,p.digest((folder/"checksums.txt").read_bytes())

def verify_live_log(response,expected):
    matches=[z for z in response["logGroups"] if z.get("logGroupName")==GROUP]
    require(not response.get("nextToken") and not response.get("NextToken") and len(matches)==1,
            "Exact existing log group not verified")
    group=matches[0];arn=expected["arn"]
    require(group.get("arn") in (arn,arn+":*") and group.get("logGroupArn",arn)==arn
            and group["retentionInDays"]==expected["retention_in_days"]==7
            and group["kmsKeyId"]==expected["kms_key_id"] and group.get("logGroupClass","STANDARD")=="STANDARD"
            and not group.get("retentionPolicyName"),"Current log group encryption or retention differs")
    size=group["storedBytes"];require(type(size) is int and size>=0,"Invalid stored byte count")
    return size

def main():
    require(len(sys.argv)==2,"Pass exact private discovery recovery evidence folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    def time_gate(approved=None,start=False):
        stamp=now();d.time_gate(stamp,approved)
        if start:require((d.END-stamp).total_seconds()>=600 and (approved is None or (stamp-approved).total_seconds()<=3000),
                        "Less than ten minutes left for plan")
    time_gate(start=True)
    def no_attempt():
        path=root/MARKER
        require(not path.exists() and not path.is_symlink() and not list(root.glob("stage7-deployment-retention-plan-*")),
                "Prior or uncertain retention plan attempt; preserve evidence")
    no_attempt();c.verify_source(repo)
    count=c.verify_chain(root,root/c.REGRESSION,now())
    recovery=Path(sys.argv[1]);journal,recovery_sha=verify_recovery(root,recovery,count,now())
    final=root/c.FINAL;load=lambda f:json.loads((final/f).read_text())
    original_state=load("state-after.stdout");canonical=load("canonical-enabled.stdout")
    baseline=load("show.stdout");actual=r.ca.canonical_values(canonical)
    inputs=load("approved-workload.tfvars.json");owner=load("identity.stdout");account=owner["Account"]
    bucket=inputs["stage7_cloudtrail_state_bucket"];head=load("state-head-after.stdout");key=head["SSEKMSKeyId"]
    require(re.fullmatch(r"[0-9]{12}",account) and inputs["expected_account_id"]==account
            and re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",bucket)
            and key.startswith("arn:aws:kms:"+p.REGION+":"+account+":key/"),"Archived scope differs")
    require(actual[ADDR]["name"]==GROUP and actual[ADDR]["retention_in_days"]==7,"Expected existing log group differs")
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    # This backend checksum was recorded before the already verified CloudTrail activation.
    prior=json.loads((root/"stage7-cloudtrail-enable-plan-_30o7494"/"results.json").read_text())
    require(not backend.is_symlink() and p.digest(backend_raw)==prior["backend_sha256"],"Protected backend metadata differs")
    cfg=json.loads(backend_raw)["backend"]["config"]
    require(cfg["bucket"]==bucket and cfg["key"]==p.STATE_PATH and cfg["region"]==p.REGION
            and cfg["allowed_account_ids"]==[account],"Exact backend scope differs")
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
               AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        res=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(res.returncode==0,"Git check failed");return res.stdout.decode().strip()
    commit=git("rev-parse","HEAD");rel=tf.relative_to(repo).as_posix()
    tracked={Path(x).name for x in git("ls-files","--",rel+"/").splitlines()
            if str(Path(x).parent)==rel and x.endswith((".tf",".tf.json",".terraform.lock.hcl"))}
    hashes={x:p.digest((tf/x).read_bytes()) for x in tracked}
    raw=(tf/FILE).read_bytes();candidate=candidate_source(raw)
    def guard():
        c.verify_source(repo);require(git("rev-parse","HEAD")==commit,"Source changed")
        require({x.name for x in tf.iterdir() if x.name.endswith((".tf",".tf.json",".terraform.lock.hcl"))}==tracked
            and all((tf/x).is_file() and not (tf/x).is_symlink() and p.digest((tf/x).read_bytes())==hashes[x] for x in tracked)
            and not any(x.name in ("terraform.tfvars","terraform.tfvars.json") or x.name.endswith((".auto.tfvars",".auto.tfvars.json")) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/".terraform/providers").is_dir() and not (tf/".terraform/providers").is_symlink()
            and not (tf/".terraform/modules").exists()
            and (not (tf/".terraform/environment").exists() or (tf/".terraform/environment").read_text().strip()=="default"),
            "Source, provider, or backend differs")
        require(verify_recovery(root,recovery,count,now())[1]==recovery_sha,"Recovery evidence changed")
    guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Current deployment error logs: 7 days. Proposed: 365 days.")
    print("Plan ONLY: update one existing encrypted log group; 89 resources unchanged; no new resources or AWS apply.")
    print("Four exact metadata reads, two state pulls, pinned Terraform preview and temporary state lock.")
    print("Jan 1 Project 1 estimated USD 1.32; not the final bill. Same INR 4000 estimate, not a cap.")
    print("Longer storage may cost more if later applied. No additional recurring cost authorized by this preview.")
    require(input("Type "+APPROVAL+" to approve plan only: ").strip()==APPROVAL,"Owner declined")
    approved=now();time_gate(approved,start=True);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-deployment-retention-plan-",dir=root))
    print("Private log retention plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(inputs,indent=2)+"\n")
    (out/"candidate-deployment-events.tf.json").write_bytes(candidate)
    saved=out/"deployment-retention.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
            "recovery_evidence":recovery.name,"recovery_manifest_sha256":recovery_sha,
            "final_manifest_sha256":p.digest((final/"checksums.txt").read_bytes()),
            "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),
            "candidate_sha256":p.digest(candidate),"plan_verified":False,"state_unchanged_verified":False,
            "apply_attempted":False,"aws_mutations":False,"formal_acceptance":False}
    def call(label,args,timeout=120,code=0):
        time_gate(approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==code,label+" failed or unexpected result; keep private evidence")
        return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in OPS,"Unexpected direct read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager",
            "--no-paginate","--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def state_head(label):
        return aws(label,"s3api","head-object","--bucket",bucket,"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-retention-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in tracked:(work/name).write_bytes(candidate if name==FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw)
            (data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,FILE:p.digest(candidate)} and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate changed")
            args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                  "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
            def terraform(label,argv,timeout=120,code=0):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
                    ["show","-json",str(saved)],args),"Unexpected Terraform action")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout,code)
            candidate_guard()
            version=json.loads(terraform("version",["version","-json"]))
            old_version=load("version.stdout")
            require(version["terraform_version"]==old_version["terraform_version"]
                and version["provider_selections"]==old_version["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differ")
            valid=json.loads(terraform("validate",["validate","-json"]))
            require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Candidate validation failed")
            candidate_guard();time_gate(approved,start=True)
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==owner["Arn"],"Operator differs")
            p.verify_head(head,state_head("state-head-before"),key)
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(original_state,before)
            report["current_stored_bytes"]=verify_live_log(aws("log","logs","describe-log-groups","--log-group-name-prefix",GROUP),actual[ADDR])
            candidate_guard();time_gate(approved,start=True)
            terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]))
            counts=verify_plan(show,baseline)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(head,state_head("state-head-after"),key)
            candidate_guard();time_gate(approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                          state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 LOG RETENTION PLAN PASS: one change 7 -> 365 days; 89 unchanged; zero creates/deletes.")
            print("Current stored bytes:",report["current_stored_bytes"])
            print("No apply; log retention is still 7 days. Separate approval required to change it.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,InvalidOperation,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; no apply; preserve private evidence.",file=sys.stderr)
        sys.exit(1)
