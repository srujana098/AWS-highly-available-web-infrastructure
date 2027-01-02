"""Recover the exact interrupted 94-no-op ACCEPT review; no new plan or apply."""
from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("accept_final",HERE/"stage7-accept-flow-final-review.py")
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
a,g,e,c,d,r,p,require=f.a,f.g,f.e,f.c,f.d,f.r,f.p,f.require
NAME="stage7-accept-flow-final-review-w3rv1ar6"
COMMIT="f1258f12980b96bc46479a468fc1304e3c425b9c"
MARKER="stage7-accept-flow-final-recovery-attempt.txt"
APPROVAL="RECOVER-PROJECT1-ACCEPT-FINAL"
LABELS=("version","workspace","validate","canonical-enabled","identity","state-head-before","state-before","flows","log","plan","show")
FIELDS={g.LOG:{"tags"},g.FLOW:{"tags"},g.IAM:{"tags","inline_policy"}}
MAX_READS=6

def verify_reviewed_noop(show,ctx):
    actual=g.values(ctx["canonical"]["values"],94);rows=g.rows(show,94)
    require(set(actual)==set(rows),"Exact 94-resource inventory required")
    diffs={}
    for address,z in rows.items():
        before=z["change"]["before"];old=actual[address]
        require(isinstance(before,dict) and set(old)==set(before),"Unexpected refresh field inventory")
        changed={k for k in old if old[k]!=before[k]}
        if changed:diffs[address]=changed
    require(diffs==FIELDS,"Only the four reported refresh fields are eligible")
    for address in FIELDS:
        old=actual[address];new=rows[address]["change"]["before"]
        require(old["tags"] is None and new["tags"]=={},"Expected only null-to-empty tags")
    previous=actual[g.IAM]["inline_policy"];mirror=rows[g.IAM]["change"]["before"]["inline_policy"]
    require(previous==[] and isinstance(mirror,list) and len(mirror)==1
        and isinstance(mirror[0],dict) and set(mirror[0])=={"name","policy"}
        and mirror[0]["name"]==g.POLICY,"Exact dedicated inline-policy mirror required")
    r.f.v.verify_policy(mirror[0]["policy"],actual[g.INLINE]["policy"])
    # Independently managed inline policy stays identical and the original recovery
    # verified the exact sole live role policy. Do not relax any other resource.
    drift=e.keyed(show.get("resource_drift",[]))
    require(set(drift)<=set(FIELDS),"Unexpected refresh drift")
    for address,z in drift.items():
        ch=z["change"];require(z.get("mode")=="managed" and ch["actions"]==["update"]
            and ch["before"]==actual[address] and ch["after"]==rows[address]["change"]["before"]
            and not ch.get("replace_paths") and not ch.get("importing")
            and not r.f.cp.unknown(ch.get("after_unknown")),"Unexpected drift details")
    revised=deepcopy(show);base=deepcopy(ctx["canonical"])
    revised["resource_drift"]=[]
    basevals=g.values(base["values"],94)
    for address in FIELDS:
        basevals[address].update(deepcopy(rows[address]["change"]["before"]))
    require(f.verify_noop(revised,{**ctx,"canonical":base})==[],"Unexpected additional refresh difference")
    return {address:sorted(fields) for address,fields in FIELDS.items()}

def archived_review(folder,root,ctx,now):
    folder=p.m.scope.checked_folder(folder,root,"stage7-accept-flow-final-review-")
    marker=root/f.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==NAME and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==NAME
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","accept-noop.tfplan","results.json"}
            |{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact interrupted final review evidence required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("source_reconciled","live_configuration_verified"))
        and all(j[k] is False for k in ("final_noop","state_unchanged_verified","actual_log_delivery_verified","aws_mutations","apply_attempted","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(4,1)
        and j["recovery_evidence"]==ctx["recovery_folder"].name
        and j["recovery_manifest_sha256"]==ctx["recovery_manifest_sha256"]
        and j["source_flow_sha256"]==p.digest(g.CANDIDATE)
        and j["source_key_sha256"]==p.digest(ctx["key_candidate"])
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"accept-noop.tfplan").stat().st_size>0,"Interrupted final review journal differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["recovery_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Review chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-enabled")==ctx["canonical"],"Archived tools/state/operator differs")
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"])
    p.verify_state_same(ctx["state"],read("state-before"))
    actual=ctx["applied_actual"]
    require(a.verify_flows(read("flows"),actual)==j["accept_delivery_status"]=="SUCCESS"
        and a.verify_log(read("log"),actual[g.LOG])==j["stored_bytes"],"Archived exact dual flows/log differs")
    show=read("show")
    require(approved<=r.ep.utc(show["timestamp"])<=stamp and b"No changes." in (folder/"plan.stdout").read_bytes(),
        "Archived successful no-op output or chronology differs")
    reviewed=verify_reviewed_noop(show,ctx)
    return folder,mf,j,show,reviewed

def main():
    require(len(sys.argv)==2,"Pass exact interrupted ACCEPT final review folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc);d.time_gate(now());c.verify_source(repo,retention_reconciled=True,accept_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip()
    original_retention=git("show",g.a.PLAN_COMMIT+":automation/terraform/workload/"+e.FILE)
    original_key=git("show",a.PLAN_COMMIT+":automation/terraform/workload/"+g.KEYFILE)
    ctx=f.completed_recovery(root/f.RECOVERY,root,repo,original_retention,original_key,now())
    folder,mf,j,show,reviewed=archived_review(Path(sys.argv[1]),root,ctx,now())
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix();account=ctx["owner"]["Account"];actual=ctx["applied_actual"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["plan_journal"]["backend_sha256"],"Backend checksum differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-accept-flow-final-recovery-*")),
            "Prior or uncertain recovery; preserve evidence")
    def guard():
        c.verify_source(repo,retention_reconciled=True,accept_reconciled=True)
        tracked={Path(x).name for x in git("ls-files","--",rel+"/").decode().splitlines()
            if str(Path(x).parent)==rel and x.endswith((".tf",".tf.json",".terraform.lock.hcl"))}
        require(git("rev-parse","HEAD").decode().strip()==commit
            and not git("diff","--name-only",COMMIT,"HEAD","--","automation/terraform").strip()
            and tracked==set(hashes)=={x.name for x in tf.iterdir() if x.name.endswith((".tf",".tf.json",".terraform.lock.hcl"))}
            and all((tf/x).is_file() and not (tf/x).is_symlink() and p.digest((tf/x).read_bytes())==hashes[x] for x in tracked)
            and not any(x.name in ("terraform.tfvars","terraform.tfvars.json") or x.name.endswith((".auto.tfvars",".auto.tfvars.json")) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/".terraform/providers").is_dir() and not (tf/".terraform/providers").is_symlink()
            and not (tf/".terraform/modules").exists()
            and (not (tf/".terraform/environment").exists() or (tf/".terraform/environment").read_text().strip()=="default")
            and p.m.native.complete_manifest(folder)==mf
            and p.m.native.complete_manifest(ctx["recovery_folder"])==ctx["recovery_manifest"]
            and p.m.native.complete_manifest(ctx["interrupted_folder"])==ctx["interrupted_manifest"]
            and p.m.native.complete_manifest(ctx["plan_folder"])==ctx["plan_manifest"],"Source/backend or evidence differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Archived 94 no-ops PASS: exactly three empty tag fields and one verified mirror of the sole approved inline policy.")
    print("Read only: six scoped reads, one state pull, local saved-plan decoding and up to ten existing natural ACCEPT events.")
    print("No new plan, apply, forced traffic, permissions change, deployment or Project 2. Same INR 4000 estimate, not a cap.")
    require(input("Type "+APPROVAL+" to authorize final recovery and bounded log sample: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-accept-flow-final-recovery-",dir=root))
    print("Private ACCEPT final recovery evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "interrupted_review":folder.name,"interrupted_review_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "recovery_evidence":ctx["recovery_folder"].name,"recovery_manifest_sha256":ctx["recovery_manifest_sha256"],
        "archived_plan_sha256":mf["accept-noop.tfplan"],"reviewed_mirror_fields":reviewed,"source_reconciled":True,
        "archived_noop_verified":True,"live_configuration_verified":False,"final_noop":False,"state_unchanged_verified":False,
        "actual_log_delivery_verified":False,"aws_mutations":False,"apply_attempted":False,"formal_acceptance":False}
    def call(label,args,timeout=120):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed; preserve evidence");return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in a.OPS,"Unexpected metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    def terraform(label,argv):
        nonlocal pulls
        require(argv in (["version","-json"],["workspace","show"],["state","pull"],["show","-json",str(folder/"accept-noop.tfplan")]),
            "Unexpected Terraform operation")
        if argv==["state","pull"]:pulls+=1;require(pulls==1,"Unexpected state pull")
        return call(label,["terraform","-chdir="+str(tf),*argv])
    def sample():
        nonlocal reads
        d.time_gate(now(),approved);reads+=1;require(reads<=MAX_READS,"Unexpected log read")
        start=int(r.ep.utc(ctx["interrupted_journal"]["approved_at_utc"]).timestamp()*1000);end=int(now().timestamp()*1000)
        try:
            x=subprocess.run(["aws","logs","filter-log-events","--log-group-name",g.GROUP,"--start-time",str(start),
                "--end-time",str(end),"--limit","10","--filter-pattern",f.PATTERN,"--region",p.REGION,
                "--output","json","--no-cli-pager","--no-paginate","--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],
                cwd=repo,env=env,capture_output=True,timeout=60)
            if x.returncode:return {"actual_log_delivery_verified":False,"read_error":"SCOPED_LOG_READ_FAILED"}
            return f.summarize_delivery(json.loads(x.stdout),account,start,end)
        except (ValueError,KeyError,TypeError,IndexError,subprocess.TimeoutExpired):
            return {"actual_log_delivery_verified":False,"read_error":"SAMPLE_INCOMPLETE_OR_UNEXPECTED"}
    try:
        version=json.loads(terraform("version",["version","-json"]))
        require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
            and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools or workspace differs")
        require(json.loads(terraform("show-archived",["show","-json",str(folder/"accept-noop.tfplan")]))==show,"Archived saved plan re-decode differs")
        guard();fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as file:file.write(out.name+"\n");file.flush();os.fsync(file.fileno())
        identity=aws("identity","sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
        p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
        p.verify_state_same(ctx["state"],json.loads(terraform("state-current",["state","pull"])))
        status=a.verify_flows(aws("flows","ec2","describe-flow-logs","--filter","Name=resource-id,Values="+actual["aws_flow_log.app"]["vpc_id"]),actual)
        require(status=="SUCCESS","Current ACCEPT flow delivery status differs")
        report["accept_delivery_status"]=status
        report["stored_bytes"]=a.verify_log(aws("log","logs","describe-log-groups","--log-group-name-prefix",g.GROUP),actual[g.LOG])
        report["live_configuration_verified"]=True
        report["delivery_sample"]=sample();report["actual_log_delivery_verified"]=report["delivery_sample"]["actual_log_delivery_verified"]
        p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
        guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,1),"Unexpected read count")
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=94,
            tracked_source_hashes=hashes,backend_sha256=p.digest(backend_raw))
        print("STAGE 7 ACCEPT FLOW FINAL RECOVERY PASS: exact 94 archived no-ops, live dual flows SUCCESS, Git matches unchanged protected state.")
        print("Natural ACCEPT log content delivery:","PASS" if report["actual_log_delivery_verified"] else "PENDING",
              "; sanitized sample:",json.dumps(report["delivery_sample"],sort_keys=True))
        print("No new plan or apply. Remaining Stage 7 controls stay open.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
