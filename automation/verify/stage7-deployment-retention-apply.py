"""Apply one exact saved deployment retention update after separate approval."""
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("retention_plan",HERE/"stage7-deployment-retention-plan.py")
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
c,d,r,p,require=e.c,e.d,e.r,e.p,e.require
PLAN="stage7-deployment-retention-plan-wfwfsyb4"
PLAN_COMMIT="a900ad99a9b67e50d5075d1fad2a1379d42bbd8a"
APPROVAL="APPLY-PROJECT1-LOG-365-DAYS"
MARKER="stage7-deployment-retention-apply-attempt.txt"
LABELS=("version","workspace","validate","identity","state-head-before","state-before","log","plan","show","state-after","state-head-after")
MAX_READS=6
OPS={("sts","get-caller-identity"),("s3api","head-object"),("logs","describe-log-groups")}

def fresh(folder,j,show,now,*,start=False):
    times=[r.ep.utc(j["observed_at_utc"]),r.ep.utc(show["timestamp"]),
           datetime.fromtimestamp((folder/"deployment-retention.tfplan").stat().st_mtime,timezone.utc)]
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=3600,
            "Saved plan older than 60 minutes or invalid; no apply")
    if start:require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,"Less than ten minutes of plan freshness remain; no apply")

def completed_plan(folder,root,repo,now,*,check_age=True,original_source=None):
    count=c.verify_chain(root,root/c.REGRESSION,now)
    recovery,jhash=e.verify_recovery(root,root/e.RECOVERY,count,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-deployment-retention-plan-")
    marker=root/e.MARKER
    mf=p.m.native.complete_manifest(folder);j=json.loads((folder/"results.json").read_text())
    require(folder.name==PLAN and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==PLAN
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-deployment-events.tf.json","deployment-retention.tfplan","results.json"}
        |{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact successful retained plan archive required")
    final=root/c.FINAL;load=lambda f:json.loads((final/f).read_text())
    read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    hashes=j["tracked_source_hashes"];tf=repo/"automation/terraform/workload"
    candidate=e.candidate_source((tf/e.FILE).read_bytes() if original_source is None else original_source)
    saved=folder/"deployment-retention.tfplan";show=read("show")
    require(j["source_commit"]==PLAN_COMMIT and j["owner_approved"] is True and j["plan_verified"] is True
        and j["state_unchanged_verified"] is True and all(j[k] is False for k in
        ("apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["current_stored_bytes"])==(4,2,0)
        and j["recovery_evidence"]==e.RECOVERY and j["recovery_manifest_sha256"]==jhash
        and j["final_manifest_sha256"]==p.digest((final/"checksums.txt").read_bytes())
        and (folder/"candidate-deployment-events.tf.json").read_bytes()==candidate
        and j["candidate_sha256"]==mf["candidate-deployment-events.tf.json"]==p.digest(candidate)
        and saved.stat().st_size>0 and j["plan_sha256"]==mf[saved.name]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n",
        "Plan evidence, exact candidate, or binary differs")
    inputs=load("approved-workload.tfvars.json");owner=load("identity.stdout")
    canonical=load("canonical-enabled.stdout");original=load("state-after.stdout")
    head=load("state-head-after.stdout");key=head["SSEKMSKeyId"];bucket=inputs["stage7_cloudtrail_state_bucket"]
    require(json.loads((folder/"approved-workload.tfvars.json").read_text())==inputs
            and inputs["expected_account_id"]==owner["Account"],"Approved inputs differ")
    version=read("version");old_version=load("version.stdout");valid=read("validate");identity=read("identity")
    require(version["terraform_version"]==old_version["terraform_version"]
        and version["provider_selections"]==old_version["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==owner["Account"] and identity["Arn"]==owner["Arn"],
        "Archived provider, workspace, validation, or identity differs")
    before=read("state-before");p.verify_state_same(original,before);p.verify_state_same(before,read("state-after"))
    require(j["state_lineage"]==before["lineage"] and j["state_serial"]==before["serial"],"Archived state identity differs")
    for label in ("state-head-before","state-head-after"):p.verify_head(head,read(label),key)
    require(e.verify_live_log(read("log"),r.ca.canonical_values(canonical)[e.ADDR])==0,"Plan log baseline differs")
    counts=e.verify_plan(show,load("show.stdout"))
    require(all(j[k]==n for k,n in counts.items()),"Archived plan counts differ")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"]);planned=r.ep.utc(show["timestamp"])
    require(r.ep.utc(recovery["observed_at_utc"])<=approved<=planned<=stamp<=now,"Plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    if check_age:fresh(folder,j,show,now,start=True)
    return {"folder":folder,"manifest":mf,"journal":j,"show":show,"candidate":candidate,"hashes":hashes,"inputs":inputs,
            "owner":owner,"canonical":canonical,"state":original,"head":head,"key":key,"bucket":bucket,"version":version,
            "baseline":load("show.stdout"),"plan_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes())}

def verify_post(before,after,show,canonical_before,canonical_after):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"Applied state identity did not advance")
    original=r.ca.canonical_values(canonical_before);actual=r.ca.canonical_values(canonical_after);rows=e.managed(show)
    require(set(original)==set(actual)==set(rows) and len(actual)==90,"Managed identity inventory differs")
    for addr,item in rows.items():
        change=item["change"];prior=original[addr];observed=actual[addr];expected=change["after"]
        require(all(observed.get(k)==prior[k] for k in ("id","arn") if k in prior),"Managed resource identity changed")
        if addr==e.ADDR:
            require(change["actions"]==["update"] and prior["retention_in_days"]==7
                    and change["before"]==prior and expected=={**prior,"retention_in_days":365}
                    and observed==expected,"Exact 365-day retention result differs")
        else:
            require(change["actions"]==["no-op"] and observed in (prior,expected),"Other resource values differ: "+addr)
    return actual

def verify_live_after(response,expected):
    matches=[z for z in response["logGroups"] if z.get("logGroupName")==e.GROUP]
    require(not response.get("nextToken") and not response.get("NextToken") and len(matches)==1,"Exact log group not returned")
    group=matches[0];arn=expected["arn"]
    require(group.get("arn") in (arn,arn+":*") and group.get("logGroupArn",arn)==arn
            and group["retentionInDays"]==expected["retention_in_days"]==365
            and group["kmsKeyId"]==expected["kms_key_id"] and group.get("logGroupClass","STANDARD")=="STANDARD"
            and not group.get("retentionPolicyName"),"Live 365-day encrypted log retention differs")
    size=group["storedBytes"];require(type(size) is int and size>=0,"Invalid log size")
    return size

def main():
    require(len(sys.argv)==2,"Pass exact log retention saved-plan evidence folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-deployment-retention-apply-*")),
                "Prior or uncertain apply; preserve evidence, do not retry")
    no_attempt();d.time_gate(now());c.verify_source(repo)
    ctx=completed_plan(Path(sys.argv[1]),root,repo,now());folder=ctx["folder"];account=ctx["owner"]["Account"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(not backend.is_symlink() and p.digest(backend_raw)==ctx["journal"]["backend_sha256"],"Backend metadata differs")
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git check failed");return x.stdout.decode().strip()
    commit=git("rev-parse","HEAD");rel=tf.relative_to(repo).as_posix();hashes=ctx["hashes"]
    def guard():
        c.verify_source(repo)
        tracked={Path(x).name for x in git("ls-files","--",rel+"/").splitlines()
                 if str(Path(x).parent)==rel and x.endswith((".tf",".tf.json",".terraform.lock.hcl"))}
        require(git("rev-parse","HEAD")==commit and tracked==set(hashes)
            and {x.name for x in tf.iterdir() if x.name.endswith((".tf",".tf.json",".terraform.lock.hcl"))}==tracked
            and all((tf/x).is_file() and not (tf/x).is_symlink() and p.digest((tf/x).read_bytes())==hashes[x] for x in tracked)
            and not any(x.name in ("terraform.tfvars","terraform.tfvars.json") or x.name.endswith((".auto.tfvars",".auto.tfvars.json")) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/".terraform/providers").is_dir() and not (tf/".terraform/providers").is_symlink()
            and not (tf/".terraform/modules").exists()
            and (not (tf/".terraform/environment").exists() or (tf/".terraform/environment").read_text().strip()=="default")
            and p.m.native.complete_manifest(folder)==ctx["manifest"]
            and p.digest((folder/"checksums.txt").read_bytes())==ctx["plan_manifest_sha256"],
            "Source, provider, backend, or exact plan evidence differs")
    guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Apply ONLY: existing encrypted deployment error log retention 7 -> 365 days; 89 unchanged.")
    print("No resource creation, deletion, replacement or deployment. Current verified stored bytes: 0 at preview.")
    print("Future retained logs may increase AWS storage charges; same INR 4000 estimated allowance, NOT a hard cap.")
    print("No new allowance. Estimated Jan 1 cost is not a final invoice or verified headroom.")
    print("Six exact metadata reads, two state pulls, one exact saved-plan apply and temporary lock.")
    print("Tracked source remains 7 days until separate reconciliation. Do not run any other Terraform command.")
    require(input("Type "+APPROVAL+" to approve exact change and future storage cost: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt();fresh(folder,ctx["journal"],ctx["show"],now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-deployment-retention-apply-",dir=root))
    print("Private log retention apply evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    (out/"approved-workload.tfvars.json").write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    candidate=ctx["candidate"];(out/"candidate-deployment-events.tf.json").write_bytes(candidate)
    saved=out/"approved-deployment-retention.tfplan";saved.write_bytes((folder/"deployment-retention.tfplan").read_bytes())
    require(p.digest(saved.read_bytes())==ctx["journal"]["plan_sha256"],"Exact binary copy differs")
    report={"source_commit":commit,"owner_approved":True,"approved_at_utc":approved.isoformat(),"plan_evidence":folder.name,
        "plan_manifest_sha256":ctx["plan_manifest_sha256"],"plan_sha256":ctx["journal"]["plan_sha256"],
        "candidate_sha256":p.digest(candidate),"apply_attempted":False,"apply_returned_zero":False,"apply_succeeded":False,
        "state_verified":False,"live_retention_verified":False,"source_reconciled":False,"final_noop":False,"formal_acceptance":False}
    reads=pulls=0
    def save():
        with (out/"results.json").open("w") as f:f.write(json.dumps(report,indent=2)+"\n");f.flush();os.fsync(f.fileno())
    def call(label,args,timeout=120):
        if not report["apply_attempted"]:d.time_gate(now(),approved)
        x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed; preserve evidence, never repeat an attempted apply")
        return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in OPS,"Unexpected direct metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager",
            "--no-paginate","--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def log(label):
        return aws(label,"logs","describe-log-groups","--log-group-name-prefix",e.GROUP)
    save()
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-retention-apply-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==e.FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw)
            (data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,e.FILE:p.digest(candidate)} and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["apply","-input=false","-no-color","-lock-timeout=60s","-parallelism=4",str(saved)]
            def terraform(label,argv,timeout=120):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["state","pull"],
                    ["show","-json",str(folder/"state-before.stdout")],["show","-json",str(saved)],
                    ["show","-json",str(out/"state-after.stdout")],args),"Unexpected Terraform operation")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout)
            candidate_guard()
            version=json.loads(terraform("version",["version","-json"]))
            require(version["terraform_version"]==ctx["version"]["terraform_version"]
                and version["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Tools or workspace changed")
            require(json.loads(terraform("canonical-before",["show","-json",str(folder/"state-before.stdout")]))==ctx["canonical"],
                    "Canonical baseline differs")
            decoded=json.loads(terraform("show-approved",["show","-json",str(saved)]))
            require(decoded==ctx["show"],"Saved plan re-decode differs");e.verify_plan(decoded,ctx["baseline"])
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            size=e.verify_live_log(log("log-before"),r.ca.canonical_values(ctx["canonical"])[e.ADDR])
            require(size==0,"Stored bytes rose since preview; new storage cost review required")
            candidate_guard();d.time_gate(now(),approved);fresh(folder,ctx["journal"],decoded,now(),start=True)
            require((d.END-now()).total_seconds()>=600 and p.digest(saved.read_bytes())==ctx["journal"]["plan_sha256"],
                    "Apply window or checksum differs")
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
            report["apply_attempted"]=True;save()
            print("Exact saved plan, fresh state and live 7-day setting verified. Applying only one approved setting.",flush=True)
            result=terraform("apply",args,420);report["apply_returned_zero"]=True;save()
            require(b"Apply complete! Resources: 0 added, 1 changed, 0 destroyed." in result,"Apply summary differs; never retry")
            report["apply_succeeded"]=True;save()
            after=json.loads(terraform("state-after",["state","pull"]))
            canon=json.loads(terraform("canonical-after",["show","-json",str(out/"state-after.stdout")]))
            actual=verify_post(before,after,decoded,ctx["canonical"],canon)
            newhead=head("state-head-after");p.verify_head(newhead,newhead,ctx["key"])
            require(newhead["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            report["state_verified"]=True;save()
            report["stored_bytes_after"]=verify_live_after(log("log-after"),actual[e.ADDR])
            candidate_guard();require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(live_retention_verified=True,managed=90,existing_noops=89,update_count=1)
            print("STAGE 7 LOG RETENTION APPLY PASS: live encrypted logs now 365 days; 89 unchanged, 90 identities preserved.")
            print("Source reconciliation and final preview pending. Do not run any other Terraform command.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; preserve private evidence, never repeat an attempted apply.",file=sys.stderr)
        sys.exit(1)
