"""Exact retention source reconciliation and one final read-only 90-noop preview."""
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("retention_apply",HERE/"stage7-deployment-retention-apply.py")
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
e,c,d,r,p,require=a.e,a.c,a.d,a.r,a.p,a.require
APPLY="stage7-deployment-retention-apply-s36y3k0e"
APPLY_COMMIT="1720efc1a0d65e348c09c34e1f4b6613b7132bd9"
APPROVAL="VERIFY-PROJECT1-LOG-365-DAYS"
MARKER="stage7-deployment-retention-final-review-attempt.txt"
LABELS=("version","workspace","canonical-before","show-approved","identity","state-head-before",
        "state-before","log-before","apply","state-after","canonical-after","state-head-after","state-old-version","log-after")
MAX_READS=4

def completed_apply(folder,root,repo,original_source,now):
    ctx=a.completed_plan(root/a.PLAN,root,repo,now,check_age=False,original_source=original_source)
    folder=p.m.scope.checked_folder(folder,root,"stage7-deployment-retention-apply-")
    marker=root/a.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==APPLY and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==APPLY
            and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-deployment-events.tf.json",
                          "approved-deployment-retention.tfplan","results.json"}
                |{label+s for label in LABELS for s in (".stdout",".stderr")},
            "Exact successful retention apply evidence required")
    j=json.loads((folder/"results.json").read_text())
    require(j["source_commit"]==APPLY_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("apply_attempted","apply_returned_zero","apply_succeeded","state_verified","live_retention_verified"))
        and all(j[k] is False for k in ("source_reconciled","final_noop","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["managed"],j["existing_noops"],j["update_count"])==(6,2,90,89,1)
        and j["plan_evidence"]==a.PLAN and j["plan_manifest_sha256"]==ctx["plan_manifest_sha256"]
        and j["plan_sha256"]==ctx["journal"]["plan_sha256"]==mf["approved-deployment-retention.tfplan"]
        and j["candidate_sha256"]==mf["candidate-deployment-events.tf.json"]==p.digest(ctx["candidate"])
        and (folder/"candidate-deployment-events.tf.json").read_bytes()==ctx["candidate"]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and b"Apply complete! Resources: 0 added, 1 changed, 0 destroyed." in (folder/"apply.stdout").read_bytes(),
        "Archived retention apply result differs")
    read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"]
        and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-before")==ctx["canonical"] and read("show-approved")==ctx["show"],
        "Archived tools, identity, or exact saved plan differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["journal"]["observed_at_utc"])<=approved<=stamp<=now,"Apply chronology differs")
    d.time_gate(approved,approved);a.fresh(ctx["folder"],ctx["journal"],ctx["show"],approved,start=True)
    before=read("state-before");p.verify_state_same(ctx["state"],before)
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"])
    require(e.verify_live_log(read("log-before"),r.ca.canonical_values(ctx["canonical"])[e.ADDR])==0,"Original live log differs")
    after=read("state-after");canonical=read("canonical-after")
    actual=a.verify_post(before,after,ctx["show"],ctx["canonical"],canonical)
    head=read("state-head-after");p.verify_head(head,head,ctx["key"])
    require(head["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
    p.verify_head(ctx["head"],read("state-old-version"),ctx["key"])
    require(a.verify_live_after(read("log-after"),actual[e.ADDR])==j["stored_bytes_after"],"Archived live retention differs")
    return {**ctx,"apply_folder":folder,"apply_manifest":mf,"apply_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "apply_journal":j,"state":after,"canonical":canonical,"head":head,
        "hashes":{**ctx["hashes"],e.FILE:p.digest(ctx["candidate"])}}

def verify_noop(show,ctx):
    require(show.get("complete") is True and show.get("errored") is False
            and not show.get("deferred_changes") and not show.get("action_invocations")
            and all(not x.get("previous_address") and not x.get("deposed") for x in show["resource_changes"]),
            "Final plan incomplete or moved resources")
    old=e.managed(ctx["show"]);rows=e.managed(show);canonical=r.ca.canonical_values(ctx["canonical"])
    require(set(old)==set(rows)==set(canonical) and show["variables"]==ctx["show"]["variables"]
        and show.get("output_changes",{})==ctx["show"].get("output_changes",{}),
        "Final scope or variables/outputs differ")
    require(e.keyed([x for x in show["resource_changes"] if x["mode"]!="managed"])
            ==e.keyed([x for x in ctx["show"]["resource_changes"] if x["mode"]!="managed"]),
            "Nonmanaged changes differ")
    prior=e.values(show["prior_state"]["values"]);planned=e.values(show["planned_values"])
    mirrors={}
    for address,item in rows.items():
        change=item["change"];actual=canonical[address];known=old[address]["change"]["after"]
        require(change["actions"]==["no-op"] and change["before"]==change["after"]==prior[address]==planned[address]
            and change["before"] in (actual,known) and not change.get("importing") and not change.get("replace_paths")
            and not r.f.cp.unknown(change.get("after_unknown")),"Final plan changed resource: "+address)
        if actual!=change["before"]:mirrors[address]=(actual,change["before"])
        if address==e.ADDR:
            require(change["before"]==actual==known and actual["retention_in_days"]==365,"Final retention differs")
    drift=e.keyed(show.get("resource_drift",[]))
    require(set(drift)<=set(mirrors),"New unexpected refresh drift")
    for address,z in drift.items():
        before,after=mirrors[address];chg=z["change"]
        require(chg["actions"]==["update"] and chg["before"]==before and chg["after"]==after,
            "New unexpected drift value")
    return sorted(mirrors)

def main():
    require(len(sys.argv)==2,"Pass exact successful deployment log retention apply evidence folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    d.time_gate(now());c.verify_source(repo,retention_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
               AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip()
    original=git("show",a.PLAN_COMMIT+":automation/terraform/workload/"+e.FILE)
    ctx=completed_apply(Path(sys.argv[1]),root,repo,original,now())
    require((tf/e.FILE).read_bytes()==ctx["candidate"],"Reconciled tracked source differs from exact applied candidate")
    account=ctx["owner"]["Account"];backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(not backend.is_symlink() and p.digest(backend_raw)==ctx["journal"]["backend_sha256"],"Backend metadata differs")
    rel=tf.relative_to(repo).as_posix();hashes=ctx["hashes"]
    def guard():
        c.verify_source(repo,retention_reconciled=True)
        tracked={Path(x).name for x in git("ls-files","--",rel+"/").decode().splitlines()
                 if str(Path(x).parent)==rel and x.endswith((".tf",".tf.json",".terraform.lock.hcl"))}
        require(git("rev-parse","HEAD").decode().strip()==commit and tracked==set(hashes)
            and {x.name for x in tf.iterdir() if x.name.endswith((".tf",".tf.json",".terraform.lock.hcl"))}==tracked
            and all((tf/x).is_file() and not (tf/x).is_symlink() and p.digest((tf/x).read_bytes())==hashes[x] for x in tracked)
            and not any(x.name in ("terraform.tfvars","terraform.tfvars.json") or x.name.endswith((".auto.tfvars",".auto.tfvars.json")) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/".terraform/providers").is_dir() and not (tf/".terraform/providers").is_symlink()
            and not (tf/".terraform/modules").exists()
            and (not (tf/".terraform/environment").exists() or (tf/".terraform/environment").read_text().strip()=="default")
            and p.m.native.complete_manifest(ctx["folder"])==ctx["manifest"]
            and p.m.native.complete_manifest(ctx["apply_folder"])==ctx["apply_manifest"]
            and p.digest((ctx["apply_folder"]/"checksums.txt").read_bytes())==ctx["apply_manifest_sha256"],
            "Source, provider, backend or historical evidence differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-deployment-retention-final-review-*")),
            "Prior or uncertain final review; preserve evidence")
    guard();no_attempt()
    print("STAGE 7 LOG RETENTION SOURCE RECONCILIATION PASS: exactly 365 days in Git and verified applied state.")
    require(sys.stdin.isatty(),"Use interactive terminal")
    print("Read-only final check: 4 exact metadata reads, 2 state pulls, pinned Terraform preview and temporary lock.")
    print("Expected all 90 resources unchanged. No apply, deployment, new resources or Project 2 changes.")
    print("Same INR 4000 estimate, not a hard cap. No additional cost allowance.")
    require(input("Type "+APPROVAL+" to approve final preview: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-deployment-retention-final-review-",dir=root))
    print("Private log retention final evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    saved=out/"retention-noop.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
            "apply_evidence":ctx["apply_folder"].name,"apply_manifest_sha256":ctx["apply_manifest_sha256"],
            "plan_manifest_sha256":ctx["plan_manifest_sha256"],"source_candidate_sha256":p.digest(ctx["candidate"]),
            "source_reconciled":True,"final_noop":False,"state_unchanged_verified":False,"live_retention_verified":False,
            "apply_attempted":False,"aws_mutations":False,"formal_acceptance":False}
    def call(label,args,timeout=120):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed or unexpected changes; no apply");return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in a.OPS,"Unexpected metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode","-parallelism=4",
          "-var-file="+str(vf),"-out="+str(saved)]
    def terraform(label,argv,timeout=120):
        nonlocal pulls
        require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
            ["show","-json",str(ctx["apply_folder"]/"state-after.stdout")],["show","-json",str(saved)],args),"Unexpected Terraform action")
        if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
        return call(label,["terraform","-chdir="+str(tf),*argv],timeout)
    try:
        version=json.loads(terraform("version",["version","-json"]))
        require(version["terraform_version"]==ctx["version"]["terraform_version"]
            and version["provider_selections"]==ctx["version"]["provider_selections"]
            and terraform("workspace",["workspace","show"]).strip()==b"default","Tools or workspace differs")
        valid=json.loads(terraform("validate",["validate","-json"]))
        require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Source validation failed")
        require(json.loads(terraform("canonical-enabled",["show","-json",str(ctx["apply_folder"]/"state-after.stdout")]))==ctx["canonical"],
                "Applied state re-decode differs")
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
        identity=aws("identity","sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
        p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
        before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
        report["stored_bytes"]=a.verify_live_after(aws("log","logs","describe-log-groups","--log-group-name-prefix",e.GROUP),
                       r.ca.canonical_values(ctx["canonical"])[e.ADDR])
        report["live_retention_verified"]=True
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        terraform("plan",args,420)
        show=json.loads(terraform("show",["show","-json",str(saved)]))
        report["reviewed_metadata_mirrors"]=verify_noop(show,ctx)
        p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
        p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
        guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=90,
            plan_sha256=p.digest(saved.read_bytes()),backend_sha256=p.digest(backend_raw),tracked_source_hashes=hashes)
        print("STAGE 7 LOG RETENTION FINAL PASS: encrypted logs 365 days, Git matches AWS, all 90 managed no-ops.")
        print("Protected state unchanged; no new AWS changes. Other Stage 7 controls remain pending.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; no apply; preserve evidence.",file=sys.stderr);sys.exit(1)
