"""Apply only the exact fresh saved CloudTrail multi-region and key policy preview."""
from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("multi_plan",HERE/"stage7-cloudtrail-multiregion-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
a,g,e,c,d,r,p,require=m.a,m.g,m.e,m.c,m.d,m.r,m.p,m.require
PLAN="stage7-cloudtrail-multiregion-plan-recovery-deiye2gw"
PLAN_COMMIT="5aa8a84c13882b6137bf86dae89751716a508b6d"
MARKER="stage7-cloudtrail-multiregion-apply-attempt.txt"
APPROVAL="APPLY-PROJECT1-CLOUDTRAIL-MULTIREGION"
LABELS=("version","workspace","validate","identity","state-head-before","state-before","plan","show","state-after","state-head-after")
OPS={("sts","get-caller-identity"),("s3api","head-object"),("cloudtrail","get-trail"),("cloudtrail","get-trail-status"),
    ("cloudtrail","get-event-selectors"),("kms","get-key-policy")}
MAX_READS=12

def fresh(folder,j,show,now,*,start=False):
    times=[r.ep.utc(j["observed_at_utc"]),r.ep.utc(show["timestamp"]),
        datetime.fromtimestamp((folder/"multiregion.tfplan").stat().st_mtime,timezone.utc)]
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=3600,"Original saved plan older than 60 minutes or invalid; no apply")
    if start:require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,"Less than ten minutes of original plan freshness remain")

def completed_plan(folder,root,repo,original_retention,original_key,now,*,check_age=True,original_trail=None):
    ctx=m.completed_final(root/m.FINAL,root,repo,original_retention,original_key,now)
    raw=(repo/"automation/terraform/workload"/m.FILE).read_bytes() if original_trail is None else original_trail
    candidate=m.candidate_source(raw)
    interrupted,im,ih=m.interrupted_plan(root/m.INTERRUPTED,root,ctx,candidate,now)
    folder=p.m.scope.checked_folder(folder,root,m.RECOVERY_PREFIX)
    marker=root/m.RECOVERY_MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==PLAN and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==PLAN
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json","multiregion.tfplan","results.json"}
            |{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact completed recovered multi-region plan required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    saved=folder/"multiregion.tfplan"
    require(j["source_commit"]==PLAN_COMMIT and j["owner_approved"] is True
        and j["plan_verified"] is True and j["state_unchanged_verified"] is True
        and all(j[k] is False for k in ("apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["archived_aws_reads"])==(3,2,6)
        and j["interrupted_plan"]==interrupted.name and j["interrupted_manifest_sha256"]==ih
        and j["final_evidence"]==ctx["final_folder"].name and j["final_manifest_sha256"]==ctx["final_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["final_journal"]["backend_sha256"]
        and p.digest(raw)==ctx["hashes"][m.FILE]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-cloudtrail.tf.json"]
        and (folder/"candidate-cloudtrail.tf.json").read_bytes()==candidate
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and saved.stat().st_size>0 and j["plan_sha256"]==mf[saved.name],"Completed plan journal/candidate/bin differs")
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Archived tools or identity differs")
    before=read("state-before");p.verify_state_same(ctx["state"],before);p.verify_state_same(before,read("state-after"))
    require(j["state_lineage"]==before["lineage"] and j["state_serial"]==before["serial"],"Plan state identity differs")
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    show=read("show");counts=m.verify_plan(show,ctx["final_show"],ctx["owner"]["Account"])
    require(all(j[k]==n for k,n in counts.items()),"Exact archived plan counts differ")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"]);planned=r.ep.utc(show["timestamp"])
    old=json.loads((interrupted/"results.json").read_text())
    require(r.ep.utc(old["observed_at_utc"])<=approved<=planned<=stamp<=now,"Plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    if check_age:fresh(folder,j,show,now,start=True)
    return {**ctx,"multiregion_plan_folder":folder,"multiregion_plan_manifest":mf,"multiregion_plan_journal":j,
        "multiregion_show":show,"multiregion_candidate":candidate,
        "multiregion_plan_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "multiregion_interrupted_folder":interrupted,"multiregion_interrupted_manifest":im}

def verify_post(before,after,show,canonical_before,canonical_after):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"Applied remote state version did not advance")
    original=g.values(canonical_before["values"],94);actual=g.values(canonical_after["values"],94);rows=g.rows(show,94)
    require(set(original)==set(actual)==set(rows),"Exact 94-resource inventory differs")
    for addr,row in rows.items():
        change=row["change"];old=original[addr];expected=change["after"];observed=actual[addr]
        require(all(observed.get(k)==old[k] for k in ("id","arn") if k in old),"Managed identity differs: "+addr)
        if addr==m.TRAIL:
            require(change["actions"]==["update"] and old["is_multi_region_trail"] is False
                and expected["is_multi_region_trail"] is True and observed==expected,"Exact enabled multi-region trail state differs")
        elif addr==m.KEY:
            require(change["actions"]==["update"] and {k:v for k,v in expected.items() if k!="policy"}
                =={k:v for k,v in observed.items() if k!="policy"},"Existing trail KMS fields differ")
            r.f.v.verify_policy(observed["policy"],expected["policy"])
        else:
            require(change["actions"]==["no-op"] and observed in (old,expected),"Other resource changed: "+addr)
    return actual

def verify_live_after(trail,status,selectors,key,ctx,actual):
    require(trail["Trail"].get("IsMultiRegionTrail") is True and status.get("IsLogging") is True,
        "Live multi-region logging not enabled")
    # Only the explicitly approved region toggle differs from original live verifier.
    adjusted={**trail,"Trail":{**trail["Trail"],"IsMultiRegionTrail":False}}
    m.verify_live(adjusted,status,selectors,key,{**ctx,"applied_actual":actual})

def main():
    require(len(sys.argv)==2,"Pass exact successful multi-region plan recovery folder")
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
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-multiregion-apply-*")),
            "Prior or uncertain apply; preserve evidence; never repeat")
    no_attempt();ctx=completed_plan(Path(sys.argv[1]),root,repo,original_retention,original_key,now())
    folder=ctx["multiregion_plan_folder"];candidate=ctx["multiregion_candidate"];pj=ctx["multiregion_plan_journal"];show=ctx["multiregion_show"]
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix();account=ctx["owner"]["Account"];actual=ctx["applied_actual"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==pj["backend_sha256"],"Protected backend checksum differs")
    def guard():
        c.verify_source(repo,retention_reconciled=True,accept_reconciled=True)
        tracked={Path(x).name for x in git("ls-files","--",rel+"/").decode().splitlines()
            if str(Path(x).parent)==rel and x.endswith((".tf",".tf.json",".terraform.lock.hcl"))}
        require(git("rev-parse","HEAD").decode().strip()==commit
            and tracked==set(hashes)=={x.name for x in tf.iterdir() if x.name.endswith((".tf",".tf.json",".terraform.lock.hcl"))}
            and all((tf/x).is_file() and not (tf/x).is_symlink() and p.digest((tf/x).read_bytes())==hashes[x] for x in tracked)
            and not any(x.name in ("terraform.tfvars","terraform.tfvars.json") or x.name.endswith((".auto.tfvars",".auto.tfvars.json")) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/".terraform/providers").is_dir() and not (tf/".terraform/providers").is_symlink()
            and not (tf/".terraform/modules").exists()
            and (not (tf/".terraform/environment").exists() or (tf/".terraform/environment").read_text().strip()=="default")
            and all(p.m.native.complete_manifest(ctx[k+"_folder"])==ctx[k+"_manifest"]
                for k in ("final","archived_review","recovery","interrupted","plan","multiregion_plan","multiregion_interrupted")),
            "Source/provider/backend or archived evidence differs")
    guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Apply ONLY exact fresh saved plan: existing multi-region trail flag and narrow trail-only KMS encryption context; 92 unchanged.")
    print("Keep exact two Project 1 S3 object selectors, logging active, no management events, global events, organization trail or region enablement.")
    print("No resources created/deleted/replaced, no new plan, event test, deployment or Project 2.")
    print("Existing data events may be captured in more regions; delivery, S3/KMS and CloudTrail charges may increase. Actual volume and bill unknown.")
    print("Same INR 4000 estimated allowance, not a hard cap; may exceed. No added allowance.")
    print("12 bounded metadata reads, two state pulls, one exact approved saved-plan apply and temporary lock.")
    print("Tracked source remains single-region until separate reconciliation. Do not run other Terraform commands.")
    require(input("Type "+APPROVAL+" to approve exact change and possible increased ongoing charges: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt();fresh(folder,pj,show,now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-multiregion-apply-",dir=root))
    print("Private CloudTrail multi-region apply evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    (out/"approved-workload.tfvars.json").write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-cloudtrail.tf.json").write_bytes(candidate);saved=out/"approved-multiregion.tfplan"
    saved.write_bytes((folder/"multiregion.tfplan").read_bytes())
    require(p.digest(saved.read_bytes())==pj["plan_sha256"],"Exact binary copy differs")
    reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "plan_evidence":folder.name,"plan_manifest_sha256":ctx["multiregion_plan_manifest_sha256"],"plan_sha256":pj["plan_sha256"],
        "candidate_sha256":p.digest(candidate),"apply_attempted":False,"apply_returned_zero":False,"apply_succeeded":False,
        "state_verified":False,"live_configuration_verified":False,"source_reconciled":False,"final_noop":False,
        "actual_post_change_delivery_verified":False,"formal_acceptance":False}
    def save():
        with (out/"results.json").open("w") as file:
            file.write(json.dumps(report,indent=2)+"\n");file.flush();os.fsync(file.fileno())
    def call(label,args,timeout=120):
        if not report["apply_attempted"]:d.time_gate(now(),approved)
        x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed; preserve evidence, never repeat an attempted apply");return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in OPS,"Unexpected metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def live(suffix):
        arn=actual[m.TRAIL]["arn"]
        return (aws("trail-"+suffix,"cloudtrail","get-trail","--name",arn),
            aws("trail-status-"+suffix,"cloudtrail","get-trail-status","--name",arn),
            aws("trail-selectors-"+suffix,"cloudtrail","get-event-selectors","--trail-name",arn),
            aws("key-policy-"+suffix,"kms","get-key-policy","--key-id",actual[m.KEY]["arn"],"--policy-name","default"))
    save()
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-multiregion-apply-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==m.FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,m.FILE:p.digest(candidate)} and (data/"terraform.tfstate").read_bytes()==backend_raw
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
            v=json.loads(terraform("version",["version","-json"]))
            require(v["terraform_version"]==ctx["version"]["terraform_version"] and v["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Tools or workspace differs")
            require(json.loads(terraform("canonical-before",["show","-json",str(folder/"state-before.stdout")]))==ctx["canonical"],
                "Canonical baseline differs")
            decoded=json.loads(terraform("show-approved",["show","-json",str(saved)]))
            require(decoded==show,"Exact saved binary re-decode differs");m.verify_plan(decoded,ctx["final_show"],account)
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            m.verify_live(*live("before"),ctx)
            candidate_guard();d.time_gate(now(),approved);fresh(folder,pj,show,now(),start=True)
            require((d.END-now()).total_seconds()>=600 and p.digest(saved.read_bytes())==pj["plan_sha256"],
                "Apply window or saved binary differs")
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            report["apply_attempted"]=True;save()
            print("Exact saved plan, live active single-region trail and protected state verified. Applying two approved updates once.",flush=True)
            result=terraform("apply",args,420);report["apply_returned_zero"]=True;save()
            require(b"Apply complete! Resources: 0 added, 2 changed, 0 destroyed." in result,"Apply summary differs; never retry")
            report["apply_succeeded"]=True;save()
            after=json.loads(terraform("state-after",["state","pull"]))
            canon=json.loads(terraform("canonical-after",["show","-json",str(out/"state-after.stdout")]))
            observed=verify_post(before,after,decoded,ctx["canonical"],canon)
            newhead=head("state-head-after");p.verify_head(newhead,newhead,ctx["key"])
            require(newhead["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            report["state_verified"]=True;save()
            verify_live_after(*live("after"),ctx,observed)
            candidate_guard();require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(live_configuration_verified=True,managed=94,existing_noops=92,update_count=2)
            print("STAGE 7 CLOUDTRAIL MULTI-REGION APPLY PASS: active multi-region trail, exact two S3 selectors and scoped KMS policy; 94 identities retained.")
            print("Source reconciliation, final no-op and post-change delivery still pending. Do not run other Terraform operations.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; preserve private evidence, never repeat an attempted apply.",file=sys.stderr);sys.exit(1)
