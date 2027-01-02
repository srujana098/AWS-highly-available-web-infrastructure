"""Apply only the exact fresh corrected one-resource trail plan."""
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
spec=importlib.util.spec_from_file_location("corrected_plan",HERE/"stage7-cloudtrail-multiregion-corrected-plan.py")
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
u,m,a,g,e,c,d,r,p,require=q.u,q.m,q.a,q.g,q.e,q.c,q.d,q.r,q.p,q.require
PLAN="stage7-cloudtrail-multiregion-corrected-plan-recovery-ugtht0t1"
PLAN_COMMIT="3fc96f5b2dca6d585b3b0d79c1c445957489404e"
MARKER="stage7-cloudtrail-multiregion-corrected-apply-attempt.txt"
APPROVAL="APPLY-PROJECT1-MULTIREGION-REQUIRED-GLOBAL-FLAG"
LABELS=("version","workspace","validate","identity","state-head-before","state-old-version","state-before","canonical-partial",
        "trail","trail-status","trail-selectors","key-policy","plan","show","state-after","state-head-after")
MAX_READS=12

def fresh(folder,j,show,now,*,start=False):
    times=[r.ep.utc(j["observed_at_utc"]),r.ep.utc(show["timestamp"]),
        datetime.fromtimestamp((folder/"corrected-multiregion.tfplan").stat().st_mtime,timezone.utc)]
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=3600,"Original corrected plan older than 60 minutes or invalid; no apply")
    if start:require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,"Less than ten minutes of corrected plan freshness remain")

def completed_plan(folder,root,repo,original_retention,original_key,now,*,check_age=True,original_trail=None):
    ctx=u.completed_plan(root/u.PLAN,root,repo,original_retention,original_key,now,check_age=False,original_trail=original_trail)
    failed,fm,fj=q.failed_apply(root/q.FAILED,root,ctx,now)
    raw=(repo/"automation/terraform/workload"/m.FILE).read_bytes() if original_trail is None else original_trail
    candidate=q.candidate_source(raw)
    prior,pm,pj,head,state,canon=q.interrupted_corrected_plan(root/q.INTERRUPTED,root,ctx,failed,candidate,now)
    folder=p.m.scope.checked_folder(folder,root,q.RECOVERY_PREFIX)
    marker=root/q.RECOVERY_MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==PLAN and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==PLAN
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json","corrected-multiregion.tfplan","results.json"}
            |{label+s for label in LABELS for s in (".stdout",".stderr")},"Exact completed corrected plan archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    saved=folder/"corrected-multiregion.tfplan"
    require(j["source_commit"]==PLAN_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("partial_state_verified","live_configuration_verified","plan_verified","state_unchanged_verified","reported_state_region_flag"))
        and all(j[k] is False for k in ("apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(8,2)
        and j["failed_apply_evidence"]==failed.name and j["failed_apply_manifest_sha256"]==p.digest((failed/"checksums.txt").read_bytes())
        and j["plan_evidence"]==ctx["multiregion_plan_folder"].name and j["plan_manifest_sha256"]==ctx["multiregion_plan_manifest_sha256"]
        and j["interrupted_corrected_plan"]==prior.name and j["interrupted_corrected_manifest_sha256"]==p.digest((prior/"checksums.txt").read_bytes())
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["multiregion_plan_journal"]["backend_sha256"]
        and p.digest(raw)==ctx["hashes"][m.FILE]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-cloudtrail.tf.json"]
        and (folder/"candidate-cloudtrail.tf.json").read_bytes()==candidate
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and saved.stat().st_size>0 and j["plan_sha256"]==mf[saved.name],"Corrected plan journal/candidate/bin differs")
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Archived tools or identity differs")
    before=read("state-before");p.verify_state_same(state,before);p.verify_state_same(before,read("state-after"))
    require(j["state_lineage"]==before["lineage"] and j["state_serial"]==before["serial"] and read("canonical-partial")==canon,"Partial state identity differs")
    for label in ("state-head-before","state-head-after"):p.verify_head(head,read(label),ctx["key"])
    p.verify_head(ctx["head"],read("state-old-version"),ctx["key"])
    observed=q.verify_partial(before,canon,ctx,allow_reported_trail_flag=True)
    m.verify_live(read("trail"),read("trail-status"),read("trail-selectors"),read("key-policy"),{**ctx,"applied_actual":observed})
    show=read("show");counts=q.verify_corrected_plan(show,ctx,canon)
    require(all(j[k]==n for k,n in counts.items()),"Corrected archived plan counts differ")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"]);planned=r.ep.utc(show["timestamp"])
    require(r.ep.utc(pj["observed_at_utc"])<=approved<=planned<=stamp<=now,"Corrected plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    if check_age:fresh(folder,j,show,now,start=True)
    return {**ctx,"corrected_plan_folder":folder,"corrected_plan_manifest":mf,"corrected_plan_journal":j,
        "corrected_show":show,"corrected_candidate":candidate,"corrected_plan_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "corrected_interrupted_folder":prior,"corrected_interrupted_manifest":pm,"failed_apply_folder":failed,"failed_apply_manifest":fm,
        "partial_state":state,"partial_canonical":canon,"partial_head":head,"partial_actual":observed}

def verify_post(before,after,show,canonical_before,canonical_after):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"Applied state version did not advance")
    original=g.values(canonical_before["values"],94);actual=g.values(canonical_after["values"],94);rows=g.rows(show,94)
    require(set(original)==set(actual)==set(rows),"Exact 94-resource inventory differs")
    for addr,row in rows.items():
        ch=row["change"];old=original[addr];expected=ch["after"];observed=actual[addr]
        require(all(observed.get(k)==old[k] for k in ("id","arn") if k in old),"Managed identity differs: "+addr)
        if addr==m.TRAIL:
            require(ch["actions"]==["update"] and ch["before"]["is_multi_region_trail"] is False
                and ch["before"]["include_global_service_events"] is False
                and expected=={**ch["before"],"is_multi_region_trail":True,"include_global_service_events":True}
                and observed==expected and observed["enable_logging"] is True,"Exact active corrected trail state differs")
        else:
            require(ch["actions"]==["no-op"] and observed in (old,expected),"Other resource changed: "+addr)
    return actual

def verify_live_after(trail,status,selectors,key,ctx,actual):
    require(trail["Trail"].get("IsMultiRegionTrail") is True and trail["Trail"].get("IncludeGlobalServiceEvents") is True
        and status.get("IsLogging") is True,"Live corrected region/global flags and logging not enabled")
    # Only the two explicitly approved flags differ. Exact advanced Data-only
    # selectors and all other original trail constraints still checked directly.
    adjusted={**trail,"Trail":{**trail["Trail"],"IsMultiRegionTrail":False,"IncludeGlobalServiceEvents":False}}
    m.verify_live(adjusted,status,selectors,key,{**ctx,"applied_actual":actual})

def main():
    require(len(sys.argv)==2,"Pass exact successful corrected multi-region plan recovery folder")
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
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-multiregion-corrected-apply-*")),
            "Prior or uncertain corrected apply; preserve evidence; never repeat")
    no_attempt();ctx=completed_plan(Path(sys.argv[1]),root,repo,original_retention,original_key,now())
    folder=ctx["corrected_plan_folder"];candidate=ctx["corrected_candidate"];pj=ctx["corrected_plan_journal"];show=ctx["corrected_show"]
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix();account=ctx["owner"]["Account"];actual=ctx["partial_actual"]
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
                for k in ("final","archived_review","recovery","interrupted","plan","multiregion_plan","multiregion_interrupted",
                    "failed_apply","corrected_interrupted","corrected_plan")),"Source/provider/backend or exact archive differs")
    guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Apply ONLY corrected exact fresh saved plan: existing trail multi-region and required global-service flags ON; 93 others unchanged.")
    print("KMS policy already updated; no new key policy change. Exact two-bucket Data-only advanced selectors remain; no Management selector.")
    print("No organization trail, region enablement, create/delete/replace, event test, new plan, deployment or Project 2.")
    print("Possible ongoing CloudTrail/S3/KMS charges from matching events in additional regions. Actual volume and account bill unknown.")
    print("Same INR 4000 estimate, not a hard cap; may exceed. No additional allowance.")
    print("12 bounded metadata reads, two protected state pulls, one exact saved-plan apply/temporary lock.")
    print("Tracked source still original until precise reconciliation; do not run other Terraform operations.")
    require(input("Type "+APPROVAL+" to approve exact two trail flags and possible ongoing charges: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt();fresh(folder,pj,show,now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-multiregion-corrected-apply-",dir=root))
    print("Private corrected CloudTrail apply evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    (out/"approved-workload.tfvars.json").write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-cloudtrail.tf.json").write_bytes(candidate);saved=out/"approved-corrected-multiregion.tfplan"
    saved.write_bytes((folder/"corrected-multiregion.tfplan").read_bytes())
    require(p.digest(saved.read_bytes())==pj["plan_sha256"],"Exact corrected binary copy differs")
    reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "plan_evidence":folder.name,"plan_manifest_sha256":ctx["corrected_plan_manifest_sha256"],"plan_sha256":pj["plan_sha256"],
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
        reads+=1;require(reads<=MAX_READS and (service,op) in u.OPS,"Unexpected metadata read")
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
        with tempfile.TemporaryDirectory(prefix="stage7-corrected-multiregion-apply-candidate-",dir=root) as tmp:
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
                    ["show","-json",str(out/"state-after.stdout")],args),"Unexpected Terraform action")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout)
            candidate_guard()
            v=json.loads(terraform("version",["version","-json"]))
            require(v["terraform_version"]==ctx["version"]["terraform_version"] and v["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differs")
            require(json.loads(terraform("canonical-before",["show","-json",str(folder/"state-before.stdout")]))==ctx["partial_canonical"],
                "Partial canonical baseline differs")
            decoded=json.loads(terraform("show-approved",["show","-json",str(saved)]))
            require(decoded==show,"Exact corrected saved binary differs");q.verify_corrected_plan(decoded,ctx,ctx["partial_canonical"])
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["partial_head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["partial_state"],before)
            m.verify_live(*live("before"),{**ctx,"applied_actual":actual})
            candidate_guard();d.time_gate(now(),approved);fresh(folder,pj,show,now(),start=True)
            require((d.END-now()).total_seconds()>=600 and p.digest(saved.read_bytes())==pj["plan_sha256"],
                "Apply window or saved binary differs")
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            report["apply_attempted"]=True;save()
            print("Exact corrected plan and active single-region live trail, narrow key policy and protected partial state verified. Applying one existing trail update.",flush=True)
            result=terraform("apply",args,420);report["apply_returned_zero"]=True;save()
            require(b"Apply complete! Resources: 0 added, 1 changed, 0 destroyed." in result,"Apply summary differs; never retry")
            report["apply_succeeded"]=True;save()
            after=json.loads(terraform("state-after",["state","pull"]));canon=json.loads(terraform("canonical-after",["show","-json",str(out/"state-after.stdout")]))
            observed=verify_post(before,after,decoded,ctx["partial_canonical"],canon)
            newhead=head("state-head-after");p.verify_head(newhead,newhead,ctx["key"])
            require(newhead["VersionId"]!=ctx["partial_head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["partial_head"],head("state-old-version","--version-id",ctx["partial_head"]["VersionId"]),ctx["key"])
            report["state_verified"]=True;save()
            verify_live_after(*live("after"),ctx,observed)
            candidate_guard();require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(live_configuration_verified=True,managed=94,existing_noops=93,update_count=1)
            print("STAGE 7 CORRECTED MULTI-REGION APPLY PASS: active trail, both required flags ON, exact two S3 Data selectors; 94 identities retained.")
            print("Source reconciliation, final no-op and post-change actual delivery remain pending. Do not run other Terraform commands.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; preserve private evidence, never repeat an attempted apply.",file=sys.stderr);sys.exit(1)
