"""Recover the known partial apply and preview only the required two trail flags."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("multi_apply",HERE/"stage7-cloudtrail-multiregion-apply.py")
u=importlib.util.module_from_spec(spec);spec.loader.exec_module(u)
m,a,g,e,c,d,r,p,require=u.m,u.a,u.g,u.e,u.c,u.d,u.r,u.p,u.require
FAILED="stage7-cloudtrail-multiregion-apply-kuq79cwb"
FAILED_COMMIT="7a4d85e38d4d4fc9853d4aa2d862ce61fd0eebca"
MARKER="stage7-cloudtrail-multiregion-corrected-plan-attempt.txt"
APPROVAL="PLAN-PROJECT1-MULTIREGION-REQUIRED-GLOBAL-FLAG"
LABELS=("version","workspace","canonical-before","show-approved","identity","state-head-before","state-before",
        "trail-before","trail-status-before","trail-selectors-before","key-policy-before","apply")
MAX_READS=8
INTERRUPTED="stage7-cloudtrail-multiregion-corrected-plan-6nsmgtdh"
INTERRUPTED_COMMIT="504694409a16a7e26f0264906978e26eb5133cee"
RECOVERY_MARKER="stage7-cloudtrail-multiregion-corrected-plan-recovery-attempt.txt"
RECOVERY_PREFIX="stage7-cloudtrail-multiregion-corrected-plan-recovery-"
RECOVERY_APPROVAL="RECOVER-PROJECT1-MULTIREGION-STATE-FLAG-PLAN"
INTERRUPTED_LABELS=("version","workspace","validate","identity","state-head-before","state-old-version","state-before","canonical-partial")
ERROR=b"InvalidParameterCombinationException: Multi-Region trail must include global service events."

def candidate_source(raw):
    candidate=m.candidate_source(raw)
    require(candidate.count(b'"include_global_service_events": false,')==1,"Exact original global-service flag required")
    original=json.loads(candidate);desired=deepcopy(original)
    desired["resource"]["aws_cloudtrail"]["stage7_object_audit"]["include_global_service_events"]=True
    result=candidate.replace(b'"include_global_service_events": false,',b'"include_global_service_events": true,')
    require(json.loads(result)==desired,"Only mandatory global-service flag may additionally change")
    return result

def failed_apply(folder,root,ctx,now):
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-multiregion-apply-")
    marker=root/u.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==FAILED and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==FAILED
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json","approved-multiregion.tfplan","results.json"}
            |{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact partial failed apply evidence required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==FAILED_COMMIT and j["owner_approved"] is True and j["apply_attempted"] is True
        and all(j[k] is False for k in ("apply_returned_zero","apply_succeeded","state_verified","live_configuration_verified",
            "source_reconciled","final_noop","actual_post_change_delivery_verified","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(6,1)
        and j["plan_evidence"]==ctx["multiregion_plan_folder"].name
        and j["plan_manifest_sha256"]==ctx["multiregion_plan_manifest_sha256"]
        and j["plan_sha256"]==ctx["multiregion_plan_journal"]["plan_sha256"]==mf["approved-multiregion.tfplan"]
        and j["candidate_sha256"]==p.digest(ctx["multiregion_candidate"])==mf["candidate-cloudtrail.tf.json"]
        and (folder/"candidate-cloudtrail.tf.json").read_bytes()==ctx["multiregion_candidate"]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n",
        "Exact failed apply journal/candidate differs")
    stdout=(folder/"apply.stdout").read_bytes();stderr=(folder/"apply.stderr").read_bytes()
    completed=[line for line in stdout.splitlines() if b"Modifications complete" in line]
    require(len(completed)==1 and completed[0].startswith(b"aws_kms_key.stage7_cloudtrail: Modifications complete")
        and b"aws_cloudtrail.stage7_object_audit: Modifying..." in stdout
        and ERROR in stderr and b"operation error CloudTrail: UpdateTrail" in stderr,
        "Original failure is not the exact one successful key update and required global-service parameter error")
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-before")==ctx["canonical"] and read("show-approved")==ctx["multiregion_show"],"Original tools/state/plan differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["multiregion_plan_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Apply chronology differs")
    d.time_gate(approved,approved)
    u.fresh(ctx["multiregion_plan_folder"],ctx["multiregion_plan_journal"],ctx["multiregion_show"],approved,start=True)
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"]);p.verify_state_same(ctx["state"],read("state-before"))
    m.verify_live(read("trail-before"),read("trail-status-before"),read("trail-selectors-before"),read("key-policy-before"),ctx)
    return folder,mf,j

def verify_partial(state,canon,ctx,*,allow_reported_trail_flag=False):
    before=ctx["state"];learned=ctx["multiregion_show"]
    require(state["lineage"]==before["lineage"] and state["serial"]>before["serial"],"Expected partial state advancement missing")
    original=g.values(ctx["canonical"]["values"],94);actual=g.values(canon["values"],94);rows=g.rows(learned,94)
    require(set(original)==set(actual)==set(rows),"Partial apply changed managed inventory")
    for addr,row in rows.items():
        ch=row["change"];old=original[addr];new=actual[addr]
        require(all(new.get(k)==old[k] for k in ("id","arn") if k in old),"Resource identity differs: "+addr)
        if addr==m.KEY:
            require(ch["actions"]==["update"] and {k:v for k,v in new.items() if k!="policy"}
                =={k:v for k,v in ch["after"].items() if k!="policy"},"Unexpected partial key state")
            r.f.v.verify_policy(new["policy"],ch["after"]["policy"])
        elif addr==m.TRAIL:
            expected=old if not allow_reported_trail_flag else {**old,"is_multi_region_trail":True}
            require(ch["actions"]==["update"] and old==ch["before"] and old["is_multi_region_trail"] is False
                and new==expected and new["enable_logging"] is True and new["include_global_service_events"] is False,
                "Only exact reviewed trail state representation may differ")
        else:
            require(ch["actions"]==["no-op"] and new in (old,ch["before"]),"Another resource changed: "+addr)
    return actual

def verify_corrected_plan(show,ctx,partial_canon):
    baseline=ctx["multiregion_show"];old=g.rows(baseline,94);new=g.rows(show,94)
    actual=g.values(partial_canon["values"],94);prior=g.values(show["prior_state"]["values"],94);planned=g.values(show["planned_values"],94)
    require(show.get("applyable") is True and show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(z.get("previous_address") or z.get("deposed") for z in show["resource_changes"])
        and show["variables"]==baseline["variables"] and show.get("output_changes",{})==baseline.get("output_changes",{})
        and e.keyed([z for z in show["resource_changes"] if z["mode"]!="managed"])
        ==e.keyed([z for z in baseline["resource_changes"] if z["mode"]!="managed"])
        and set(old)==set(new)==set(actual)==set(prior)==set(planned),"Corrected plan scope differs")
    mirrors={}
    for addr,row in new.items():
        ch=row["change"];prev=old[addr]["change"];value=actual[addr];before=ch["before"];after=ch["after"]
        require(before==prior[addr] and after==planned[addr] and not ch.get("replace_paths")
            and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),"Unexpected corrected-plan row: "+addr)
        allowed=prev["after"] if addr==m.KEY else prev["before"]
        require(before in (value,allowed),"Unexpected refresh difference: "+addr)
        if value!=before:mirrors[addr]=(value,before)
        if addr==m.TRAIL:
            require(ch["actions"]==["update"] and before["enable_logging"] is True and before["is_multi_region_trail"] is False
                and before["include_global_service_events"] is False and before["is_organization_trail"] is False
                and after=={**before,"is_multi_region_trail":True,"include_global_service_events":True},
                "Only mandatory two existing trail flags may change")
        else:
            require(ch["actions"]==["no-op"] and before==after,"Other resource planned change: "+addr)
    drift=e.keyed(show.get("resource_drift",[]))
    require(set(drift)<=set(mirrors),"Unexpected corrected plan resource drift")
    for addr,z in drift.items():
        ch=z["change"];before,after=mirrors[addr]
        require(z.get("mode")=="managed" and ch["actions"]==["update"] and ch["before"]==before and ch["after"]==after
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),
            "Unexpected drift record: "+addr)
    return {"update_count":1,"existing_noops":93,"create_count":0,"delete_count":0,"replacement_count":0,
        "reviewed_metadata_mirrors":sorted(mirrors)}

def interrupted_corrected_plan(prior,root,ctx,failed_folder,candidate,now):
    prior=p.m.scope.checked_folder(prior,root,"stage7-cloudtrail-multiregion-corrected-plan-")
    marker=root/MARKER;mf=p.m.native.complete_manifest(prior)
    require(prior.name==INTERRUPTED and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==INTERRUPTED
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json","results.json"}
            |{label+s for label in INTERRUPTED_LABELS for s in (".stdout",".stderr")},
        "Exact interrupted corrected plan archive required; no prior preview")
    j=json.loads((prior/"results.json").read_text());read=lambda label:json.loads((prior/(label+".stdout")).read_text())
    require(j["source_commit"]==INTERRUPTED_COMMIT and j["owner_approved"] is True
        and all(j[k] is False for k in ("partial_state_verified","live_configuration_verified","plan_verified","state_unchanged_verified","apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(3,1)
        and j["failed_apply_evidence"]==failed_folder.name
        and j["failed_apply_manifest_sha256"]==p.digest((failed_folder/"checksums.txt").read_bytes())
        and j["plan_evidence"]==ctx["multiregion_plan_folder"].name
        and j["plan_manifest_sha256"]==ctx["multiregion_plan_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["multiregion_plan_journal"]["backend_sha256"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-cloudtrail.tf.json"]
        and (prior/"candidate-cloudtrail.tf.json").read_bytes()==candidate
        and json.loads((prior/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (prior/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n","Exact interrupted corrected journal differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    failed_j=json.loads((failed_folder/"results.json").read_text())
    require(r.ep.utc(failed_j["observed_at_utc"])<=approved<=stamp<=now,"Interrupted corrected chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (prior/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Interrupted tools or identity differs")
    head=read("state-head-before");p.verify_head(head,head,ctx["key"])
    require(head["VersionId"]!=ctx["head"]["VersionId"],"Partial state version missing")
    p.verify_head(ctx["head"],read("state-old-version"),ctx["key"])
    state=read("state-before");canon=read("canonical-partial")
    verify_partial(state,canon,ctx,allow_reported_trail_flag=True)
    return prior,mf,j,head,state,canon

def main():
    recover=len(sys.argv)==4 and sys.argv[2]=="--recover"
    require(len(sys.argv)==2 or recover,"Pass failed apply folder; optional --recover exact interrupted corrected plan folder")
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
    ctx=u.completed_plan(root/u.PLAN,root,repo,original_retention,original_key,now(),check_age=False)
    folder,mf,j=failed_apply(Path(sys.argv[1]),root,ctx,now())
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix();account=ctx["owner"]["Account"];actual=ctx["applied_actual"]
    raw=(tf/m.FILE).read_bytes();candidate=candidate_source(raw)
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["multiregion_plan_journal"]["backend_sha256"],"Protected backend checksum differs")
    prior=interrupted_corrected_plan(Path(sys.argv[3]),root,ctx,folder,candidate,now()) if recover else None
    marker_name=RECOVERY_MARKER if prior else MARKER
    prefix=RECOVERY_PREFIX if prior else "stage7-cloudtrail-multiregion-corrected-plan-"
    approval=RECOVERY_APPROVAL if prior else APPROVAL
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
            and p.m.native.complete_manifest(folder)==mf
            and all(p.m.native.complete_manifest(ctx[k+"_folder"])==ctx[k+"_manifest"]
                for k in ("final","archived_review","recovery","interrupted","plan","multiregion_plan","multiregion_interrupted")),
            "Source/provider/backend or archived evidence differs")
        if prior:require(p.m.native.complete_manifest(prior[0])==prior[1],"Interrupted corrected archive differs")
    def no_attempt():
        marker=root/marker_name
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob(prefix+"*")),
            "Prior or uncertain corrected plan; preserve evidence")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Original apply partly completed: exact KMS context update returned success; AWS rejected trail update requiring global-service flag.")
    print("Read-only partial-state recovery, then PLAN ONLY: mandatory global-service flag and multi-region flag on one existing trail.")
    print("Exact advanced Data-only S3 object selectors for the same two Project 1 buckets stay intact; no management selector, organization trail or new regions.")
    print("Expected one trail update, 93 unchanged, zero creations/deletions/replacements. No apply, new event test or deployment.")
    print("Eight metadata reads, two state pulls, one pinned preview/temporary lock; same INR 4000 estimate, not a cap.")
    print("Separate later approval required for actual changed settings and any future charges; original failed apply will never be repeated.")
    if prior:print("Prior interrupted state shows exact region flag true despite AWS rejected update. Require fresh direct live single-region proof and exact refresh correction.")
    require(input("Type "+approval+" to approve partial recovery and corrected PLAN ONLY: ").strip()==approval,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix=prefix,dir=root))
    print("Private corrected multi-region plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-cloudtrail.tf.json").write_bytes(candidate);saved=out/"corrected-multiregion.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "failed_apply_evidence":folder.name,"failed_apply_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "plan_evidence":ctx["multiregion_plan_folder"].name,"plan_manifest_sha256":ctx["multiregion_plan_manifest_sha256"],
        "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),"candidate_sha256":p.digest(candidate),
        "partial_state_verified":False,"live_configuration_verified":False,"plan_verified":False,
        "state_unchanged_verified":False,"apply_attempted":False,"aws_mutations":False,"formal_acceptance":False}
    if prior:report.update(interrupted_corrected_plan=prior[0].name,
        interrupted_corrected_manifest_sha256=p.digest((prior[0]/"checksums.txt").read_bytes()),reported_state_region_flag=True)
    def call(label,args,timeout=120,code=0):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==code,label+" failed or unexpected result; preserve evidence");return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in u.OPS,"Unexpected metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def enough_time():
        d.time_gate(now(),approved);require((d.END-now()).total_seconds()>=600 and (now()-approved).total_seconds()<=3000,"Less than ten minutes left")
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-multiregion-corrected-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==m.FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,m.FILE:p.digest(candidate)} and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
            def terraform(label,argv,timeout=120,code=0):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
                    ["show","-json",str(out/"state-before.stdout")],["show","-json",str(saved)],args),"Unexpected Terraform action")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout,code)
            candidate_guard()
            v=json.loads(terraform("version",["version","-json"]))
            require(v["terraform_version"]==ctx["version"]["terraform_version"] and v["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Tools or workspace differs")
            valid=json.loads(terraform("validate",["validate","-json"]))
            require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Candidate validation failed")
            candidate_guard();enough_time()
            fd=os.open(root/marker_name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            current=head("state-head-before");p.verify_head(current,current,ctx["key"])
            require(current["VersionId"]!=ctx["head"]["VersionId"],"Partial state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]))
            canon=json.loads(terraform("canonical-partial",["show","-json",str(out/"state-before.stdout")]))
            if prior:
                p.verify_head(prior[3],current,ctx["key"]);p.verify_state_same(prior[4],before)
                require(canon==prior[5],"Prior observed exact partial state differs")
            observed=verify_partial(before,canon,ctx,allow_reported_trail_flag=bool(prior))
            report["partial_state_verified"]=True
            arn=actual[m.TRAIL]["arn"]
            m.verify_live(aws("trail","cloudtrail","get-trail","--name",arn),
                aws("trail-status","cloudtrail","get-trail-status","--name",arn),
                aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn),
                aws("key-policy","kms","get-key-policy","--key-id",actual[m.KEY]["arn"],"--policy-name","default"),
                {**ctx,"applied_actual":observed})
            report["live_configuration_verified"]=True
            print("PARTIAL APPLY RECOVERY PASS: key policy updated exactly; live trail still ENABLED single-region; 94 identities retained.",flush=True)
            if prior:print("Reviewed exact state-only region flag mismatch: current state true, fresh live false. No manual state edit.",flush=True)
            candidate_guard();enough_time()
            terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]));counts=verify_corrected_plan(show,ctx,canon)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(current,head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 CORRECTED MULTI-REGION PLAN PASS: one existing trail update (two required flags), 93 unchanged; no creates/deletes/replacements.")
            print("Exact Data-only two-bucket selectors retained; no apply. Separate actual change approval required.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
