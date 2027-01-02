"""Plan only: exact existing two-bucket CloudTrail multi-region and narrow key context."""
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
spec=importlib.util.spec_from_file_location("accept_final_recovery",HERE/"stage7-accept-flow-final-recovery.py")
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
f,a,g,e,c,d,r,p,require=q.f,q.a,q.g,q.e,q.c,q.d,q.r,q.p,q.require
FINAL="stage7-accept-flow-final-recovery-l2238v7c"
FINAL_COMMIT="33e5c5dd3ad4217874b9bd450f1d4ec9fb295b46"
FILE="project1-cloudtrail-object-audit.tf.json"
TRAIL="aws_cloudtrail.stage7_object_audit"
KEY="aws_kms_key.stage7_cloudtrail"
MARKER="stage7-cloudtrail-multiregion-plan-attempt.txt"
APPROVAL="PLAN-PROJECT1-CLOUDTRAIL-MULTIREGION"
MAX_READS=7
INTERRUPTED="stage7-cloudtrail-multiregion-plan-n7r7is64"
INTERRUPTED_COMMIT="f3bab6f5641189fcfb23141e9172a3b3d69b4447"
RECOVERY_MARKER="stage7-cloudtrail-multiregion-plan-recovery-attempt.txt"
RECOVERY_PREFIX="stage7-cloudtrail-multiregion-plan-recovery-"
RECOVERY_APPROVAL="RECOVER-PROJECT1-CLOUDTRAIL-MULTIREGION-PLAN"
INTERRUPTED_LABELS=("version","workspace","validate","identity","state-head-before","state-before","trail","trail-status","trail-selectors","key-policy")
FINAL_LABELS=("version","workspace","show-archived","identity","state-head-before","state-current","flows","log","state-head-after")
CONTEXT="kms:EncryptionContext:aws:cloudtrail:arn"

def policy_candidate(raw,arn):
    policy=json.loads(raw);result=deepcopy(policy)
    rows=[z for z in result["Statement"] if z.get("Sid")=="CloudTrailEncrypt"]
    require(len(rows)==1,"Exact trail encryption statement required")
    row=rows[0]
    require(row=={"Sid":"CloudTrailEncrypt","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},
        "Action":"kms:GenerateDataKey*","Resource":"*","Condition":{"StringEquals":{"aws:SourceArn":arn,CONTEXT:arn}}},
        "Exact original trail-only encryption condition required")
    require(arn.startswith("arn:aws:cloudtrail:us-east-1:") and arn.endswith(":trail/project1-object-audit"),
        "Exact home-region Project 1 trail ARN required")
    row["Condition"]={"StringEquals":{"aws:SourceArn":arn},"StringLike":{CONTEXT:arn.replace(":us-east-1:",":*:",1)}}
    return result

def candidate_source(raw):
    doc=json.loads(raw);desired=deepcopy(doc);trail=desired["resource"]["aws_cloudtrail"]["stage7_object_audit"]
    require(trail["name"]=="project1-object-audit" and trail["is_multi_region_trail"] is False
        and trail["enable_logging"] is True and trail["include_global_service_events"] is False
        and trail["is_organization_trail"] is False,"Exact enabled single-region trail required")
    key=desired["resource"]["aws_kms_key"]["stage7_cloudtrail"];old=key["policy"]
    fixed="arn:aws:cloudtrail:us-east-1:${var.expected_account_id}:trail/project1-object-audit"
    key["policy"]=json.dumps(policy_candidate(old,fixed),separators=(",",":"))
    trail["is_multi_region_trail"]=True
    old_encoded=json.dumps(old).encode();new_encoded=json.dumps(key["policy"]).encode()
    require(raw.count(old_encoded)==1 and raw.count(b'"is_multi_region_trail": false,')==1,"Exact source occurrences required")
    result=raw.replace(old_encoded,new_encoded).replace(b'"is_multi_region_trail": false,',b'"is_multi_region_trail": true,')
    require(json.loads(result)==desired,"Only trail region flag and exact key context may differ")
    return result

def verify_plan(show,baseline,account):
    require(show.get("applyable") is True and show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(z.get("previous_address") or z.get("deposed") for z in show["resource_changes"])
        and show["variables"]==baseline["variables"] and show.get("output_changes",{})==baseline.get("output_changes",{}),
        "Unexpected plan scope")
    require(e.keyed(show.get("resource_drift",[]))==e.keyed(baseline.get("resource_drift",[]))
        and e.keyed([z for z in show["resource_changes"] if z["mode"]!="managed"])
        ==e.keyed([z for z in baseline["resource_changes"] if z["mode"]!="managed"]),"Unexpected refresh/data difference")
    old=g.rows(baseline,94);new=g.rows(show,94);prior=g.values(show["prior_state"]["values"],94)
    planned=g.values(show["planned_values"],94)
    require(set(old)==set(new)==set(prior)==set(planned)
        and prior==g.values(baseline["prior_state"]["values"],94),"Exact prior inventory differs")
    arn="arn:aws:cloudtrail:us-east-1:"+account+":trail/project1-object-audit"
    for address,row in new.items():
        ch=row["change"];oldch=old[address]["change"];before=prior[address];after=planned[address]
        require(oldch["actions"]==["no-op"] and oldch["before"]==oldch["after"]==before
            and ch["before"]==before and ch["after"]==after and not ch.get("replace_paths")
            and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),"Unexpected resource scope: "+address)
        if address==TRAIL:
            require(ch["actions"]==["update"] and before["is_multi_region_trail"] is False
                and before["enable_logging"] is True and before["include_global_service_events"] is False
                and before["is_organization_trail"] is False and before["arn"]==arn
                and after=={**before,"is_multi_region_trail":True},"Only the region flag may change")
        elif address==KEY:
            require(ch["actions"]==["update"] and {k:v for k,v in before.items() if k!="policy"}
                =={k:v for k,v in after.items() if k!="policy"},"Only the exact trail key policy may change")
            r.f.v.verify_policy(after["policy"],json.dumps(policy_candidate(before["policy"],arn)))
        else:
            require(ch["actions"]==["no-op"] and before==after,"Other resource changed: "+address)
    require(TRAIL in new and KEY in new,"Exact existing trail and key required")
    return {"update_count":2,"existing_noops":92,"create_count":0,"delete_count":0,"replacement_count":0}

def completed_final(folder,root,repo,original_retention,original_key,now):
    ctx=f.completed_recovery(root/f.RECOVERY,root,repo,original_retention,original_key,now)
    archive,am,aj,show,reviewed=q.archived_review(root/q.NAME,root,ctx,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-accept-flow-final-recovery-")
    marker=root/q.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==FINAL and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==FINAL
        and set(mf)=={"terraform-cli.tfrc","results.json"}|{label+s for label in FINAL_LABELS for s in (".stdout",".stderr")},
        "Exact completed final recovery archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    sample=j["delivery_sample"]
    require(j["source_commit"]==FINAL_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("archived_noop_verified","source_reconciled","live_configuration_verified","final_noop","state_unchanged_verified","actual_log_delivery_verified"))
        and all(j[k] is False for k in ("aws_mutations","apply_attempted","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["managed_noops"])==(6,1,94)
        and j["interrupted_review"]==archive.name and j["interrupted_review_manifest_sha256"]==p.digest((archive/"checksums.txt").read_bytes())
        and j["recovery_evidence"]==ctx["recovery_folder"].name and j["recovery_manifest_sha256"]==ctx["recovery_manifest_sha256"]
        and j["archived_plan_sha256"]==am["accept-noop.tfplan"] and j["reviewed_mirror_fields"]==reviewed
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["plan_journal"]["backend_sha256"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and sample["actual_log_delivery_verified"] is True and type(sample["matching_unique_accept_events"]) is int
        and 1<=sample["matching_unique_accept_events"]<=sample["sampled_events"]<=10
        and set(sample)=={"sampled_events","matching_unique_accept_events","additional_page_available","actual_log_delivery_verified"},
        "Final recovery journal or verified sample differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(aj["observed_at_utc"])<=approved<=stamp<=now,"Final recovery chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and read("show-archived")==show
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Recovered tools, saved plan or operator differs")
    p.verify_state_same(ctx["state"],read("state-current"))
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    actual=ctx["applied_actual"]
    require(a.verify_flows(read("flows"),actual)==j["accept_delivery_status"]=="SUCCESS"
        and a.verify_log(read("log"),actual[g.LOG])==j["stored_bytes"],"Exact dual flows/log evidence differs")
    return {**ctx,"final_folder":folder,"final_manifest":mf,"final_journal":j,"final_show":show,
        "final_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "archived_review_folder":archive,"archived_review_manifest":am}

def verify_live(trail,status,selectors,key,ctx):
    actual=ctx["applied_actual"];tr=actual[TRAIL];km=actual[KEY]
    require(status.get("IsLogging") is True,"Live CloudTrail logging not enabled")
    r.ca.verify_live_trail(trail,{**status,"IsLogging":False},selectors,ctx,actual["aws_s3_bucket.access_logs"]["bucket"],km["arn"],tr["arn"])
    r.f.v.verify_policy(key["Policy"],km["policy"])

def interrupted_plan(folder,root,ctx,candidate,now):
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-multiregion-plan-")
    marker=root/MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==INTERRUPTED and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==INTERRUPTED
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json","results.json"}
            |{label+s for label in INTERRUPTED_LABELS for s in (".stdout",".stderr")},
        "Exact interrupted pre-plan evidence required; no previous saved plan")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==INTERRUPTED_COMMIT and j["owner_approved"] is True
        and all(j[k] is False for k in ("plan_verified","state_unchanged_verified","apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(6,1)
        and j["final_evidence"]==ctx["final_folder"].name and j["final_manifest_sha256"]==ctx["final_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["final_journal"]["backend_sha256"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-cloudtrail.tf.json"]
        and (folder/"candidate-cloudtrail.tf.json").read_bytes()==candidate
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n","Original pre-plan journal or candidate differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["final_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Original pre-plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Original tools or operator differs")
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"])
    p.verify_state_same(ctx["state"],read("state-before"))
    verify_live(read("trail"),read("trail-status"),read("trail-selectors"),read("key-policy"),ctx)
    return folder,mf,p.digest((folder/"checksums.txt").read_bytes())

def main():
    is_recovery=len(sys.argv)==4 and sys.argv[2]=="--recover"
    require(len(sys.argv)==2 or is_recovery,"Pass exact completed final ACCEPT folder; optional --recover and exact interrupted plan folder")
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
    ctx=completed_final(Path(sys.argv[1]),root,repo,original_retention,original_key,now())
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix();account=ctx["owner"]["Account"];actual=ctx["applied_actual"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["final_journal"]["backend_sha256"],"Backend checksum differs")
    candidate=candidate_source((tf/FILE).read_bytes())
    prior=interrupted_plan(Path(sys.argv[3]),root,ctx,candidate,now()) if is_recovery else None
    marker_name=RECOVERY_MARKER if prior else MARKER
    prefix=RECOVERY_PREFIX if prior else "stage7-cloudtrail-multiregion-plan-"
    approval=RECOVERY_APPROVAL if prior else APPROVAL
    max_reads=3 if prior else MAX_READS
    def no_attempt():
        marker=root/marker_name
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob(prefix+"*")),
            "Prior or uncertain plan; preserve evidence")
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
            and all(p.m.native.complete_manifest(ctx[k+"_folder"])==ctx[k+"_manifest"] for k in ("final","archived_review","recovery","interrupted","plan")),
            "Source/backend or evidence differs")
        if prior:
            require(p.m.native.complete_manifest(prior[0])==prior[1]
                and p.digest((prior[0]/"checksums.txt").read_bytes())==prior[2],"Interrupted evidence differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("ACCEPT delivery proof and 94 existing no-ops verified.")
    print("Plan ONLY: existing CloudTrail becomes multi-region; exact home trail ARN and same account/name retained in key policy.")
    print("Keep logging active, exact two S3 object selectors, no management events, no organization trail, no new regions enabled.")
    print("2 updates, 92 unchanged expected. No new resources, apply or deployment. Future event and KMS/S3 costs may vary.")
    if prior:print("Original six read archive verified; no previous plan was created. One continuation with three new direct reads.")
    print("Same INR 4000 estimate, not a cap.",max_reads,"exact direct reads, two state pulls and pinned preview/temporary lock.")
    require(input("Type "+approval+" to approve plan only: ").strip()==approval,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix=prefix,dir=root))
    print("Private multi-region plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-cloudtrail.tf.json").write_bytes(candidate);saved=out/"multiregion.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "final_evidence":ctx["final_folder"].name,"final_manifest_sha256":ctx["final_manifest_sha256"],
        "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),"candidate_sha256":p.digest(candidate),
        "plan_verified":False,"state_unchanged_verified":False,"apply_attempted":False,"aws_mutations":False,"formal_acceptance":False}
    if prior:report.update(interrupted_plan=prior[0].name,interrupted_manifest_sha256=prior[2],archived_aws_reads=6)
    def call(label,args,timeout=120,code=0):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==code,label+" failed or unexpected result; preserve evidence");return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=max_reads and (service,op) in {("sts","get-caller-identity"),("s3api","head-object"),
            ("cloudtrail","get-trail"),("cloudtrail","get-trail-status"),("cloudtrail","get-event-selectors"),("kms","get-key-policy")},
            "Unexpected metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    def enough_time():
        d.time_gate(now(),approved);require((d.END-now()).total_seconds()>=600 and (now()-approved).total_seconds()<=3000,"Less than ten minutes left")
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-multiregion-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,FILE:p.digest(candidate)} and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
            def terraform(label,argv,timeout=120,code=0):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],["show","-json",str(saved)],args),
                    "Unexpected Terraform action")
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
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            arn=actual[TRAIL]["arn"]
            if not prior:
                verify_live(aws("trail","cloudtrail","get-trail","--name",arn),
                    aws("trail-status","cloudtrail","get-trail-status","--name",arn),
                    aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn),
                    aws("key-policy","kms","get-key-policy","--key-id",actual[KEY]["arn"],"--policy-name","default"),ctx)
            candidate_guard();enough_time()
            terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]));counts=verify_plan(show,ctx["final_show"],account)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(max_reads,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 CLOUDTRAIL MULTI-REGION PLAN PASS: two exact updates, 92 unchanged, zero creates/deletes/replacements.")
            print("Existing logging and two-bucket selectors preserved; nothing applied. Separate activation approval required.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        location=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(location.filename).name+":"+str(location.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
