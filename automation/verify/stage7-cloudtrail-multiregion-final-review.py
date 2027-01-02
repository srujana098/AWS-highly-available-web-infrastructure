"""Reconcile the exact corrected trail apply; confirm final no-op and sample delivered data."""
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
def module(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file)
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj);return obj
ac=module("corrected_apply","stage7-cloudtrail-multiregion-corrected-apply.py")
delivery=module("delivery","stage7-cloudtrail-delivery-review.py")
q,m,a,g,e,c,d,r,p,require=ac.q,ac.m,ac.a,ac.g,ac.e,ac.c,ac.d,ac.r,ac.p,ac.require
APPLY="stage7-cloudtrail-multiregion-corrected-apply-hc47i603"
APPLY_COMMIT="23b8b6e0f353bda6031b1530777655bbff515b79"
MARKER="stage7-cloudtrail-multiregion-final-review-attempt.txt"
APPROVAL="VERIFY-PROJECT1-CLOUDTRAIL-MULTIREGION-FINAL"
LABELS=("version","workspace","canonical-before","show-approved","identity","state-head-before","state-before",
        "trail-before","trail-status-before","trail-selectors-before","key-policy-before","apply","state-after",
        "canonical-after","state-head-after","state-old-version","trail-after","trail-status-after","trail-selectors-after","key-policy-after")
MAX_READS=16

def completed_apply(folder,root,repo,old_retention,old_key,old_trail,now):
    ctx=ac.completed_plan(root/ac.PLAN,root,repo,old_retention,old_key,now,check_age=False,original_trail=old_trail)
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-multiregion-corrected-apply-")
    marker=root/ac.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==APPLY and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==APPLY
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json","approved-corrected-multiregion.tfplan","results.json"}
            |{label+s for label in LABELS for s in (".stdout",".stderr")},"Exact successful corrected apply archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    pj=ctx["corrected_plan_journal"];candidate=ctx["corrected_candidate"];show=ctx["corrected_show"]
    require(j["source_commit"]==APPLY_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("apply_attempted","apply_returned_zero","apply_succeeded","state_verified","live_configuration_verified"))
        and all(j[k] is False for k in ("source_reconciled","final_noop","actual_post_change_delivery_verified","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["managed"],j["existing_noops"],j["update_count"])==(12,2,94,93,1)
        and j["plan_evidence"]==ac.PLAN and j["plan_manifest_sha256"]==ctx["corrected_plan_manifest_sha256"]
        and j["plan_sha256"]==pj["plan_sha256"]==mf["approved-corrected-multiregion.tfplan"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-cloudtrail.tf.json"]
        and (folder/"candidate-cloudtrail.tf.json").read_bytes()==candidate
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and b"Apply complete! Resources: 0 added, 1 changed, 0 destroyed." in (folder/"apply.stdout").read_bytes(),
        "Exact successful apply journal, candidate or binary differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(pj["observed_at_utc"])<=approved<=stamp<=now,"Corrected apply chronology differs")
    d.time_gate(approved,approved);ac.fresh(ctx["corrected_plan_folder"],pj,show,approved,start=True)
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-before")==ctx["partial_canonical"] and read("show-approved")==show,"Archived tools, state or plan differs")
    before=read("state-before");p.verify_state_same(ctx["partial_state"],before)
    p.verify_head(ctx["partial_head"],read("state-head-before"),ctx["key"])
    m.verify_live(read("trail-before"),read("trail-status-before"),read("trail-selectors-before"),read("key-policy-before"),
        {**ctx,"applied_actual":ctx["partial_actual"]})
    after=read("state-after");canon=read("canonical-after")
    actual=ac.verify_post(before,after,show,ctx["partial_canonical"],canon)
    head=read("state-head-after");p.verify_head(head,head,ctx["key"])
    require(head["VersionId"]!=ctx["partial_head"]["VersionId"],"Updated protected state version missing")
    p.verify_head(ctx["partial_head"],read("state-old-version"),ctx["key"])
    ac.verify_live_after(read("trail-after"),read("trail-status-after"),read("trail-selectors-after"),read("key-policy-after"),ctx,actual)
    return {**ctx,"apply_folder":folder,"apply_manifest":mf,"apply_journal":j,
        "apply_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "state":after,"canonical":canon,"head":head,"actual":actual,"hashes":{**ctx["hashes"],m.FILE:p.digest(candidate)}}

def verify_noop(show,ctx):
    baseline=ctx["corrected_show"];actual=ctx["actual"];approved=g.rows(baseline,94);rows=g.rows(show,94)
    prior=g.values(show["prior_state"]["values"],94);planned=g.values(show["planned_values"],94)
    require(show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(x.get("previous_address") or x.get("deposed") for x in show["resource_changes"])
        and show["variables"]==baseline["variables"] and show.get("output_changes",{})==baseline.get("output_changes",{})
        and e.keyed([x for x in show["resource_changes"] if x["mode"]!="managed"])
            ==e.keyed([x for x in baseline["resource_changes"] if x["mode"]!="managed"])
        and set(actual)==set(rows)==set(approved)==set(prior)==set(planned),"Final plan scope differs")
    mirrors={}
    for addr,row in rows.items():
        ch=row["change"];old=actual[addr];value=ch["before"];known=approved[addr]["change"]["after"]
        equivalent=value in (old,known)
        if not equivalent and addr==m.KEY and set(old)==set(value) and {k:v for k,v in old.items() if k!="policy"}=={k:v for k,v in value.items() if k!="policy"}:
            r.f.v.verify_policy(old["policy"],value["policy"]);equivalent=True
        require(ch["actions"]==["no-op"] and value==ch["after"]==prior[addr]==planned[addr] and equivalent
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),
            "Unexpected final change or refresh value: "+addr)
        if old!=value:mirrors[addr]=(old,value)
    tr=prior[m.TRAIL]
    require(tr["enable_logging"] is True and tr["is_multi_region_trail"] is True
        and tr["include_global_service_events"] is True and tr["is_organization_trail"] is False,"Enabled trail flags differ")
    drift=e.keyed(show.get("resource_drift",[]));require(set(drift)<=set(mirrors),"Unexpected refresh drift")
    for addr,z in drift.items():
        before,after=mirrors[addr];ch=z["change"]
        require(z.get("mode")=="managed" and ch["actions"]==["update"] and ch["before"]==before and ch["after"]==after
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),
            "Unexpected refresh difference: "+addr)
    return sorted(mirrors)

def main():
    require(len(sys.argv)==2,"Pass exact successful corrected multi-region apply folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    d.time_gate(now());c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip();rel=tf.relative_to(repo).as_posix()
    old_retention=git("show",g.a.PLAN_COMMIT+":"+rel+"/"+e.FILE)
    old_key=git("show",a.PLAN_COMMIT+":"+rel+"/"+g.KEYFILE)
    old_trail=git("show",APPLY_COMMIT+":"+rel+"/"+m.FILE)
    ctx=completed_apply(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,now())
    require((tf/m.FILE).read_bytes()==ctx["corrected_candidate"],"Exact applied source differs")
    account=ctx["owner"]["Account"];actual=ctx["actual"];hashes=ctx["hashes"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["corrected_plan_journal"]["backend_sha256"],"Protected backend checksum differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-multiregion-final-review-*")),
            "Prior or uncertain final review; preserve evidence")
    def guard():
        c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True)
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
            and all(p.m.native.complete_manifest(ctx[k+"_folder"])==ctx[k+"_manifest"]
                for k in ("final","archived_review","recovery","interrupted","plan","multiregion_plan","multiregion_interrupted",
                    "failed_apply","corrected_interrupted","corrected_plan","apply")),"Source/provider/backend or exact archive differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("STAGE 7 CLOUDTRAIL MULTI-REGION SOURCE RECONCILIATION PASS: exact applied flags and key policy match Git.")
    print("Read ONLY: 7 exact metadata reads, 2 state pulls, pinned Terraform preview/temporary lock; expected 94 unchanged.")
    print("Plus one bounded sample: up to 8 existing encrypted log objects, 512 KiB each, exact home-region date prefix. No new test event.")
    print("No apply, deployment or Project 2. Same INR 4000 estimate, not a cap; actual bill/headroom unverified.")
    require(input("Type "+APPROVAL+" to approve final read-only check and sample: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-multiregion-final-review-",dir=root))
    print("Private final review evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    saved=out/"multiregion-noop.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "apply_evidence":APPLY,"apply_manifest_sha256":ctx["apply_manifest_sha256"],
        "source_sha256":p.digest(ctx["corrected_candidate"]),"source_reconciled":True,
        "live_configuration_verified":False,"final_noop":False,"state_unchanged_verified":False,
        "actual_post_change_delivery_verified":False,"aws_mutations":False,"apply_attempted":False,"formal_acceptance":False}
    def call(label,args,timeout=120):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed or unexpected changes; no apply");return x.stdout
    def aws_args(service,op,args):
        return ["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
                "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"]
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in ac.u.OPS,"Unexpected metadata read")
        return json.loads(call(label,aws_args(service,op,args),60))
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
        "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
    def terraform(label,argv,timeout=120):
        nonlocal pulls
        require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
            ["show","-json",str(ctx["apply_folder"]/"state-after.stdout")],["show","-json",str(saved)],args),"Unexpected Terraform action")
        if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
        return call(label,["terraform","-chdir="+str(tf),*argv],timeout)
    def sample():
        nonlocal reads
        result={"samples":[],"matched_events":[],"state_data_event_delivery":False,"access_log_data_event_delivery":False,
            "actual_post_change_delivery_verified":False,"home_region_only":True}
        def log_read(op,*args):
            nonlocal reads
            d.time_gate(now(),approved);reads+=1;require(reads<MAX_READS and op in ("list-objects-v2","get-object"),"Unexpected sample read")
            x=subprocess.run(aws_args("s3api",op,args),cwd=repo,env=env,capture_output=True,timeout=60)
            require(x.returncode==0,"Scoped log read failed");return json.loads(x.stdout)
        try:
            earliest=r.ep.utc(ctx["apply_journal"]["observed_at_utc"])
            dest=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"];keyarn=actual[m.KEY]["arn"]
            scope={"account":account,"owner":ctx["owner"],"bucket":ctx["bucket"],"log":actual["aws_s3_bucket.access_logs"]["bucket"]}
            prefix=delivery.prefix_for(account,earliest)
            start_after=prefix+account+"_CloudTrail_"+p.REGION+"_"+(earliest-timedelta(minutes=1)).strftime("%Y%m%dT%H%M")
            selected=delivery.select_logs(log_read("list-objects-v2","--bucket",dest,"--expected-bucket-owner",account,
                "--prefix",prefix,"--start-after",start_after,"--max-keys",str(delivery.MAX_LIST)),account,earliest,now())
            seen=set()
            with tempfile.TemporaryDirectory(prefix="private-multiregion-logs-",dir=root) as tmp:
                for i,obj in enumerate(selected):
                    if (d.END-now()).total_seconds()<180:break
                    key,size,etag,_=obj;path=Path(tmp)/f"log-{i}.json.gz"
                    meta=log_read("get-object","--bucket",dest,"--expected-bucket-owner",account,
                        "--key",key,"--if-match",etag,"--range",f"bytes=0-{size-1}",str(path))
                    records,sha=delivery.decode(path,obj,meta,keyarn)
                    for proof in delivery.matches(records,scope,earliest,now()):
                        if proof["event_id_sha256"] not in seen:seen.add(proof["event_id_sha256"]);result["matched_events"].append(proof)
                    result["samples"].append({"sha256":sha,"compressed_bytes":size,"records_checked":len(records)})
                    path.unlink()
                    if {x["source"] for x in result["matched_events"]}=={"state-bucket","access-log-bucket"}:break
        except (ValueError,KeyError,TypeError,IndexError,OSError,EOFError,subprocess.SubprocessError):
            result["read_error"]="BOUNDED_SAMPLE_INCOMPLETE"
        sources={x["source"] for x in result["matched_events"]}
        result.update(state_data_event_delivery="state-bucket" in sources,access_log_data_event_delivery="access-log-bucket" in sources,
            actual_post_change_delivery_verified=sources=={"state-bucket","access-log-bucket"})
        return result
    try:
        version=json.loads(terraform("version",["version","-json"]))
        require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
            and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differs")
        valid=json.loads(terraform("validate",["validate","-json"]))
        require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Reconciled source validation failed")
        require(json.loads(terraform("canonical-enabled",["show","-json",str(ctx["apply_folder"]/"state-after.stdout")]))==ctx["canonical"],
            "Applied state re-decode differs")
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
        identity=aws("identity","sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
        p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
        before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
        arn=actual[m.TRAIL]["arn"]
        ac.verify_live_after(aws("trail","cloudtrail","get-trail","--name",arn),
            aws("trail-status","cloudtrail","get-trail-status","--name",arn),
            aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn),
            aws("key-policy","kms","get-key-policy","--key-id",actual[m.KEY]["arn"],"--policy-name","default"),ctx,actual)
        report["live_configuration_verified"]=True
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        terraform("plan",args,420)
        show=json.loads(terraform("show",["show","-json",str(saved)]))
        report["reviewed_metadata_mirrors"]=verify_noop(show,ctx)
        report["delivery_sample"]=sample()
        report["actual_post_change_delivery_verified"]=report["delivery_sample"]["actual_post_change_delivery_verified"]
        p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
        p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
        guard();d.time_gate(now(),approved);require(7<=reads<=MAX_READS and pulls==2,"Unexpected read count")
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=94,plan_sha256=p.digest(saved.read_bytes()),
            backend_sha256=p.digest(backend_raw),tracked_source_hashes=hashes)
        print("STAGE 7 CLOUDTRAIL MULTI-REGION FINAL NO-OP PASS: both required flags ON, exact scoped selectors, 94 managed no-ops.")
        print("Post-change home-region delivery: state bucket","PASS" if report["delivery_sample"]["state_data_event_delivery"] else "PENDING",
            "; access-log bucket","PASS" if report["delivery_sample"]["access_log_data_event_delivery"] else "PENDING")
        print("Protected state unchanged. No new test event. Cross-region actual delivery not tested; other Stage 7 controls remain open.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
