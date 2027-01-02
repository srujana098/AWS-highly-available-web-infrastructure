"""Reconcile exact CloudTrail CloudWatch apply, verify 97 no-ops and sample natural delivery."""
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import traceback

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("cw_apply",HERE/"stage7-cloudtrail-cloudwatch-apply.py")
ac=importlib.util.module_from_spec(spec);spec.loader.exec_module(ac)
q,f,m,a,g,e,c,d,r,p,require=ac.q,ac.f,ac.m,ac.a,ac.g,ac.e,ac.c,ac.d,ac.r,ac.p,ac.require
delivery=f.delivery
APPLY="stage7-cloudtrail-cloudwatch-apply-u81y0g07"
APPLY_COMMIT="7385518d483ea8a60dedc5ee28fbccf8495e0c8e"
MARKER="stage7-cloudtrail-cloudwatch-final-review-attempt.txt"
APPROVAL="VERIFY-PROJECT1-CLOUDTRAIL-CLOUDWATCH-FINAL"
LABELS=("version","workspace","canonical-before","show-approved","identity","state-head-before","state-before",
    "trail-before","trail-status-before","trail-selectors-before","trail-key-before","logs-key-before","log-absence","role-absence",
    "apply","state-after","canonical-after","state-head-after","state-old-version",
    "trail-after","trail-status-after","trail-selectors-after","trail-key-after","logs-key-after","log-after","role-after",
    "policy-after","role-policies","attached-policies")
MAX_READS=23 # 13 metadata + 1 CloudWatch sample + 1 S3 listing + 8 S3 GETs
MAX_CW_EVENTS=30
MAX_CW_BYTES=8*1024*1024

def completed_apply(folder,root,repo,old_retention,old_key,old_trail,multi_trail,multi_logs_key,now):
    ctx=ac.completed_plan(root/ac.PLAN,root,repo,old_retention,old_key,old_trail,now,check_age=False,
        original_trail=multi_trail,original_logs_key=multi_logs_key)
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-cloudwatch-apply-")
    marker=root/ac.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==APPLY and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==APPLY
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json",
            "candidate-log-encryption.tf","approved-cloudtrail-cloudwatch.tfplan","results.json"}
        |{label+s for label in LABELS for s in (".stdout",".stderr")},"Exact completed successful CloudWatch apply archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    pj=ctx["cw_plan_journal"];candidate=ctx["cw_candidate"];key_candidate=ctx["cw_key_candidate"];show=ctx["cw_show"]
    require(j["source_commit"]==APPLY_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("apply_attempted","apply_returned_zero","apply_succeeded","state_verified","live_configuration_verified"))
        and all(j[k] is False for k in ("source_reconciled","final_noop","actual_cloudwatch_delivery_verified","post_change_s3_delivery_verified","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["managed"],j["create_count"],j["update_count"],j["existing_noops"])==(21,2,97,3,2,92)
        and j["plan_evidence"]==ac.PLAN and j["plan_manifest_sha256"]==ctx["cw_plan_manifest_sha256"]
        and j["plan_sha256"]==pj["plan_sha256"]==mf["approved-cloudtrail-cloudwatch.tfplan"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-cloudtrail.tf.json"]
        and j["candidate_key_sha256"]==p.digest(key_candidate)==mf["candidate-log-encryption.tf"]
        and (folder/"candidate-cloudtrail.tf.json").read_bytes()==candidate
        and (folder/"candidate-log-encryption.tf").read_bytes()==key_candidate
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and b"Apply complete! Resources: 3 added, 2 changed, 0 destroyed." in (folder/"apply.stdout").read_bytes(),
        "Exact successful apply journal, candidates or plan checksum differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(pj["observed_at_utc"])<=approved<=stamp<=now,"CloudWatch apply chronology differs")
    d.time_gate(approved,approved);ac.fresh(ctx["cw_plan_folder"],pj,show,approved,start=True)
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-before")==ctx["canonical"] and read("show-approved")==show,"Archived tools/state/plan differs")
    before=read("state-before");p.verify_state_same(ctx["state"],before)
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"])
    ac.verify_trail(read("trail-before"),read("trail-status-before"),read("trail-selectors-before"),read("trail-key-before"),
        ctx,ctx["actual"],enabled=False)
    r.f.v.verify_policy(read("logs-key-before")["Policy"],ctx["actual"][q.KEY]["policy"])
    ac.absence_log(read("log-absence"));ac.absence_role((folder/"role-absence.stdout").read_bytes(),(folder/"role-absence.stderr").read_bytes())
    after=read("state-after");canon=read("canonical-after")
    actual=ac.verify_post(before,after,show,ctx["canonical"],canon,ctx["owner"]["Account"])
    head=read("state-head-after");p.verify_head(head,head,ctx["key"])
    require(head["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
    p.verify_head(ctx["head"],read("state-old-version"),ctx["key"])
    ac.verify_trail(read("trail-after"),read("trail-status-after"),read("trail-selectors-after"),read("trail-key-after"),ctx,actual,enabled=True)
    r.f.v.verify_policy(read("logs-key-after")["Policy"],actual[q.KEY]["policy"])
    require(ac.verify_log(read("log-after"),actual[q.LOG])==j["stored_bytes"],"Archived encrypted log group differs")
    ac.verify_role(read("role-after"),read("policy-after"),read("role-policies"),read("attached-policies"),actual)
    return {**ctx,"cw_apply_folder":folder,"cw_apply_manifest":mf,"cw_apply_journal":j,
        "cw_apply_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "state":after,"canonical":canon,"head":head,"actual":actual,
        "hashes":{**ctx["hashes"],q.FILE:p.digest(candidate),q.KEYFILE:p.digest(key_candidate)}}

def equivalent(addr,old,value,known,actual):
    if old==value:return True
    if addr not in q.NEW and value==known:return True
    if set(old)!=set(value):return False
    for field,v in old.items():
        w=value[field]
        if v==w:continue
        if addr in (q.LOG,q.IAM) and field=="tags" and (v,w) in ((None,{}),({},None)):continue
        if addr==q.IAM and field in ("description","permissions_boundary") and (v,w) in ((None,""),("",None)):continue
        if addr==q.IAM and field=="inline_policy":
            def mirror_ok(x):
                if x in (None,[]):return True
                if not isinstance(x,list) or len(x)!=1 or x[0].get("name")!=q.POLICY:return False
                try:r.f.v.verify_policy(x[0]["policy"],actual[q.INLINE]["policy"])
                except (ValueError,KeyError,TypeError):return False
                return True
            if mirror_ok(v) and mirror_ok(w):continue
        if addr in (q.KEY,q.IAM,q.INLINE) and field in ("policy","assume_role_policy"):
            try:r.f.v.verify_policy(v,w)
            except (ValueError,KeyError,TypeError):return False
            continue
        return False
    return True

def verify_noop(show,ctx):
    baseline=ctx["cw_show"];actual=ctx["actual"];rows=g.rows(show,97);approved=g.rows(baseline,97)
    prior=g.values(show["prior_state"]["values"],97);planned=g.values(show["planned_values"],97)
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
        require(ch["actions"]==["no-op"] and value==ch["after"]==prior[addr]==planned[addr]
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown"))
            and equivalent(addr,old,value,known,actual),"Unexpected final change or refresh value: "+addr)
        if old!=value:mirrors[addr]=(old,value)
    drift=e.keyed(show.get("resource_drift",[]));require(set(drift)<=set(mirrors),"Unexpected refresh drift")
    for addr,z in drift.items():
        before,after=mirrors[addr];ch=z["change"]
        require(z.get("mode")=="managed" and ch["actions"]==["update"] and ch["before"]==before and ch["after"]==after
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),
            "Unexpected refresh difference: "+addr)
    return sorted(mirrors)

def cloudwatch_sample(response,scope,earliest,latest):
    events=response["events"]
    require(isinstance(events,list) and len(events)<=MAX_CW_EVENTS,"CloudWatch sample limit differs")
    records=[];stream_prefix=scope["account"]+"_CloudTrail_"
    for v in events:
        require(isinstance(v,dict) and isinstance(v.get("logStreamName"),str)
            and v["logStreamName"].startswith(stream_prefix),"Unexpected CloudTrail stream")
        t=v.get("timestamp");ingest=v.get("ingestionTime")
        require(type(t) is int and type(ingest) is int and int(earliest.timestamp()*1000)<=t<=int(latest.timestamp()*1000)
            and ingest>=t and isinstance(v.get("eventId"),str) and v["eventId"],"Unexpected CloudWatch event metadata")
        record=json.loads(v["message"]);require(isinstance(record,dict),"Unexpected actual CloudTrail event schema")
        # An individual CloudTrail event is expected; no broad or unscoped records retained.
        records.append(record)
    proofs=delivery.matches(records,scope,earliest,latest)
    unique={x["event_id_sha256"]:x for x in proofs};sources={x["source"] for x in unique.values()}
    return {"sampled_events":len(records),"matched_events":list(unique.values()),
        "additional_page_available":bool(response.get("nextToken") or response.get("NextToken")),
        "state_data_event_delivery":"state-bucket" in sources,"access_log_data_event_delivery":"access-log-bucket" in sources,
        "actual_cloudwatch_delivery_verified":bool(sources),"home_region_only":True}

def main():
    require(len(sys.argv)==2,"Pass exact successful CloudTrail CloudWatch apply folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc);d.time_gate(now())
    c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip();rel=tf.relative_to(repo).as_posix()
    old_retention=git("show",g.a.PLAN_COMMIT+":"+rel+"/"+e.FILE)
    old_key=git("show",a.PLAN_COMMIT+":"+rel+"/"+g.KEYFILE)
    old_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_trail=git("show",APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_key=git("show",APPLY_COMMIT+":"+rel+"/"+q.KEYFILE)
    ctx=completed_apply(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now())
    require((tf/q.FILE).read_bytes()==ctx["cw_candidate"] and (tf/q.KEYFILE).read_bytes()==ctx["cw_key_candidate"],
        "Exact applied candidate differs from reconciled source")
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual=ctx["actual"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["cw_plan_journal"]["backend_sha256"],"Protected backend checksum differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-cloudwatch-final-review-*")),
            "Prior or uncertain review; preserve evidence")
    def guard():
        c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True)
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply")),
            "Source/provider/backend or exact archive differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("STAGE 7 CLOUDTRAIL CLOUDWATCH SOURCE RECONCILIATION PASS: exact applied source and key context match Git; 97 managed.")
    print("Read ONLY: 13 exact metadata reads, two protected state pulls, pinned normal provider preview/temporary lock; expected 97 unchanged.")
    print("One bounded CloudWatch sample (30 events), one dated S3 listing (64 keys), up to 8 existing encrypted files (512 KiB each). Raw logs not retained or printed.")
    print("No forced event, apply, deployment or Project 2. Same INR 4000 estimate, not a cap; actual bill/headroom unverified.")
    require(input("Type "+APPROVAL+" to approve read-only final check and bounded samples: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-cloudwatch-final-review-",dir=root))
    print("Private CloudTrail CloudWatch final review evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    saved=out/"cloudtrail-cloudwatch-noop.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "apply_evidence":APPLY,"apply_manifest_sha256":ctx["cw_apply_manifest_sha256"],
        "source_sha256":p.digest(ctx["cw_candidate"]),"source_key_sha256":p.digest(ctx["cw_key_candidate"]),
        "source_reconciled":True,"live_configuration_verified":False,"final_noop":False,"state_unchanged_verified":False,
        "actual_cloudwatch_delivery_verified":False,"post_change_s3_delivery_verified":False,"aws_mutations":False,"apply_attempted":False,"formal_acceptance":False}
    def call(label,args,timeout=120):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed or unexpected changes; no apply");return x.stdout
    def aws_args(service,op,args):
        return ["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"]
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in ac.OPS,"Unexpected metadata read")
        return json.loads(call(label,aws_args(service,op,args),60))
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
        "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
    def terraform(label,argv,timeout=120):
        nonlocal pulls
        require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
            ["show","-json",str(ctx["cw_apply_folder"]/"state-after.stdout")],["show","-json",str(saved)],args),
            "Unexpected Terraform action")
        if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
        return call(label,["terraform","-chdir="+str(tf),*argv],timeout)
    scope={"account":account,"owner":ctx["owner"],"bucket":ctx["bucket"],"log":actual["aws_s3_bucket.access_logs"]["bucket"]}
    def log_read(service,op,*args):
        nonlocal reads
        d.time_gate(now(),approved);reads+=1;require(reads<MAX_READS and (service,op) in {
            ("logs","filter-log-events"),("s3api","list-objects-v2"),("s3api","get-object")},"Unexpected sample read")
        x=subprocess.run(aws_args(service,op,args),cwd=repo,env=env,capture_output=True,timeout=60)
        require(x.returncode==0 and len(x.stdout)<=MAX_CW_BYTES,"Bounded sample read failed/oversized")
        return json.loads(x.stdout)
    def sample_cloudwatch():
        earliest=r.ep.utc(ctx["cw_apply_journal"]["observed_at_utc"]);latest=now()
        try:
            response=log_read("logs","filter-log-events","--log-group-name",q.GROUP,
                "--start-time",str(int(earliest.timestamp()*1000)),"--end-time",str(int(latest.timestamp()*1000)),
                "--limit",str(MAX_CW_EVENTS),"--filter-pattern",'{ ($.eventSource = "s3.amazonaws.com") && ($.eventCategory = "Data") }')
            return cloudwatch_sample(response,scope,earliest,latest)
        except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError):
            return {"sampled_events":0,"matched_events":[],"actual_cloudwatch_delivery_verified":False,
                "state_data_event_delivery":False,"access_log_data_event_delivery":False,"home_region_only":True,"read_error":"BOUNDED_CLOUDWATCH_SAMPLE_INCOMPLETE"}
    def sample_s3():
        # Start after the earlier bounded review, not its same first eight files.
        earliest=r.ep.utc(ctx["multi_final_journal"]["observed_at_utc"])
        result={"samples":[],"matched_events":[],"state_data_event_delivery":False,"access_log_data_event_delivery":False,
            "post_change_s3_delivery_verified":False,"home_region_only":True}
        try:
            dest=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"];keyarn=actual[m.KEY]["arn"]
            prefix=delivery.prefix_for(account,earliest)
            start_after=prefix+account+"_CloudTrail_"+p.REGION+"_"+(earliest-timedelta(minutes=1)).strftime("%Y%m%dT%H%M")
            selected=delivery.select_logs(log_read("s3api","list-objects-v2","--bucket",dest,"--expected-bucket-owner",account,
                "--prefix",prefix,"--start-after",start_after,"--max-keys",str(delivery.MAX_LIST)),account,earliest,now())
            seen=set()
            with tempfile.TemporaryDirectory(prefix="private-cw-s3-logs-",dir=root) as tmp:
                for i,obj in enumerate(selected):
                    if (d.END-now()).total_seconds()<180:break
                    key,size,etag,_=obj;path=Path(tmp)/f"log-{i}.json.gz"
                    meta=log_read("s3api","get-object","--bucket",dest,"--expected-bucket-owner",account,"--key",key,
                        "--if-match",etag,"--range",f"bytes=0-{size-1}",str(path))
                    records,sha=delivery.decode(path,obj,meta,keyarn)
                    for proof in delivery.matches(records,scope,earliest,now()):
                        if proof["event_id_sha256"] not in seen:seen.add(proof["event_id_sha256"]);result["matched_events"].append(proof)
                    result["samples"].append({"sha256":sha,"compressed_bytes":size,"records_checked":len(records)})
                    path.unlink()
                    if {x["source"] for x in result["matched_events"]}=={"state-bucket","access-log-bucket"}:break
        except (ValueError,KeyError,TypeError,IndexError,OSError,EOFError,subprocess.SubprocessError):
            result["read_error"]="BOUNDED_S3_SAMPLE_INCOMPLETE"
        sources={x["source"] for x in result["matched_events"]}
        result.update(state_data_event_delivery="state-bucket" in sources,access_log_data_event_delivery="access-log-bucket" in sources,
            post_change_s3_delivery_verified=sources=={"state-bucket","access-log-bucket"})
        return result
    try:
        version=json.loads(terraform("version",["version","-json"]))
        require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
            and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differs")
        valid=json.loads(terraform("validate",["validate","-json"]))
        require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Reconciled source validation failed")
        require(json.loads(terraform("canonical-enabled",["show","-json",str(ctx["cw_apply_folder"]/"state-after.stdout")]))==ctx["canonical"],
            "Applied state re-decode differs")
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
        identity=aws("identity","sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
        p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
        before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
        arn=actual[q.TRAIL]["arn"]
        trail=aws("trail","cloudtrail","get-trail","--name",arn);status=aws("trail-status","cloudtrail","get-trail-status","--name",arn)
        ac.verify_trail(trail,status,aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn),
            aws("trail-key","kms","get-key-policy","--key-id",actual[m.KEY]["arn"],"--policy-name","default"),ctx,actual,enabled=True)
        r.f.v.verify_policy(aws("logs-key","kms","get-key-policy","--key-id",actual[q.KEY]["arn"],"--policy-name","default")["Policy"],actual[q.KEY]["policy"])
        report["stored_bytes"]=ac.verify_log(aws("log","logs","describe-log-groups","--log-group-name-prefix",q.GROUP),actual[q.LOG])
        ac.verify_role(aws("role","iam","get-role","--role-name",q.ROLE),
            aws("policy","iam","get-role-policy","--role-name",q.ROLE,"--policy-name",q.POLICY),
            aws("role-policies","iam","list-role-policies","--role-name",q.ROLE),
            aws("attached-policies","iam","list-attached-role-policies","--role-name",q.ROLE),actual)
        report["live_configuration_verified"]=True
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        terraform("plan",args,420);show=json.loads(terraform("show",["show","-json",str(saved)]))
        report["reviewed_metadata_mirrors"]=verify_noop(show,ctx)
        report["cloudwatch_sample"]=sample_cloudwatch()
        report["s3_sample"]=sample_s3()
        report["actual_cloudwatch_delivery_verified"]=report["cloudwatch_sample"]["actual_cloudwatch_delivery_verified"]
        report["post_change_s3_delivery_verified"]=report["s3_sample"]["post_change_s3_delivery_verified"]
        p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
        p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
        guard();d.time_gate(now(),approved);require(13<=reads<=MAX_READS and pulls==2,"Unexpected read count")
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=97,plan_sha256=p.digest(saved.read_bytes()),
            backend_sha256=p.digest(backend_raw),tracked_source_hashes=hashes)
        print("STAGE 7 CLOUDTRAIL CLOUDWATCH FINAL NO-OP PASS: exact 365-day encrypted integration, 97 managed no-ops.")
        print("Actual CloudWatch scoped delivery:","PASS" if report["actual_cloudwatch_delivery_verified"] else "PENDING",
            "; matching events:",len(report["cloudwatch_sample"]["matched_events"]))
        print("Post-change S3 delivery: state bucket","PASS" if report["s3_sample"]["state_data_event_delivery"] else "PENDING",
            "; access-log bucket","PASS" if report["s3_sample"]["access_log_data_event_delivery"] else "PENDING")
        print("Protected state unchanged. Sampled home-region coverage only. Remaining Stage 7 controls/formal acceptance open.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
