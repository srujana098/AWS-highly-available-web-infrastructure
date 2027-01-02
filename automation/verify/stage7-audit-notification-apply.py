"""Apply only the exact verified fresh audit notification saved plan, once."""
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("audit_plan",HERE/"stage7-audit-notification-plan.py")
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
f,m,a,g,e,c,d,r,p,require=q.f,q.m,q.a,q.g,q.e,q.c,q.d,q.r,q.p,q.require
PLAN="stage7-audit-notification-plan-recovery-h5n4kwtx"
PLAN_COMMIT="6b9c43a15f29a00a186c1eda157df5bdb033c4b7"
MARKER="stage7-audit-notification-apply-attempt.txt"
APPROVAL="APPLY-PROJECT1-AUDIT-NOTIFICATIONS"
LABELS=("version","workspace","validate","identity","state-head-before","state-before","notification-absence",
    "queue-absence","plan","show","state-after","state-head-after")
OPS={("sts","get-caller-identity"),("s3api","head-object"),("cloudtrail","get-trail"),
    ("cloudtrail","get-trail-status"),("cloudtrail","get-event-selectors"),("s3api","get-bucket-notification-configuration"),
    ("sqs","get-queue-url"),("sqs","get-queue-attributes"),("sqs","list-queue-tags")}
MAX_READS=13

def fresh(folder,j,show,now,*,start=False):
    times=[r.ep.utc(j["observed_at_utc"]),r.ep.utc(show["timestamp"]),
        datetime.fromtimestamp((folder/"audit-notifications.tfplan").stat().st_mtime,timezone.utc)]
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=3600,"Original plan older than 60 minutes or invalid; no apply")
    if start:require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,"Less than ten minutes of plan freshness remain")

def absence_queue(stdout,stderr):
    require(r.monitor.m.missing(SimpleNamespace(returncode=1,stdout=stdout,stderr=stderr),
        ["AWS.SimpleQueueService.NonExistentQueue","QueueDoesNotExist"],"GetQueueUrl"),"Exact new queue absence not proven")

def completed_plan(folder,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now,*,check_age=True,original_source=None):
    ctx=q.final_archive(root/q.FINAL,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now)
    raw=(repo/"automation/terraform/workload"/q.FILE).read_bytes() if original_source is None else original_source
    candidate=q.candidate_source(raw)
    interrupted,im,ih=q.interrupted_plan(root/q.INTERRUPTED,root,ctx,candidate,now)
    folder=p.m.scope.checked_folder(folder,root,q.RECOVERY_PREFIX);marker=root/q.RECOVERY_MARKER
    mf=p.m.native.complete_manifest(folder)
    require(folder.name==PLAN and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==PLAN
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-notifications.tf.json","audit-notifications.tfplan","results.json"}
            |{label+s for label in LABELS for s in (".stdout",".stderr")},"Exact completed recovery plan archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    saved=folder/"audit-notifications.tfplan"
    require(j["source_commit"]==PLAN_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("plan_verified","state_unchanged_verified","prior_post_change_s3_delivery_verified","actual_cloudwatch_delivery_verified"))
        and all(j[k] is False for k in ("apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["archived_aws_reads"])==(6,2,6)
        and j["interrupted_plan"]==q.INTERRUPTED and j["interrupted_plan_manifest_sha256"]==ih
        and j["cw_final_evidence"]==q.FINAL and j["cw_final_manifest_sha256"]==ctx["cw_final_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and p.digest(raw)==ctx["hashes"][q.FILE]
        and j["backend_sha256"]==ctx["cw_final_journal"]["backend_sha256"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-notifications.tf.json"]
        and (folder/"candidate-notifications.tf.json").read_bytes()==candidate
        and saved.stat().st_size>0 and j["plan_sha256"]==mf[saved.name]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n",
        "Exact plan journal/candidate/bin differs")
    sample=j["cloudwatch_sample"];sources={x["source"] for x in sample["matched_events"]}
    require(sample["actual_cloudwatch_delivery_verified"] is True and sample["home_region_only"] is True
        and 1<=len(sample["matched_events"])<=sample["sampled_events"]<=f.MAX_CW_EVENTS
        and sources and sources<={"state-bucket","access-log-bucket"}
        and sample["state_data_event_delivery"]==("state-bucket" in sources)
        and sample["access_log_data_event_delivery"]==("access-log-bucket" in sources),
        "Verified CloudWatch delivery sample differs")
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Archived pinned tools or operator differs")
    before=read("state-before");p.verify_state_same(ctx["state"],before);p.verify_state_same(before,read("state-after"))
    require(j["state_lineage"]==before["lineage"] and j["state_serial"]==before["serial"],"Exact state lineage/serial differs")
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    require((folder/"notification-absence.stderr").read_bytes()==b"","Prior notification metadata error")
    q.notification_absence((folder/"notification-absence.stdout").read_bytes())
    absence_queue((folder/"queue-absence.stdout").read_bytes(),(folder/"queue-absence.stderr").read_bytes())
    show=read("show");counts=q.verify_plan(show,ctx["cw_final_show"],ctx["owner"]["Account"],ctx["actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"])
    require(all(j[k]==v for k,v in counts.items()),"Exact saved plan counts differ")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"]);planned=r.ep.utc(show["timestamp"])
    ij=json.loads((interrupted/"results.json").read_text())
    require(r.ep.utc(ij["observed_at_utc"])<=approved<=planned<=stamp<=now,"Plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    if check_age:fresh(folder,j,show,now,start=True)
    return {**ctx,"audit_interrupted_folder":interrupted,"audit_interrupted_manifest":im,
        "audit_plan_folder":folder,"audit_plan_manifest":mf,"audit_plan_journal":j,
        "audit_plan_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),"audit_show":show,"audit_candidate":candidate}

def verify_queue_state(queue,policy,notify,account,bucket):
    arn=q.queue_arn(account);url=q.queue_url(account)
    require(queue["id"]==url and queue["url"]==url and queue["arn"]==arn and queue["name"]==q.NAME
        and queue["sqs_managed_sse_enabled"] is True and queue["fifo_queue"] is False
        and queue["message_retention_seconds"]==345600 and queue["visibility_timeout_seconds"]==30
        and queue["receive_wait_time_seconds"]==0 and not queue.get("kms_master_key_id")
        and not queue.get("redrive_policy") and not queue.get("redrive_allow_policy") and queue["tags_all"]==q.TAGS,
        "Exact new encrypted queue differs")
    require(policy["queue_url"]==url and policy["id"]==url,"Exact queue policy identity differs")
    g.policy_equal(policy["policy"],q.policy(account,bucket))
    if queue.get("policy"):g.policy_equal(queue["policy"],q.policy(account,bucket))
    require(not notify.get("eventbridge") and notify["bucket"]==bucket and notify["id"]==bucket
        and not notify.get("topic") and not notify.get("lambda_function") and len(notify["queue"])==1,"Exact notification identity/scope differs")
    target=notify["queue"][0]
    require(target["id"]==q.ID and target["queue_arn"]==arn and target["events"]==["s3:ObjectCreated:*"]
        and target["filter_prefix"]==q.prefix(account) and not target.get("filter_suffix"),"Exact object-created notification differs")

def verify_post(before,after,show,canonical_before,canonical_after,account,bucket):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"Applied state identity did not advance")
    original=g.values(canonical_before["values"],97);actual=g.values(canonical_after["values"],100);rows=g.rows(show,100)
    require(set(actual)==set(original)|q.NEW==set(rows),"Exact 100 resource inventory differs")
    for addr,old in original.items():
        observed=actual[addr];ch=rows[addr]["change"]
        require(all(observed.get(k)==old[k] for k in ("id","arn") if k in old)
            and ch["actions"]==["no-op"] and observed in (old,ch["after"]),"Existing resource changed: "+addr)
    for addr in q.NEW:
        ch=rows[addr]["change"];known=ch["after"];unknown=ch.get("after_unknown",{});observed=actual[addr]
        require(ch["actions"]==["create"],"Unexpected new resource action")
        for k,v in known.items():
            if r.f.cp.unknown(unknown.get(k)):continue
            w=observed.get(k)
            if k=="policy" and addr==q.POLICY:g.policy_equal(w,q.policy(account,bucket));continue
            if addr==q.QUEUE and k=="policy" and not v:
                if w:g.policy_equal(w,q.policy(account,bucket))
                continue
            if addr==q.QUEUE and k in ("kms_master_key_id","name_prefix","redrive_policy","redrive_allow_policy") and (v,w)==(None,""):continue
            if addr==q.QUEUE and k=="tags" and (v,w)==(None,{}):continue
            if addr==q.NOTIFY and k in ("topic","lambda_function") and v in (None,[]) and w in (None,[]):continue
            if addr==q.NOTIFY and k=="queue" and isinstance(v,list) and isinstance(w,list) and len(v)==len(w)==1:
                require({**v[0],"filter_suffix":v[0].get("filter_suffix") or ""}
                    =={**w[0],"filter_suffix":w[0].get("filter_suffix") or ""},"Notification queue fields differ")
                continue
            require(w==v,"Applied new known field differs: "+addr+"."+k)
    verify_queue_state(actual[q.QUEUE],actual[q.POLICY],actual[q.NOTIFY],account,bucket)
    return actual

def verify_live(queue_url,attrs,tags,notify,account,bucket):
    require(queue_url=={"QueueUrl":q.queue_url(account)},"Exact live queue URL differs")
    z=attrs["Attributes"]
    require(z["QueueArn"]==q.queue_arn(account) and z["SqsManagedSseEnabled"]=="true"
        and z["MessageRetentionPeriod"]=="345600" and z["VisibilityTimeout"]=="30"
        and z["ReceiveMessageWaitTimeSeconds"]=="0" and z.get("FifoQueue","false")=="false"
        and not any(z.get(k) for k in ("KmsMasterKeyId","RedrivePolicy","RedriveAllowPolicy")),
        "Exact live encrypted queue configuration differs")
    g.policy_equal(z["Policy"],q.policy(account,bucket))
    require(tags=={"Tags":q.TAGS},"Exact queue tags differ")
    require(not set(notify)-{"QueueConfigurations"} and len(notify["QueueConfigurations"])==1,"Unexpected live bucket notification scope")
    row=notify["QueueConfigurations"][0]
    require(row=={"Id":q.ID,"QueueArn":q.queue_arn(account),"Events":["s3:ObjectCreated:*"],
        "Filter":{"Key":{"FilterRules":[{"Name":"prefix","Value":q.prefix(account)}]}}},"Exact live object notification differs")
    count=z["ApproximateNumberOfMessages"];require(isinstance(count,str) and count.isdigit(),"Invalid approximate message count")
    return int(count)

def main():
    require(len(sys.argv)==2,"Pass exact successful audit notification recovery plan folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc);d.time_gate(now());c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",AWS_CLI_ERROR_FORMAT="json",
        TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip();rel=tf.relative_to(repo).as_posix()
    old_retention=git("show",g.a.PLAN_COMMIT+":"+rel+"/"+e.FILE)
    old_key=git("show",a.PLAN_COMMIT+":"+rel+"/"+g.KEYFILE)
    old_trail=git("show",f.f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_key=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.KEYFILE)
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-audit-notification-apply-*")),
            "Prior or uncertain apply; preserve evidence; never repeat")
    no_attempt()
    ctx=completed_plan(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now())
    folder=ctx["audit_plan_folder"];candidate=ctx["audit_candidate"];pj=ctx["audit_plan_journal"];show=ctx["audit_show"]
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual0=ctx["actual"];bucket=actual0["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==pj["backend_sha256"],"Protected backend checksum differs")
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply","cw_final","audit_interrupted","audit_plan")),
            "Source/provider/backend or exact archive differs")
    guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Apply ONLY exact fresh saved plan: 3 creates (encrypted SQS queue, exact queue policy, audit-bucket notification), 97 unchanged.")
    print("No updates/deletes/replacements, new KMS key, email, CloudTrail SNS change, deployment or Project 2.")
    print("AWS S3 validates the notification destination and may send its built-in test message; no manual message publication or consumption.")
    print("SQS requests/notifications may incur ongoing charges. Same INR 4000 estimate, NOT a hard cap; actual bill/headroom unknown. No added allowance.")
    print("13 scoped direct reads, two state pulls, exact saved-plan apply/temporary lock. Source reconciliation and actual message receipt remain separate.")
    require(input("Type "+APPROVAL+" to authorize exact changes and ongoing queue charges: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt();fresh(folder,pj,show,now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-audit-notification-apply-",dir=root))
    print("Private audit notification apply evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    (out/"approved-workload.tfvars.json").write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-notifications.tf.json").write_bytes(candidate)
    saved=out/"approved-audit-notifications.tfplan";saved.write_bytes((folder/"audit-notifications.tfplan").read_bytes())
    require(p.digest(saved.read_bytes())==pj["plan_sha256"],"Exact binary copy differs")
    reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "plan_evidence":folder.name,"plan_manifest_sha256":ctx["audit_plan_manifest_sha256"],"plan_sha256":pj["plan_sha256"],
        "candidate_sha256":p.digest(candidate),
        "apply_attempted":False,"apply_returned_zero":False,"apply_succeeded":False,"state_verified":False,
        "live_configuration_verified":False,"source_reconciled":False,"final_noop":False,
        "actual_cloudwatch_delivery_verified":True,"post_change_s3_delivery_verified":True,"actual_notification_delivery_verified":False,"formal_acceptance":False}
    def save():
        with (out/"results.json").open("w") as file:
            file.write(json.dumps(report,indent=2)+"\n");file.flush();os.fsync(file.fileno())
    def call(label,args,timeout=120,missing_queue=False):
        if not report["apply_attempted"]:d.time_gate(now(),approved)
        x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_queue:
            require(x.returncode!=0,"Exact queue absence not proven");absence_queue(x.stdout,x.stderr)
        else:require(x.returncode==0,label+" failed; preserve evidence, never repeat attempted apply")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in OPS,"Unexpected direct read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_queue=missing)
        if missing:return None
        if label=="notification-absence":
            require((out/(label+".stderr")).read_bytes()==b"","Unexpected notification metadata warning/error")
            return q.notification_absence(raw)
        return json.loads(raw)
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def trail():
        arn=actual0[f.q.TRAIL]["arn"]
        return (aws("trail","cloudtrail","get-trail","--name",arn),
            aws("trail-status","cloudtrail","get-trail-status","--name",arn),
            aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn))
    save()
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-private-audit-notification-apply-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==q.FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,q.FILE:p.digest(candidate)}
                    and (data/"terraform.tfstate").read_bytes()==backend_raw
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
            version=json.loads(terraform("version",["version","-json"]))
            require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differs")
            require(json.loads(terraform("canonical-before",["show","-json",str(folder/"state-before.stdout")]))==ctx["canonical"],
                "Exact baseline state re-decode differs")
            decoded=json.loads(terraform("show-approved",["show","-json",str(saved)]))
            require(decoded==show,"Exact saved binary re-decode differs");q.verify_plan(decoded,ctx["cw_final_show"],account,bucket)
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            f.ac.verify_trail(*trail(),json.loads((ctx["cw_final_folder"]/"trail-key.stdout").read_text()),ctx,actual0,enabled=True)
            aws("notification-absence","s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account)
            aws("queue-absence","sqs","get-queue-url","--queue-name",q.NAME,"--queue-owner-aws-account-id",account,missing=True)
            candidate_guard();d.time_gate(now(),approved);fresh(folder,pj,decoded,now(),start=True)
            require((d.END-now()).total_seconds()>=600 and p.digest(saved.read_bytes())==pj["plan_sha256"],"Approval or saved plan checksum differs")
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            report["apply_attempted"]=True;save()
            print("Exact saved plan, notification/queue absence, protected state and cost consent verified. Applying once.",flush=True)
            result=terraform("apply",args,600);report["apply_returned_zero"]=True;save()
            require(b"Apply complete! Resources: 3 added, 0 changed, 0 destroyed." in result,"Apply summary differs; never retry")
            report["apply_succeeded"]=True;save()
            after=json.loads(terraform("state-after",["state","pull"]))
            canon=json.loads(terraform("canonical-after",["show","-json",str(out/"state-after.stdout")]))
            actual=verify_post(before,after,decoded,ctx["canonical"],canon,account,bucket)
            newhead=head("state-head-after");p.verify_head(newhead,newhead,ctx["key"])
            require(newhead["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            report["state_verified"]=True;save()
            url=q.queue_url(account)
            report["approximate_visible_messages"]=verify_live(
                aws("queue-url","sqs","get-queue-url","--queue-name",q.NAME,"--queue-owner-aws-account-id",account),
                aws("queue-attributes","sqs","get-queue-attributes","--queue-url",url,"--attribute-names","All"),
                aws("queue-tags","sqs","list-queue-tags","--queue-url",url),
                aws("notification-after","s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account),
                account,bucket)
            candidate_guard();require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(live_configuration_verified=True,managed=100,create_count=3,update_count=0,existing_noops=97)
            print("STAGE 7 AUDIT NOTIFICATION APPLY PASS: encrypted queue and exact audit-bucket notification active; 100 identities, 97 unchanged.")
            print("Approximate visible messages:",report["approximate_visible_messages"],"; actual message content delivery remains separate.")
            print("Source reconciliation and final no-op pending. Do not run other Terraform commands.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; preserve private evidence, never repeat an attempted apply.",file=sys.stderr);sys.exit(1)
