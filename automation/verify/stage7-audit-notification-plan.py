"""Plan only: exact encrypted audit-bucket object notifications to a dedicated queue."""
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
spec=importlib.util.spec_from_file_location("cw_final",HERE/"stage7-cloudtrail-cloudwatch-final-review.py")
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
q,m,a,g,e,c,d,r,p,require=f.q,f.m,f.a,f.g,f.e,f.c,f.d,f.r,f.p,f.require
FINAL="stage7-cloudtrail-cloudwatch-final-review-apta49vi"
FINAL_COMMIT="cece4fbfa17a01fc18188d2adaa9c4e7033348ed"
MARKER="stage7-audit-notification-plan-attempt.txt"
APPROVAL="PLAN-PROJECT1-AUDIT-NOTIFICATIONS"
INTERRUPTED="stage7-audit-notification-plan-gx4f_wtd"
INTERRUPTED_COMMIT="7c219ffd3fb0fb86a9c41b9fe152c71bb2a6e243"
RECOVERY_MARKER="stage7-audit-notification-plan-recovery-attempt.txt"
RECOVERY_PREFIX="stage7-audit-notification-plan-recovery-"
RECOVERY_APPROVAL="RECOVER-PROJECT1-AUDIT-NOTIFICATIONS-PLAN"
INTERRUPTED_LABELS=("version","workspace","validate","identity","state-head-before","state-before",
    "trail","trail-status","trail-selectors","notification-absence")
FILE=q.FILE
KEYFILE=q.KEYFILE
QUEUE="aws_sqs_queue.stage7_audit_notifications"
POLICY="aws_sqs_queue_policy.stage7_audit_notifications"
NOTIFY="aws_s3_bucket_notification.stage7_cloudtrail"
NEW={QUEUE,POLICY,NOTIFY}
NAME="project1-audit-object-notifications"
ID="project1-audit-object-created"
TAGS=g.TAGS
MAX_READS=9
ACCOUNT_VAR=q.ACCOUNT_VAR
BUCKET_VAR="${local.stage7_cloudtrail_delivery_bucket}"
FINAL_LABELS=("version","workspace","validate","canonical-enabled","identity","state-head-before","state-before",
    "trail","trail-status","trail-selectors","trail-key","logs-key","log","role","policy","role-policies","attached-policies",
    "plan","show","state-after","state-head-after")

def queue_arn(account):
    return "arn:aws:sqs:us-east-1:"+account+":"+NAME
def queue_url(account):
    return "https://sqs.us-east-1.amazonaws.com/"+account+"/"+NAME
def prefix(account):
    return "AWSLogs/"+account+"/"
def policy(account,bucket):
    arn=queue_arn(account)
    return {"Version":"2012-10-17","Statement":[
        {"Sid":"ExactAuditBucket","Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},
         "Action":"sqs:SendMessage","Resource":arn,"Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:s3:::"+bucket},
         "StringEquals":{"aws:SourceAccount":account}}},
        {"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*","Action":"sqs:*","Resource":arn,
         "Condition":{"Bool":{"aws:SecureTransport":"false","aws:PrincipalIsAWSService":"false"}}}]}

def candidate_source(raw):
    desired=json.loads(raw);rs=desired["resource"];trail=rs["aws_cloudtrail"]["stage7_object_audit"]
    require(trail["enable_logging"] is True and trail["is_multi_region_trail"] is True
        and trail["cloud_watch_logs_group_arn"]==q.arns(ACCOUNT_VAR)[0]+":*"
        and not set(("aws_sqs_queue","aws_sqs_queue_policy","aws_s3_bucket_notification"))&set(rs),
        "Exact active reconciled source without notification configuration required")
    rs["aws_sqs_queue"]={"stage7_audit_notifications":{"name":NAME,"sqs_managed_sse_enabled":True,
        "fifo_queue":False,"message_retention_seconds":345600,"visibility_timeout_seconds":30,
        "receive_wait_time_seconds":0}}
    rs["aws_sqs_queue_policy"]={"stage7_audit_notifications":{"queue_url":queue_url(ACCOUNT_VAR),
        "policy":json.dumps(policy(ACCOUNT_VAR,BUCKET_VAR),separators=(",",":")),"depends_on":[QUEUE]}}
    rs["aws_s3_bucket_notification"]={"stage7_cloudtrail":{"bucket":BUCKET_VAR,"eventbridge":False,
        "queue":[{"id":ID,"queue_arn":queue_arn(ACCOUNT_VAR),"events":["s3:ObjectCreated:*"],"filter_prefix":prefix(ACCOUNT_VAR)}],
        "depends_on":[POLICY,"aws_s3_bucket.stage7_cloudtrail"]}}
    return (json.dumps(desired,indent=2)+"\n").encode()

def final_archive(folder,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now):
    ctx=f.completed_apply(root/f.APPLY,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-cloudwatch-final-review-")
    marker=root/f.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==FINAL and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==FINAL
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","cloudtrail-cloudwatch-noop.tfplan","results.json"}
        |{label+s for label in FINAL_LABELS for s in (".stdout",".stderr")},"Exact final CloudWatch archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==FINAL_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("source_reconciled","live_configuration_verified","final_noop","state_unchanged_verified","post_change_s3_delivery_verified"))
        and all(j[k] is False for k in ("actual_cloudwatch_delivery_verified","aws_mutations","apply_attempted","formal_acceptance"))
        and j["apply_evidence"]==f.APPLY and j["apply_manifest_sha256"]==ctx["cw_apply_manifest_sha256"]
        and j["source_sha256"]==p.digest(ctx["cw_candidate"]) and j["source_key_sha256"]==p.digest(ctx["cw_key_candidate"])
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["cw_plan_journal"]["backend_sha256"]
        and (j["managed_noops"],j["state_pulls"])==(97,2) and 13<=j["aws_reads"]<=f.MAX_READS
        and j["plan_sha256"]==mf["cloudtrail-cloudwatch-noop.tfplan"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"],"Exact final journal differs")
    cw=j["cloudwatch_sample"];s3=j["s3_sample"]
    require(cw["actual_cloudwatch_delivery_verified"] is False and cw["matched_events"]==[]
        and cw["home_region_only"] is True and s3["home_region_only"] is True
        and all(s3[k] is True for k in ("state_data_event_delivery","access_log_data_event_delivery","post_change_s3_delivery_verified"))
        and {x["source"] for x in s3["matched_events"]}=={"state-bucket","access-log-bucket"}
        and 1<=len(s3["samples"])<=8,"Archived delivery dispositions differ")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["cw_apply_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Final chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity");valid=read("validate");actual=ctx["actual"]
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0 and identity["Account"]==ctx["owner"]["Account"]
        and identity["Arn"]==ctx["owner"]["Arn"] and read("canonical-enabled")==ctx["canonical"],"Archived pinned tools/state differs")
    p.verify_state_same(ctx["state"],read("state-before"));p.verify_state_same(ctx["state"],read("state-after"))
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    f.ac.verify_trail(read("trail"),read("trail-status"),read("trail-selectors"),read("trail-key"),ctx,actual,enabled=True)
    r.f.v.verify_policy(read("logs-key")["Policy"],actual[q.KEY]["policy"])
    require(f.ac.verify_log(read("log"),actual[q.LOG])==j["stored_bytes"],"Archived group differs")
    f.ac.verify_role(read("role"),read("policy"),read("role-policies"),read("attached-policies"),actual)
    show=read("show");require(f.verify_noop(show,ctx)==j["reviewed_metadata_mirrors"],"Archived no-op differs")
    return {**ctx,"cw_final_folder":folder,"cw_final_manifest":mf,"cw_final_journal":j,"cw_final_show":show,
        "cw_final_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes())}

def verify_plan(show,baseline,account,bucket):
    require(show.get("applyable") is True and show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(z.get("previous_address") or z.get("deposed") for z in show["resource_changes"])
        and show["variables"]==baseline["variables"] and show.get("output_changes",{})==baseline.get("output_changes",{})
        and e.keyed(show.get("resource_drift",[]))==e.keyed(baseline.get("resource_drift",[]))
        and e.keyed([z for z in show["resource_changes"] if z["mode"]!="managed"])
        ==e.keyed([z for z in baseline["resource_changes"] if z["mode"]!="managed"]),"Unexpected scope or drift")
    old=g.rows(baseline,97);new=g.rows(show,100);prior=g.values(show["prior_state"]["values"],97);planned=g.values(show["planned_values"],100)
    require(set(new)==set(old)|NEW and not set(old)&NEW and set(prior)==set(old)
        and prior==g.values(baseline["prior_state"]["values"],97) and set(planned)==set(new),"Exact inventory differs")
    for addr,row in old.items():
        ch=new[addr]["change"];before=prior[addr]
        require(row["change"]["actions"]==ch["actions"]==["no-op"]
            and row["change"]["before"]==row["change"]["after"]==ch["before"]==ch["after"]==before==planned[addr]
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),
            "Existing resource changed: "+addr)
    for addr in NEW:
        ch=new[addr]["change"];unknown=ch.get("after_unknown",{})
        require(ch["actions"]==["create"] and ch["before"] is None and not ch.get("replace_paths")
            and not ch.get("importing") and all(planned[addr].get(k)==v for k,v in ch["after"].items() if not r.f.cp.unknown(unknown.get(k))),
            "New resource scope differs: "+addr)
    queue=new[QUEUE]["change"]["after"];pol=new[POLICY]["change"]["after"];notify=new[NOTIFY]["change"]["after"]
    require(queue["name"]==NAME and queue["sqs_managed_sse_enabled"] is True and queue["fifo_queue"] is False
        and queue["message_retention_seconds"]==345600 and queue["visibility_timeout_seconds"]==30 and queue["receive_wait_time_seconds"]==0
        and not queue.get("kms_master_key_id") and not queue.get("redrive_policy") and not queue.get("redrive_allow_policy")
        and not queue.get("policy") and queue.get("tags_all")==TAGS,"Exact encrypted queue differs")
    require(pol["queue_url"]==queue_url(account),"Exact queue policy destination differs")
    g.policy_equal(pol["policy"],policy(account,bucket))
    require(not notify.get("eventbridge") and notify["bucket"]==bucket and not notify.get("topic") and not notify.get("lambda_function")
        and len(notify["queue"])==1,"Unexpected notification scope")
    target=notify["queue"][0]
    require(target["id"]==ID and target["queue_arn"]==queue_arn(account) and target["events"]==["s3:ObjectCreated:*"]
        and target["filter_prefix"]==prefix(account) and not target.get("filter_suffix"),"Exact bucket notification differs")
    return {"create_count":3,"update_count":0,"existing_noops":97,"delete_count":0,"replacement_count":0}

def notification_absence(raw):
    # AWS CLI JSON output legitimately emits no text for an empty response.
    # Only use this decoder AFTER a verified successful exact GetBucketNotificationConfiguration call.
    require(isinstance(raw,bytes),"Unexpected notification response type")
    result={} if not raw.strip() else json.loads(raw)
    require(result=={},"Existing notification configuration would be overwritten")
    return result

def interrupted_plan(folder,root,ctx,candidate,now):
    folder=p.m.scope.checked_folder(folder,root,"stage7-audit-notification-plan-")
    marker=root/MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==INTERRUPTED and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==INTERRUPTED
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-notifications.tf.json","results.json"}
            |{label+s for label in INTERRUPTED_LABELS for s in (".stdout",".stderr")},
        "Exact interrupted pre-plan archive required; no prior saved plan")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==INTERRUPTED_COMMIT and j["owner_approved"] is True
        and all(j[k] is False for k in ("plan_verified","state_unchanged_verified","apply_attempted","aws_mutations","formal_acceptance","actual_cloudwatch_delivery_verified"))
        and j["prior_post_change_s3_delivery_verified"] is True and (j["aws_reads"],j["state_pulls"])==(6,1)
        and j["cw_final_evidence"]==FINAL and j["cw_final_manifest_sha256"]==ctx["cw_final_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["cw_final_journal"]["backend_sha256"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-notifications.tf.json"]
        and (folder/"candidate-notifications.tf.json").read_bytes()==candidate
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and (folder/"notification-absence.stdout").read_bytes()==b""
        and (folder/"notification-absence.stderr").read_bytes()==b"",
        "Interrupted journal, candidate or exact blank response differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["cw_final_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Interrupted chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],
        "Interrupted tool or operator evidence differs")
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"])
    p.verify_state_same(ctx["state"],read("state-before"))
    f.ac.verify_trail(read("trail"),read("trail-status"),read("trail-selectors"),
        json.loads((ctx["cw_final_folder"]/"trail-key.stdout").read_text()),ctx,ctx["actual"],enabled=True)
    return folder,mf,p.digest((folder/"checksums.txt").read_bytes())

def main():
    require(len(sys.argv)==2 or (len(sys.argv)==4 and sys.argv[2]=="--recover"),
        "Pass exact completed CloudTrail CloudWatch final review and optional exact --recover archive")
    recovering=len(sys.argv)==4
    marker_name=RECOVERY_MARKER if recovering else MARKER
    approval=RECOVERY_APPROVAL if recovering else APPROVAL
    max_reads=6 if recovering else MAX_READS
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
    old_trail=git("show",f.f.APPLY_COMMIT+":"+rel+"/"+FILE)
    multi_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+FILE)
    multi_key=git("show",f.APPLY_COMMIT+":"+rel+"/"+KEYFILE)
    ctx=final_archive(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now())
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual=ctx["actual"]
    candidate=candidate_source((tf/FILE).read_bytes());bucket=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["cw_final_journal"]["backend_sha256"],"Protected backend checksum differs")
    interrupted=interrupted_plan(Path(sys.argv[3]),root,ctx,candidate,now()) if recovering else None
    def no_attempt():
        marker=root/marker_name
        require(not marker.exists() and not marker.is_symlink(),"Prior or uncertain preview/recovery; preserve evidence")
        if recovering:
            require({x.name for x in root.glob("stage7-audit-notification-plan-*")}=={INTERRUPTED,MARKER},
                "Unexpected notification attempt; preserve all evidence")
        else:
            require(not list(root.glob("stage7-audit-notification-plan-*")),"Prior or uncertain preview; preserve evidence")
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply","cw_final")),
            "Source/provider/backend or exact archive differs")
        if interrupted:
            require(p.m.native.complete_manifest(interrupted[0])==interrupted[1]
                and (root/MARKER).is_file() and not (root/MARKER).is_symlink()
                and (root/MARKER).read_text().strip()==INTERRUPTED,
                "Original interrupted archive/marker changed")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("CloudTrail CloudWatch configuration and 97 no-ops verified. S3 delivery passed; CloudWatch event proof still OPEN.")
    print("Plan ONLY: one encrypted SQS queue (4-day message retention), exact S3-only queue policy, one audit bucket notification.")
    print("Existing 97 resources unchanged; no new key, email, SNS trail change, apply, deployment or Project 2.")
    print("S3 object-created messages only under the account audit prefix. No message consumption or deletion.")
    print("Future SQS requests may cost more. Same INR 4000 estimate, not a cap; no additional costs approved by preview.")
    if recovering:
        print("Original six reads archived; no previous plan created. Exact empty notification response decoder fixed.")
    print(str(max_reads)+" new direct reads including one bounded CloudWatch sample, two state pulls and pinned preview/temporary lock.")
    require(input("Type "+approval+" to approve plan only: ").strip()==approval,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix=RECOVERY_PREFIX if recovering else "stage7-audit-notification-plan-",dir=root))
    print("Private audit notification plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-notifications.tf.json").write_bytes(candidate)
    saved=out/"audit-notifications.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "cw_final_evidence":FINAL,"cw_final_manifest_sha256":ctx["cw_final_manifest_sha256"],
        "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),
        "candidate_sha256":p.digest(candidate),
        "plan_verified":False,"state_unchanged_verified":False,"apply_attempted":False,"aws_mutations":False,
        "prior_post_change_s3_delivery_verified":True,"actual_cloudwatch_delivery_verified":False,"formal_acceptance":False}
    if interrupted:
        report.update(interrupted_plan=INTERRUPTED,interrupted_plan_manifest_sha256=interrupted[2],archived_aws_reads=6)
    def call(label,args,timeout=120,code=0,missing_queue=False):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_queue:require(r.monitor.m.missing(x,["AWS.SimpleQueueService.NonExistentQueue","QueueDoesNotExist"],"GetQueueUrl"),"Exact new queue absence not proven")
        else:require(x.returncode==code,label+" failed or unexpected return code; no apply")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=max_reads and (service,op) in {("sts","get-caller-identity"),("s3api","head-object"),("cloudtrail","get-trail"),("cloudtrail","get-trail-status"),("cloudtrail","get-event-selectors"),("s3api","get-bucket-notification-configuration"),("sqs","get-queue-url")},
            "Unexpected direct metadata read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_queue=missing)
        if missing:return None
        if (service,op)==("s3api","get-bucket-notification-configuration"):
            require((out/(label+".stderr")).read_bytes()==b"","Unexpected notification metadata warning/error")
            return notification_absence(raw)
        return json.loads(raw)
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    def enough_time():
        d.time_gate(now(),approved);require((d.END-now()).total_seconds()>=600 and (now()-approved).total_seconds()<=3000,"Less than ten minutes remain")
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-private-audit-notification-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,FILE:p.digest(candidate)}
                    and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
            def terraform(label,argv,timeout=120,code=0):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
                    ["show","-json",str(saved)],args),"Unexpected Terraform action")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout,code)
            candidate_guard()
            version=json.loads(terraform("version",["version","-json"]))
            require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differs")
            valid=json.loads(terraform("validate",["validate","-json"]))
            require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Candidate validation failed")
            candidate_guard();enough_time()
            fd=os.open(root/marker_name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"]);before=json.loads(terraform("state-before",["state","pull"]))
            p.verify_state_same(ctx["state"],before)
            if not recovering:
                arn=actual[q.TRAIL]["arn"];trail=aws("trail","cloudtrail","get-trail","--name",arn)
                status=aws("trail-status","cloudtrail","get-trail-status","--name",arn)
                selectors=aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn)
                # Prior final already verified exact key; provider refresh also checks that value.
                f.ac.verify_trail(trail,status,selectors,json.loads((ctx["cw_final_folder"]/"trail-key.stdout").read_text()),ctx,actual,enabled=True)
            # Recovery verified archived trail reads and fresh protected state;
            # normal pinned provider refresh below must show zero existing changes.
            absence=aws("notification-absence","s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account)
            require(absence=={},"Existing notification configuration would be overwritten")
            aws("queue-absence","sqs","get-queue-url","--queue-name",NAME,"--queue-owner-aws-account-id",account,missing=True)
            # Sample existing events only. Do not save unredacted CloudWatch event content.
            earliest=r.ep.utc(ctx["cw_apply_journal"]["observed_at_utc"]);latest=now()
            scope={"account":account,"owner":ctx["owner"],"bucket":ctx["bucket"],"log":actual["aws_s3_bucket.access_logs"]["bucket"]}
            reads+=1
            try:
                x=subprocess.run(["aws","logs","filter-log-events","--log-group-name",q.GROUP,
                    "--start-time",str(int(earliest.timestamp()*1000)),"--end-time",str(int(latest.timestamp()*1000)),
                    "--limit",str(f.MAX_CW_EVENTS),"--filter-pattern",'{ ($.eventSource = "s3.amazonaws.com") && ($.eventCategory = "Data") }',
                    "--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate","--cli-connect-timeout","10","--cli-read-timeout","20"],
                    cwd=repo,env=env,capture_output=True,timeout=60)
                require(x.returncode==0 and len(x.stdout)<=f.MAX_CW_BYTES,"Bounded sample failed")
                report["cloudwatch_sample"]=f.cloudwatch_sample(json.loads(x.stdout),scope,earliest,latest)
                report["actual_cloudwatch_delivery_verified"]=report["cloudwatch_sample"]["actual_cloudwatch_delivery_verified"]
            except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError):
                report["cloudwatch_sample"]={"sampled_events":0,"matched_events":[],"read_error":"BOUNDED_CLOUDWATCH_SAMPLE_INCOMPLETE"}
            candidate_guard();enough_time();terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]));counts=verify_plan(show,ctx["cw_final_show"],account,bucket)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(max_reads,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 AUDIT NOTIFICATION PLAN PASS: 3 creates, 97 unchanged; zero updates/deletes/replacements.")
            print("CloudWatch delivery proof:","PASS" if report["actual_cloudwatch_delivery_verified"] else "PENDING")
            print("No apply; separate cost/change approval required. SNS, other controls and acceptance remain open.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
