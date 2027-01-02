"""Reconcile the exact applied audit notification candidate and verify final no-op plus bounded receipt."""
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
from urllib.parse import unquote_plus

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("audit_recovery",HERE/"stage7-audit-notification-apply-recovery.py")
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
a,q,f,g,e,c,d,r,p,require=v.a,v.q,v.f,v.g,v.e,v.c,v.d,v.r,v.p,v.require
REVIEW="stage7-audit-notification-recovery-9tqfipg1"
REVIEW_COMMIT="1afdb0e2ab1ca0926f8d20f4da3170e4e071d037"
MARKER="stage7-audit-notification-final-review-attempt.txt"
APPROVAL="VERIFY-PROJECT1-AUDIT-NOTIFICATIONS-FINAL"
LABELS=("version","workspace","identity","state-head-before","state-old-version","state-current","canonical-current",
    "queue-url","queue-attributes","queue-tags","notification")
MAX_READS=8 # 7 metadata + one receipt, no deletion

def verify_live(queue_url,attrs,tags,notify,account,bucket):
    # AWS SDK/CLI may represent the same prefix enum as Prefix or prefix.
    # Normalize only this exact one filter-name field, without broadening anything.
    clone=deepcopy(notify)
    require(set(clone)=={"QueueConfigurations"} and len(clone["QueueConfigurations"])==1,"Unexpected notification destination inventory")
    rules=clone["QueueConfigurations"][0]["Filter"]["Key"]["FilterRules"]
    require(isinstance(rules,list) and len(rules)==1 and rules[0]["Name"] in ("Prefix","prefix"),"Unexpected filter name")
    rules[0]["Name"]="prefix"
    return a.verify_live(queue_url,attrs,tags,clone,account,bucket)

def archived_review(folder,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now):
    ctx=v.interrupted(root/v.ORIGINAL,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now,original_source=original_source)
    folder=p.m.scope.checked_folder(folder,root,"stage7-audit-notification-recovery-");marker=root/v.MARKER
    mf=p.m.native.complete_manifest(folder)
    require(folder.name==REVIEW and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==REVIEW
        and set(mf)=={"terraform-cli.tfrc","results.json"}|{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact interrupted read-only review archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==REVIEW_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("archived_apply_verified","state_verified","actual_cloudwatch_delivery_verified","post_change_s3_delivery_verified"))
        and all(j[k] is False for k in ("state_unchanged_verified","live_configuration_verified","actual_notification_delivery_verified",
            "aws_mutations","apply_attempted","source_reconciled","final_noop","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(7,1)
        and j["interrupted_evidence"]==v.ORIGINAL and j["interrupted_manifest_sha256"]==ctx["audit_apply_manifest_sha256"]
        and j["plan_manifest_sha256"]==ctx["audit_plan_manifest_sha256"]
        and j["reviewed_metadata"]=={"kms_data_key_reuse_period_seconds":[0,300],"kms_master_key_id":[None,""],"notification_optional_suffix":"empty"}
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n",
        "Archived recovery journal differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["audit_apply_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Recovery chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    ver=read("version");ident=read("identity")
    require(ver["terraform_version"]==ctx["version"]["terraform_version"] and ver["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and ident["Account"]==ctx["owner"]["Account"] and ident["Arn"]==ctx["owner"]["Arn"],"Archived tools/operator differs")
    head=read("state-head-before");p.verify_head(head,head,ctx["key"])
    require(head["VersionId"]!=ctx["head"]["VersionId"],"Applied state version missing")
    p.verify_head(ctx["head"],read("state-old-version"),ctx["key"])
    p.verify_state_same(ctx["applied_state"],read("state-current"))
    require(read("canonical-current")==ctx["applied_canonical"],"Archived applied canonical state differs")
    account=ctx["owner"]["Account"];bucket=ctx["applied_actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    notification=read("notification")
    require(notification["QueueConfigurations"][0]["Filter"]["Key"]["FilterRules"][0]["Name"]=="Prefix",
        "Exact known capitalized prefix representation required")
    verify_live(read("queue-url"),read("queue-attributes"),read("queue-tags"),notification,account,bucket)
    return {**ctx,"audit_review_folder":folder,"audit_review_manifest":mf,
        "audit_review_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),"audit_review_journal":j,
        "state":ctx["applied_state"],"canonical":ctx["applied_canonical"],"actual":ctx["applied_actual"],"head":head,
        "hashes":{**ctx["hashes"],q.FILE:p.digest(ctx["audit_candidate"])}}

def equivalent(addr,old,value,known,actual,account,bucket):
    if old==value:return True
    if addr not in q.NEW:return f.equivalent(addr,old,value,known,actual)
    if set(old)!=set(value):return False
    for field,before in old.items():
        after=value[field]
        if before==after:continue
        if addr==q.QUEUE:
            if field=="policy":
                for x in (before,after):
                    if x in (None,""):continue
                    try:g.policy_equal(x,q.policy(account,bucket))
                    except (ValueError,KeyError,TypeError):return False
                continue
            if field=="tags" and (before,after) in ((None,{}),({},None)):continue
            if field in ("name_prefix","kms_master_key_id","redrive_policy","redrive_allow_policy") and (before,after) in ((None,""),("",None)):continue
            if field=="kms_data_key_reuse_period_seconds" and (before,after) in ((0,300),(300,0))                     and old.get("sqs_managed_sse_enabled") is True and value.get("sqs_managed_sse_enabled") is True                     and not old.get("kms_master_key_id") and not value.get("kms_master_key_id"):continue
        if addr==q.POLICY and field=="policy":
            try:g.policy_equal(before,q.policy(account,bucket));g.policy_equal(after,q.policy(account,bucket))
            except (ValueError,KeyError,TypeError):return False
            continue
        if addr==q.NOTIFY and field in ("topic","lambda_function") and before in (None,[]) and after in (None,[]):continue
        if addr==q.NOTIFY and field=="queue" and isinstance(before,list) and isinstance(after,list) and len(before)==len(after)==1:
            if {**before[0],"filter_suffix":before[0].get("filter_suffix") or ""}=={**after[0],"filter_suffix":after[0].get("filter_suffix") or ""}:continue
        return False
    return True

def verify_noop(show,ctx):
    baseline=ctx["audit_show"];actual=ctx["actual"];rows=g.rows(show,100);approved=g.rows(baseline,100)
    prior=g.values(show["prior_state"]["values"],100);planned=g.values(show["planned_values"],100)
    account=ctx["owner"]["Account"];bucket=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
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
            and equivalent(addr,old,value,known,actual,account,bucket),"Unexpected final change or refresh value: "+addr)
        if old!=value:mirrors[addr]=(old,value)
    drift=e.keyed(show.get("resource_drift",[]));require(set(drift)<=set(mirrors),"Unexpected refresh drift")
    for addr,z in drift.items():
        before,after=mirrors[addr];ch=z["change"]
        require(z.get("mode")=="managed" and ch["actions"]==["update"] and ch["before"]==before and ch["after"]==after
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),
            "Unexpected refresh difference: "+addr)
    a.verify_queue_state(planned[q.QUEUE],planned[q.POLICY],planned[q.NOTIFY],account,bucket)
    return sorted(mirrors)

def receipt_sample(response,account,bucket,earliest,latest):
    messages=response.get("Messages",[])
    require(isinstance(messages,list) and len(messages)<=10 and set(response)<={"Messages"},"Bounded SQS response differs")
    tests=0;proofs=set();invalid=0
    for msg in messages:
        try:
            body=json.loads(msg["Body"]);require(isinstance(body,dict),"Unexpected message body")
            if body.get("Event")=="s3:TestEvent":
                require(body.get("Service")=="Amazon S3" and body.get("Bucket")==bucket
                    and earliest<=r.ep.utc(body["Time"])<=latest,"Unmatched S3 destination test")
                tests+=1;continue
            records=body["Records"];require(isinstance(records,list) and 1<=len(records)<=100,"Unexpected S3 record count")
            for rec in records:
                s3=rec["s3"];obj=s3["object"];event=rec["eventName"]
                require(rec["eventSource"]=="aws:s3" and rec["awsRegion"]=="us-east-1"
                    and earliest<=r.ep.utc(rec["eventTime"])<=latest
                    and event in ("ObjectCreated:Put","ObjectCreated:Post","ObjectCreated:Copy","ObjectCreated:CompleteMultipartUpload")
                    and s3["configurationId"]==q.ID and s3["bucket"]["name"]==bucket
                    and s3["bucket"]["arn"]=="arn:aws:s3:::"+bucket
                    and unquote_plus(obj["key"]).startswith(q.prefix(account)),"Unmatched S3 object-created record")
                proofs.add(p.digest(json.dumps([rec["eventTime"],event,obj["key"],obj.get("sequencer","")],separators=(",",":")).encode()))
        except (ValueError,KeyError,TypeError,IndexError,AttributeError):invalid+=1
    return {"sampled_messages":len(messages),"matching_test_messages":tests,"matching_object_events":len(proofs),
        "event_sha256":sorted(proofs),"unmatched_or_invalid_messages":invalid,"actual_notification_delivery_verified":bool(proofs),
        "destination_test_verified":tests>0}

def main():
    require(len(sys.argv)==2,"Pass exact interrupted notification review folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc);d.time_gate(now())
    c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True,audit_notification_reconciled=True)
    env={key:value for key,value in os.environ.items() if not key.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip();rel=tf.relative_to(repo).as_posix()
    old_retention=git("show",g.a.PLAN_COMMIT+":"+rel+"/"+e.FILE)
    old_key=git("show",a.a.PLAN_COMMIT+":"+rel+"/"+g.KEYFILE)
    old_trail=git("show",f.f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_key=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.KEYFILE)
    original_source=git("show",v.ORIGINAL_COMMIT+":"+rel+"/"+q.FILE)
    ctx=archived_review(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now())
    require((tf/q.FILE).read_bytes()==ctx["audit_candidate"],
        "Exact applied candidate differs from reconciled source")
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual=ctx["actual"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["audit_plan_journal"]["backend_sha256"],"Protected backend checksum differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-audit-notification-final-review-*")),
            "Prior or uncertain review; preserve evidence")
    def guard():
        c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True,audit_notification_reconciled=True)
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply","cw_final","audit_interrupted","audit_plan","audit_apply","audit_review")),
            "Source/provider/backend or exact archive differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("STAGE 7 AUDIT NOTIFICATION SOURCE RECONCILIATION PASS: exact applied candidate and archived live scope including Prefix match Git.")
    print("Final check: 7 direct metadata reads, two protected state pulls, normal pinned preview/temporary lock; expected all 100 unchanged.")
    print("Plus ONE SQS ReceiveMessage (up to 10 existing messages, visibility 0, no delete): receive counters can increase; only sanitized proof recorded.")
    print("No apply, forced event, manual publication, new resources, deployment or Project 2. Same INR 4000 estimate, not a hard cap.")
    require(input("Type "+APPROVAL+" to approve exact final checks and bounded receipt: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-audit-notification-final-review-",dir=root))
    print("Private audit notification final review evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    saved=out/"audit-notification-noop.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "review_evidence":REVIEW,"review_manifest_sha256":ctx["audit_review_manifest_sha256"],
        "apply_manifest_sha256":ctx["audit_apply_manifest_sha256"],"source_sha256":p.digest(ctx["audit_candidate"]),
        "source_reconciled":True,"live_configuration_verified":False,"final_noop":False,"state_unchanged_verified":False,
        "actual_cloudwatch_delivery_verified":True,"post_change_s3_delivery_verified":True,"actual_notification_delivery_verified":False,"receive_attempted":False,"aws_configuration_mutations":False,"message_deletion_attempted":False,"apply_attempted":False,"formal_acceptance":False}
    def call(label,args,timeout=120):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed or unexpected changes; no apply");return x.stdout
    def aws_args(service,op,args):
        return ["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"]
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in a.OPS,"Unexpected metadata read")
        return json.loads(call(label,aws_args(service,op,args),60))
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
        "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
    def terraform(label,argv,timeout=120):
        nonlocal pulls
        require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
            ["show","-json",str(ctx["audit_apply_folder"]/"state-after.stdout")],["show","-json",str(saved)],args),
            "Unexpected Terraform action")
        if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
        return call(label,["terraform","-chdir="+str(tf),*argv],timeout)
    bucket=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"];url=q.queue_url(account)
    def sample():
        nonlocal reads
        d.time_gate(now(),approved);reads+=1;require(reads<=MAX_READS,"Unexpected receipt count")
        report["receive_attempted"]=True
        # Preserve only the fact that a receive was attempted, never a receipt handle or message body.
        with (out/"receipt-attempt.txt").open("x") as handle:
            handle.write("one bounded receive; no deletion\n");handle.flush();os.fsync(handle.fileno())
        try:
            x=subprocess.run(aws_args("sqs","receive-message",("--queue-url",url,"--max-number-of-messages","10",
                "--visibility-timeout","0","--wait-time-seconds","10")),cwd=repo,env=env,capture_output=True,timeout=60)
            require(x.returncode==0 and len(x.stdout)<=4*1024*1024,"Bounded queue sample failed/oversized")
            response=json.loads(x.stdout) if x.stdout.strip() else {}
            return receipt_sample(response,account,bucket,r.ep.utc(ctx["audit_apply_journal"]["approved_at_utc"]),now())
        except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError):
            return {"sampled_messages":0,"matching_test_messages":0,"matching_object_events":0,
                "actual_notification_delivery_verified":False,"destination_test_verified":False,"read_error":"BOUNDED_RECEIVE_INCOMPLETE"}
    try:
        version=json.loads(terraform("version",["version","-json"]))
        require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
            and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differs")
        valid=json.loads(terraform("validate",["validate","-json"]))
        require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Reconciled source validation failed")
        require(json.loads(terraform("canonical-enabled",["show","-json",str(ctx["audit_apply_folder"]/"state-after.stdout")]))==ctx["canonical"],
            "Applied state re-decode differs")
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
        identity=aws("identity","sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
        p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
        before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
        report["approximate_visible_messages"]=verify_live(
            aws("queue-url","sqs","get-queue-url","--queue-name",q.NAME,"--queue-owner-aws-account-id",account),
            aws("queue-attributes","sqs","get-queue-attributes","--queue-url",url,"--attribute-names","All"),
            aws("queue-tags","sqs","list-queue-tags","--queue-url",url),
            aws("notification","s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account),account,bucket)
        report["live_configuration_verified"]=True
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        terraform("plan",args,420);show=json.loads(terraform("show",["show","-json",str(saved)]))
        report["reviewed_metadata_mirrors"]=verify_noop(show,ctx)
        report["receipt_sample"]=sample()
        report["actual_notification_delivery_verified"]=report["receipt_sample"]["actual_notification_delivery_verified"]
        p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
        p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
        guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=100,plan_sha256=p.digest(saved.read_bytes()),
            backend_sha256=p.digest(backend_raw),tracked_source_hashes=hashes)
        print("STAGE 7 AUDIT NOTIFICATION FINAL NO-OP PASS: exact encrypted queue and notification, 100 managed no-ops.")
        print("S3 destination test:","PASS" if report["receipt_sample"]["destination_test_verified"] else "PENDING",
            "; actual object-created notification:","PASS" if report["actual_notification_delivery_verified"] else "PENDING",
            "; matched objects:",report["receipt_sample"]["matching_object_events"])
        print("Protected state unchanged; no messages deleted, no apply. Remaining Stage 7 controls/formal acceptance open.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence; do not repeat receive.",file=sys.stderr);sys.exit(1)
