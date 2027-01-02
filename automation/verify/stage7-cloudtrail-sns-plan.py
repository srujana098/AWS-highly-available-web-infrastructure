"""Private plan only: CloudTrail encrypted SNS delivery to existing encrypted audit queue."""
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
spec=importlib.util.spec_from_file_location("audit_final",HERE/"stage7-audit-notification-final-review.py")
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
v,a,q,f,g,e,c,d,r,p,require=F.v,F.a,F.q,F.f,F.g,F.e,F.c,F.d,F.r,F.p,F.require
FINAL="stage7-audit-notification-final-review-74m5x7v_"
FINAL_COMMIT="22c2d37f094c2d989396e71a9d4e5ff073db6c01"
MARKER="stage7-cloudtrail-sns-plan-attempt.txt"
APPROVAL="PLAN-PROJECT1-CLOUDTRAIL-SNS"
FILE=q.FILE
KEYFILE=q.KEYFILE
TRAIL="aws_cloudtrail.stage7_object_audit"
KEY="aws_kms_key.stage7_cloudtrail"
TOPIC="aws_sns_topic.stage7_cloudtrail_notifications"
POLICY="aws_sns_topic_policy.stage7_cloudtrail_notifications"
SUB="aws_sns_topic_subscription.stage7_cloudtrail_notifications"
NAME="project1-cloudtrail-delivery-notifications"
NEW={TOPIC,POLICY,SUB}
UPDATE={TRAIL,KEY,q.POLICY}
MAX_READS=12
LABELS=("version","workspace","validate","canonical-enabled","identity","state-head-before","state-before",
        "queue-url","queue-attributes","queue-tags","notification","plan","show","state-after","state-head-after")

def topic_arn(account):
    return "arn:aws:sns:us-east-1:"+account+":"+NAME

def trail_arn(account):
    return "arn:aws:cloudtrail:us-east-1:"+account+":trail/project1-object-audit"

def key_policy(old,account):
    result=deepcopy(old);statements=result["Statement"]
    require(not any(x.get("Sid") in ("CloudTrailSNSKey","SNSDeliveryKey") for x in statements),"Unexpected preexisting SNS key grant")
    # Restrict encryption and decryption to the exact SNS topic encryption context.
    # The topic resource policy separately binds CloudTrail publish to the exact home trail ARN.
    for sid,service in (("CloudTrailSNSKey","cloudtrail.amazonaws.com"),("SNSDeliveryKey","sns.amazonaws.com")):
        condition={"StringEquals":{"kms:EncryptionContext:aws:sns:topicArn":topic_arn(account)}}
        if service=="sns.amazonaws.com":
            # Same topic ARN/context restriction as the proven existing monitoring SNS key.
            condition["ArnEquals"]={"aws:SourceArn":topic_arn(account)}
        statements.append({"Sid":sid,"Effect":"Allow","Principal":{"Service":service},
            "Action":["kms:GenerateDataKey*" if service=="cloudtrail.amazonaws.com" else "kms:GenerateDataKey","kms:Decrypt"],
            "Resource":"*","Condition":condition})
    return result

def topic_policy(account):
    arn=topic_arn(account)
    return {"Version":"2012-10-17","Statement":[
        {"Sid":"OwnerManagement","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::"+account+":root"},
         "Action":["sns:GetTopicAttributes","sns:SetTopicAttributes","sns:Subscribe","sns:ListSubscriptionsByTopic",
                   "sns:DeleteTopic","sns:TagResource","sns:UntagResource","sns:ListTagsForResource"],"Resource":arn,
         "Condition":{"StringEquals":{"aws:PrincipalAccount":account}}},
        {"Sid":"ExactTrailPublish","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},
         "Action":"sns:Publish","Resource":arn,"Condition":{"ArnEquals":{"aws:SourceArn":trail_arn(account)}}},
        {"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*","Action":"sns:*","Resource":arn,
         "Condition":{"Bool":{"aws:SecureTransport":"false","aws:PrincipalIsAWSService":"false"}}}]}

def queue_policy(account,bucket):
    result=q.policy(account,bucket)
    result["Statement"].append({"Sid":"ExactTrailSNS","Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},
        "Action":"sqs:SendMessage","Resource":q.queue_arn(account),
        "Condition":{"ArnEquals":{"aws:SourceArn":topic_arn(account)},"StringEquals":{"aws:SourceAccount":account}}})
    return result

def packed(value):
    return json.dumps(value,separators=(",",":"))

def candidate_source(raw):
    desired=json.loads(raw);rs=desired["resource"];trail=rs["aws_cloudtrail"]["stage7_object_audit"]
    account=q.ACCOUNT_VAR;bucket=q.BUCKET_VAR
    require(trail["enable_logging"] is True and trail["is_multi_region_trail"] is True and not trail.get("sns_topic_name")
        and not set(("aws_sns_topic","aws_sns_topic_policy","aws_sns_topic_subscription"))&set(rs)
        and json.loads(rs["aws_sqs_queue_policy"]["stage7_audit_notifications"]["policy"])==q.policy(account,bucket),
        "Exact reconciled audit source before SNS required")
    key=rs["aws_kms_key"]["stage7_cloudtrail"];key["policy"]=packed(key_policy(json.loads(key["policy"]),account))
    rs["aws_sns_topic"]={"stage7_cloudtrail_notifications":{"name":NAME,"fifo_topic":False,
        "kms_master_key_id":"${aws_kms_key.stage7_cloudtrail.arn}","tags":q.TAGS}}
    rs["aws_sns_topic_policy"]={"stage7_cloudtrail_notifications":{"arn":topic_arn(account),
        "policy":packed(topic_policy(account)),"depends_on":[TOPIC]}}
    rs["aws_sqs_queue_policy"]["stage7_audit_notifications"]["policy"]=packed(queue_policy(account,bucket))
    rs["aws_sns_topic_subscription"]={"stage7_cloudtrail_notifications":{"topic_arn":topic_arn(account),
        "protocol":"sqs","endpoint":q.queue_arn(account),"raw_message_delivery":False,"depends_on":[POLICY,q.POLICY]}}
    trail["sns_topic_name"]=NAME
    trail["depends_on"] += [POLICY,SUB]
    return (json.dumps(desired,indent=2)+"\n").encode()

def verify_trail_before(trail,status,selectors,key,ctx):
    actual=ctx["actual"]
    require(not any(trail["Trail"].get(k) for k in ("SnsTopicName","SnsTopicARN","SnsTopicArn"))
        and not actual[TRAIL].get("sns_topic_name") and not actual[TRAIL].get("sns_topic_arn"),"Unexpected existing trail SNS destination")
    f.ac.verify_trail(trail,status,selectors,key,ctx,actual,enabled=True)

def final_archive(folder,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now):
    ctx=F.archived_review(root/F.REVIEW,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-audit-notification-final-review-")
    marker=root/F.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==FINAL and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==FINAL
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","audit-notification-noop.tfplan","results.json","receipt-attempt.txt"}
        |{label+s for label in LABELS for s in (".stdout",".stderr")},"Exact applied audit notification final archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==FINAL_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("source_reconciled","live_configuration_verified","final_noop","state_unchanged_verified",
            "actual_cloudwatch_delivery_verified","post_change_s3_delivery_verified","actual_notification_delivery_verified","receive_attempted"))
        and all(j[k] is False for k in ("aws_configuration_mutations","message_deletion_attempted","apply_attempted","formal_acceptance"))
        and j["review_evidence"]==F.REVIEW and j["review_manifest_sha256"]==ctx["audit_review_manifest_sha256"]
        and j["apply_manifest_sha256"]==ctx["audit_apply_manifest_sha256"]
        and j["source_sha256"]==p.digest(ctx["audit_candidate"])
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["audit_plan_journal"]["backend_sha256"]
        and (j["managed_noops"],j["aws_reads"],j["state_pulls"])==(100,8,2)
        and j["plan_sha256"]==mf["audit-notification-noop.tfplan"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and (folder/"receipt-attempt.txt").read_text()=="one bounded receive; no deletion\n"
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"],"Exact final journal differs")
    sample=j["receipt_sample"];proof=sample["event_sha256"]
    require(sample["actual_notification_delivery_verified"] is True and sample["destination_test_verified"] is False
        and sample["matching_object_events"]==4==len(proof)==len(set(proof)) and 1<=sample["sampled_messages"]<=10
        and all(isinstance(x,str) and len(x)==64 and all(ch in "0123456789abcdef" for ch in x) for x in proof)
        and sample["matching_test_messages"]==0,"Exact sanitized receipt proof differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["audit_review_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Audit final chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0 and identity["Account"]==ctx["owner"]["Account"]
        and identity["Arn"]==ctx["owner"]["Arn"] and read("canonical-enabled")==ctx["canonical"],"Archived tools/operator/state differs")
    for label in ("state-before","state-after"):p.verify_state_same(ctx["state"],read(label))
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    bucket=ctx["actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    require(F.verify_live(read("queue-url"),read("queue-attributes"),read("queue-tags"),read("notification"),ctx["owner"]["Account"],bucket)
        ==j["approximate_visible_messages"],"Archived live audit queue differs")
    show=read("show");require(F.verify_noop(show,ctx)==j["reviewed_metadata_mirrors"],"Archived final no-op differs")
    return {**ctx,"audit_final_folder":folder,"audit_final_manifest":mf,"audit_final_journal":j,"audit_final_show":show,
        "audit_final_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes())}

def verify_plan(show,baseline,account,bucket):
    require(show.get("applyable") is True and show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(z.get("previous_address") or z.get("deposed") for z in show["resource_changes"])
        and show["variables"]==baseline["variables"] and show.get("output_changes",{})==baseline.get("output_changes",{})
        and e.keyed(show.get("resource_drift",[]))==e.keyed(baseline.get("resource_drift",[]))
        and e.keyed([z for z in show["resource_changes"] if z["mode"]!="managed"])
        ==e.keyed([z for z in baseline["resource_changes"] if z["mode"]!="managed"]),"Unexpected scope or drift")
    old=g.rows(baseline,100);new=g.rows(show,103);prior=g.values(show["prior_state"]["values"],100);planned=g.values(show["planned_values"],103)
    require(set(new)==set(old)|NEW and not set(old)&NEW and UPDATE<=set(old) and set(prior)==set(old)
        and prior==g.values(baseline["prior_state"]["values"],100) and set(planned)==set(new),"Exact inventory differs")
    for addr,row in old.items():
        ch=new[addr]["change"];before=prior[addr];after=ch["after"];unknown=ch.get("after_unknown",{})
        require(row["change"]["actions"]==["no-op"] and row["change"]["before"]==row["change"]["after"]==ch["before"]==before
            and not ch.get("replace_paths") and not ch.get("importing"),"Existing baseline differs: "+addr)
        if addr not in UPDATE:
            require(ch["actions"]==["no-op"] and before==after==planned[addr] and not r.f.cp.unknown(unknown),"Other resource changed: "+addr)
            continue
        require(ch["actions"]==["update"],"Exact update missing: "+addr)
        if addr==TRAIL:
            fields={"sns_topic_name","sns_topic_arn"};expected=topic_arn(account)
            require(not before.get("sns_topic_name") and not before.get("sns_topic_arn") and after.get("sns_topic_name")==NAME
                and (after.get("sns_topic_arn") in (None,"",expected))
                and not r.f.cp.unknown({k:val for k,val in unknown.items() if k!="sns_topic_arn"})
                and {k:val for k,val in before.items() if k not in fields}=={k:val for k,val in after.items() if k not in fields}
                =={k:val for k,val in planned[addr].items() if k not in fields}
                and planned[addr].get("sns_topic_name")==NAME
                and planned[addr].get("sns_topic_arn") in (None,"",expected),"Exact trail SNS attachment differs")
        else:
            require(not r.f.cp.unknown(unknown) and after==planned[addr]
                and {k:val for k,val in before.items() if k!="policy"}=={k:val for k,val in after.items() if k!="policy"},
                "Non-policy field changed: "+addr)
            if addr==KEY:g.policy_equal(after["policy"],key_policy(json.loads(before["policy"]),account))
            else:
                g.policy_equal(before["policy"],q.policy(account,bucket));g.policy_equal(after["policy"],queue_policy(account,bucket))
    for addr in NEW:
        ch=new[addr]["change"];unknown=ch.get("after_unknown",{})
        require(ch["actions"]==["create"] and ch["before"] is None and not ch.get("replace_paths")
            and not ch.get("importing") and all(planned[addr].get(k)==val for k,val in ch["after"].items() if not r.f.cp.unknown(unknown.get(k))),
            "New resource scope differs: "+addr)
    topic=new[TOPIC]["change"]["after"];pol=new[POLICY]["change"]["after"];sub=new[SUB]["change"]["after"]
    require(topic["name"]==NAME and topic["kms_master_key_id"]==prior[KEY]["arn"] and topic.get("fifo_topic",False) is False
        and topic.get("tags_all")==q.TAGS and not topic.get("display_name") and not topic.get("name_prefix")
        and not topic.get("policy") and not topic.get("delivery_policy") and not topic.get("archive_policy"),
        "Exact encrypted topic differs")
    require(pol["arn"]==topic_arn(account),"Exact topic policy destination differs");g.policy_equal(pol["policy"],topic_policy(account))
    require(sub["topic_arn"]==topic_arn(account) and sub["protocol"]=="sqs" and sub["endpoint"]==q.queue_arn(account)
        and sub.get("raw_message_delivery",False) is False
        and not any(sub.get(k) for k in ("filter_policy","redrive_policy","delivery_policy","subscription_role_arn","replay_policy")),
        "Exact private queue subscription differs")
    return {"create_count":3,"update_count":3,"existing_noops":97,"delete_count":0,"replacement_count":0}
def main():
    require(len(sys.argv)==2,"Pass exact completed audit notification final review folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc);d.time_gate(now());c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True,audit_notification_reconciled=True)
    env={envkey:envvalue for envkey,envvalue in os.environ.items() if not envkey.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",AWS_CLI_ERROR_FORMAT="json",
        TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip();rel=tf.relative_to(repo).as_posix()
    old_retention=git("show",g.a.PLAN_COMMIT+":"+rel+"/"+e.FILE)
    old_key=git("show",a.a.PLAN_COMMIT+":"+rel+"/"+g.KEYFILE)
    old_trail=git("show",f.f.APPLY_COMMIT+":"+rel+"/"+FILE)
    multi_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+FILE)
    multi_key=git("show",f.APPLY_COMMIT+":"+rel+"/"+KEYFILE)
    original_source=git("show",v.ORIGINAL_COMMIT+":"+rel+"/"+FILE)
    ctx=final_archive(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now())
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual=ctx["actual"]
    candidate=candidate_source((tf/FILE).read_bytes());bucket=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["audit_final_journal"]["backend_sha256"],"Protected backend checksum differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-sns-plan-*")),
            "Prior or uncertain preview; preserve evidence")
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply","cw_final","audit_interrupted","audit_plan","audit_apply","audit_review","audit_final")),
            "Source/provider/backend or exact archive differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("100 existing resources and actual S3 queue notification/CloudTrail CloudWatch proof verified.")
    print("PLAN ONLY: encrypted SNS topic, exact topic policy and queue subscription; existing audit queue policy, trail and existing key policy narrowly updated.")
    print("Expected 3 creates, 3 updates, 97 unchanged; no deletes/replacements, new KMS key, email change, apply or deployment.")
    print("Preserve exact two S3 Data-only selectors, S3/CloudWatch delivery and existing S3 notifications. No Project 2 changes.")
    print("Future SNS/SQS requests and KMS usage may cost more; same INR 4000 estimate, not a cap. No added costs approved by this preview.")
    print("12 bounded direct metadata reads, two protected state pulls and pinned preview/temporary lock.")
    require(input("Type "+APPROVAL+" to approve plan only: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-sns-plan-",dir=root))
    print("Private CloudTrail SNS plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-sns.tf.json").write_bytes(candidate)
    saved=out/"cloudtrail-sns.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "audit_final_evidence":FINAL,"audit_final_manifest_sha256":ctx["audit_final_manifest_sha256"],
        "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),"candidate_sha256":p.digest(candidate),
        "plan_verified":False,"state_unchanged_verified":False,"apply_attempted":False,"aws_mutations":False,
        "prior_actual_notification_delivery_verified":True,"prior_cloudwatch_delivery_verified":True,
        "prior_post_change_s3_delivery_verified":True,"formal_acceptance":False}
    def call(label,args,timeout=120,code=0,missing_topic=False):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_topic:require(r.monitor.m.missing(x,["NotFound","NotFoundException"],"GetTopicAttributes"),"Exact new topic absence not proven")
        else:require(x.returncode==code,label+" failed or unexpected return code; no apply")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {("sts","get-caller-identity"),("s3api","head-object"),("cloudtrail","get-trail"),("cloudtrail","get-trail-status"),("cloudtrail","get-event-selectors"),("s3api","get-bucket-notification-configuration"),("sqs","get-queue-url"),("sqs","get-queue-attributes"),("sqs","list-queue-tags"),("kms","get-key-policy"),("sns","get-topic-attributes")},
            "Unexpected direct metadata read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_topic=missing)
        if missing:return None
        return json.loads(raw)
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    def enough_time():
        d.time_gate(now(),approved);require((d.END-now()).total_seconds()>=600 and (now()-approved).total_seconds()<=3000,"Less than ten minutes remain")
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-private-cloudtrail-sns-",dir=root) as tmp:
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
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"]);before=json.loads(terraform("state-before",["state","pull"]))
            p.verify_state_same(ctx["state"],before)
            arn=actual[TRAIL]["arn"];url=q.queue_url(account)
            trail=aws("trail","cloudtrail","get-trail","--name",arn)
            status=aws("trail-status","cloudtrail","get-trail-status","--name",arn)
            selectors=aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn)
            key=aws("trail-key","kms","get-key-policy","--key-id",actual[KEY]["arn"],"--policy-name","default")
            verify_trail_before(trail,status,selectors,key,ctx)
            F.verify_live(aws("queue-url","sqs","get-queue-url","--queue-name",q.NAME,"--queue-owner-aws-account-id",account),
                aws("queue-attributes","sqs","get-queue-attributes","--queue-url",url,"--attribute-names","All"),
                aws("queue-tags","sqs","list-queue-tags","--queue-url",url),
                aws("notification","s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account),account,bucket)
            aws("topic-absence","sns","get-topic-attributes","--topic-arn",topic_arn(account),missing=True)
            candidate_guard();enough_time();terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]));counts=verify_plan(show,ctx["audit_final_show"],account,bucket)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 CLOUDTRAIL SNS PLAN PASS: 3 creates, 3 exact updates, 97 unchanged; zero deletes/replacements.")
            print("No apply, no new email, no new KMS key. Separate change and cost approval required.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
