"""Apply once: exact fresh approved encrypted CloudTrail SNS saved plan."""
from copy import deepcopy
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace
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
spec=importlib.util.spec_from_file_location("sns_plan",HERE/"stage7-cloudtrail-sns-plan.py")
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
F,v,a,q,f,g,e,c,d,r,p,require=s.F,s.v,s.a,s.q,s.f,s.g,s.e,s.c,s.d,s.r,s.p,s.require
PLAN="stage7-cloudtrail-sns-plan-7zd4wb7g"
PLAN_COMMIT="b46c0d2c68ddd043787a16ad324f678d3d6646ff"
MARKER="stage7-cloudtrail-sns-apply-attempt.txt"
APPROVAL="APPLY-PROJECT1-CLOUDTRAIL-SNS"
LABELS=("version","workspace","validate","identity","state-head-before","state-before","trail","trail-status","trail-selectors",
        "trail-key","queue-url","queue-attributes","queue-tags","notification","topic-absence","plan","show","state-after","state-head-after")
OPS={("sts","get-caller-identity"),("s3api","head-object"),("cloudtrail","get-trail"),("cloudtrail","get-trail-status"),
    ("cloudtrail","get-event-selectors"),("kms","get-key-policy"),("sqs","get-queue-url"),("sqs","get-queue-attributes"),
    ("sqs","list-queue-tags"),("s3api","get-bucket-notification-configuration"),("sns","get-topic-attributes"),
    ("sns","list-tags-for-resource"),("sns","list-subscriptions-by-topic"),("sns","get-subscription-attributes")}
MAX_READS=25

def fresh(folder,j,show,now,*,start=False):
    times=[r.ep.utc(j["observed_at_utc"]),r.ep.utc(show["timestamp"]),
        datetime.fromtimestamp((folder/"cloudtrail-sns.tfplan").stat().st_mtime,timezone.utc)]
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=3600,"Original plan older than 60 minutes or invalid; no apply")
    if start:require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,"Less than ten minutes of plan freshness remain")

def absence_topic(stdout,stderr):
    require(r.monitor.m.missing(SimpleNamespace(returncode=1,stdout=stdout,stderr=stderr),
        ["NotFound","NotFoundException"],"GetTopicAttributes"),"Exact new SNS topic absence not proven")

def completed_plan(folder,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now,*,check_age=True,source_before=None):
    ctx=s.final_archive(root/s.FINAL,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now)
    raw=(repo/"automation/terraform/workload"/s.FILE).read_bytes() if source_before is None else source_before
    candidate=s.candidate_source(raw)
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-sns-plan-");marker=root/s.MARKER
    mf=p.m.native.complete_manifest(folder)
    require(folder.name==PLAN and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==PLAN
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-sns.tf.json","cloudtrail-sns.tfplan","results.json"}
        |{label+x for label in LABELS for x in (".stdout",".stderr")},"Exact completed SNS plan required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    saved=folder/"cloudtrail-sns.tfplan"
    require(j["source_commit"]==PLAN_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("plan_verified","state_unchanged_verified","prior_actual_notification_delivery_verified",
            "prior_cloudwatch_delivery_verified","prior_post_change_s3_delivery_verified"))
        and all(j[k] is False for k in ("apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(12,2)
        and j["audit_final_evidence"]==s.FINAL and j["audit_final_manifest_sha256"]==ctx["audit_final_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and p.digest(raw)==ctx["hashes"][s.FILE]
        and j["backend_sha256"]==ctx["audit_final_journal"]["backend_sha256"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-sns.tf.json"]
        and (folder/"candidate-sns.tf.json").read_bytes()==candidate
        and saved.stat().st_size>0 and j["plan_sha256"]==mf[saved.name]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n","Exact SNS saved plan journal/candidate differs")
    ver=read("version");identity=read("identity");valid=read("validate")
    require(ver["terraform_version"]==ctx["version"]["terraform_version"] and ver["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0 and identity["Account"]==ctx["owner"]["Account"]
        and identity["Arn"]==ctx["owner"]["Arn"],"Archived tools/operator differs")
    before=read("state-before");p.verify_state_same(ctx["state"],before);p.verify_state_same(before,read("state-after"))
    require(j["state_lineage"]==before["lineage"] and j["state_serial"]==before["serial"],"Archived state lineage/serial differs")
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    s.verify_trail_before(read("trail"),read("trail-status"),read("trail-selectors"),read("trail-key"),ctx)
    account=ctx["owner"]["Account"];bucket=ctx["actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    F.verify_live(read("queue-url"),read("queue-attributes"),read("queue-tags"),read("notification"),account,bucket)
    absence_topic((folder/"topic-absence.stdout").read_bytes(),(folder/"topic-absence.stderr").read_bytes())
    show=read("show");counts=s.verify_plan(show,ctx["audit_final_show"],account,bucket)
    require(all(j[k]==val for k,val in counts.items()),"Exact SNS plan counts differ")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"]);planned=r.ep.utc(show["timestamp"])
    require(r.ep.utc(ctx["audit_final_journal"]["observed_at_utc"])<=approved<=planned<=stamp<=now,"SNS plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    if check_age:fresh(folder,j,show,now,start=True)
    return {**ctx,"sns_plan_folder":folder,"sns_plan_manifest":mf,"sns_plan_journal":j,
        "sns_plan_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),"sns_show":show,"sns_candidate":candidate}

def sub_arn_valid(arn,account):
    return isinstance(arn,str) and re.fullmatch(re.escape(s.topic_arn(account))+r":[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",arn) is not None

def without(value,fields):
    return {k:val for k,val in value.items() if k not in fields}

def queue_mirror(value,account,bucket):
    if value in (None,""):return
    try:g.policy_equal(value,s.queue_policy(account,bucket))
    except ValueError:g.policy_equal(value,q.policy(account,bucket))

def verify_post(before,after,show,canonical_before,canonical_after,account,bucket):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"Applied state identity did not advance")
    original=g.values(canonical_before["values"],100);actual=g.values(canonical_after["values"],103);rows=g.rows(show,103)
    require(set(actual)==set(original)|s.NEW==set(rows),"Exact 103 resource inventory differs")
    for addr,old in original.items():
        observed=actual[addr];ch=rows[addr]["change"];expected=ch["after"]
        require(all(observed.get(k)==old[k] for k in ("id","arn") if k in old),"Existing resource identity changed: "+addr)
        if addr==s.TRAIL:
            fields={"sns_topic_name","sns_topic_arn"}
            require(ch["actions"]==["update"] and without(observed,fields)==without(expected,fields)
                and observed.get("sns_topic_name")==s.NAME and observed.get("sns_topic_arn")==s.topic_arn(account),
                "Exact applied trail SNS attachment differs")
        elif addr in (s.KEY,q.POLICY):
            require(ch["actions"]==["update"] and without(observed,{"policy"})==without(expected,{"policy"}),"Unexpected existing policy resource change: "+addr)
            r.f.v.verify_policy(observed["policy"],expected["policy"])
        elif addr==q.QUEUE:
            # Standalone queue-policy update can appear only as the provider's policy mirror.
            require(ch["actions"]==["no-op"] and without(observed,{"policy"}) in (without(old,{"policy"}),without(expected,{"policy"})),
                "Existing encrypted queue changed outside its policy mirror")
            queue_mirror(observed.get("policy"),account,bucket)
        else:require(ch["actions"]==["no-op"] and observed in (old,expected),"Other existing resource changed: "+addr)
    for addr in s.NEW:
        ch=rows[addr]["change"];known=ch["after"];unknown=ch.get("after_unknown",{});observed=actual[addr]
        require(ch["actions"]==["create"],"Unexpected new action")
        for field,val in known.items():
            if r.f.cp.unknown(unknown.get(field)):continue
            got=observed.get(field)
            if addr==s.POLICY and field=="policy":g.policy_equal(got,s.topic_policy(account));continue
            # Topic resource policy is a provider mirror of the separate policy resource;
            # live effective policy is independently verified before PASS.
            if addr==s.TOPIC and field=="policy" and not val:
                require(got is None or isinstance(got,str),"Unexpected SNS policy mirror")
                if got:require(isinstance(json.loads(got),dict),"Unexpected SNS policy mirror")
                continue
            if addr in (s.TOPIC,s.SUB) and field in ("name_prefix","display_name","delivery_policy","filter_policy","redrive_policy",
                "subscription_role_arn","archive_policy","replay_policy") and val in (None,"") and got in (None,""):continue
            if addr==s.TOPIC and field=="tags" and val in (None,{}) and got in (None,{}):continue
            # AWS SNS standard topics use signature version 1 by default.
            if addr==s.TOPIC and field=="signature_version" and val in (None,0,1) and got in (1,"1"):continue
            require(got==val,"Applied new known field differs: "+addr+"."+field)
    topic=actual[s.TOPIC];pol=actual[s.POLICY];sub=actual[s.SUB];arn=s.topic_arn(account)
    require(topic["id"]==topic["arn"]==arn and topic["name"]==s.NAME and topic["kms_master_key_id"]==actual[s.KEY]["arn"]
        and topic.get("fifo_topic",False) is False and topic["tags_all"]==q.TAGS,"Exact applied encrypted SNS topic differs")
    require(pol["arn"]==pol["id"]==arn,"Exact SNS policy identity differs")
    g.policy_equal(pol["policy"],s.topic_policy(account))
    require(sub_arn_valid(sub["arn"],account) and sub["id"]==sub["arn"] and sub["topic_arn"]==arn
        and sub["protocol"]=="sqs" and sub["endpoint"]==q.queue_arn(account) and sub.get("raw_message_delivery",False) is False
        and sub.get("pending_confirmation",False) is False and not any(sub.get(k) for k in ("filter_policy","redrive_policy","delivery_policy","subscription_role_arn","replay_policy")),
        "Exact applied queue subscription differs")
    return actual

def verify_trail_after(trail,status,selectors,key,ctx,actual):
    account=ctx["owner"]["Account"];t=trail["Trail"];arn=s.topic_arn(account)
    require(t.get("SnsTopicARN")==arn and t.get("SnsTopicName") in (None,"",s.NAME,arn)
        and actual[s.TRAIL]["sns_topic_name"]==s.NAME and actual[s.TRAIL]["sns_topic_arn"]==arn,"Live exact CloudTrail SNS destination differs")
    clean={**trail,"Trail":without(t,{"SnsTopicARN","SnsTopicName"})}
    f.ac.verify_trail(clean,status,selectors,key,ctx,actual,enabled=True)

def verify_queue_after(url,attrs,tags,notify,account,bucket):
    g.policy_equal(attrs["Attributes"]["Policy"],s.queue_policy(account,bucket))
    # Reuse complete former scope verifier after validating the only approved additional statement.
    clone=deepcopy(attrs);clone["Attributes"]["Policy"]=json.dumps(q.policy(account,bucket))
    return F.verify_live(url,clone,tags,notify,account,bucket)

def verify_topic(response,tags,subscriptions,attributes,actual,account):
    z=response["Attributes"];topic=s.topic_arn(account);queue=q.queue_arn(account);sub=actual[s.SUB]["arn"]
    require(z["TopicArn"]==topic and z["Owner"]==account and z["KmsMasterKeyId"]==actual[s.KEY]["arn"]
        and z.get("FifoTopic","false")=="false" and z["SubscriptionsConfirmed"]=="1"
        and z["SubscriptionsPending"]=="0" and z.get("SubscriptionsDeleted","0")=="0","Live exact encrypted SNS topic differs")
    g.policy_equal(z["Policy"],s.topic_policy(account))
    rows=tags["Tags"]
    require(not tags.get("NextToken") and len(rows)==len(q.TAGS) and {x["Key"]:x["Value"] for x in rows}==q.TAGS,"Live topic tags differ")
    subs=subscriptions["Subscriptions"]
    require(not subscriptions.get("NextToken") and len(subs)==1 and sub_arn_valid(sub,account),"Unexpected live subscription inventory")
    expected={"SubscriptionArn":sub,"TopicArn":topic,"Owner":account,"Endpoint":queue,"Protocol":"sqs"}
    require(all(subs[0].get(k)==val for k,val in expected.items()),"Live exact SQS subscription differs")
    attr=attributes["Attributes"]
    require(all(attr.get(k)==val for k,val in expected.items()) and attr.get("PendingConfirmation","false")=="false"
        and attr.get("RawMessageDelivery","false")=="false" and not any(attr.get(k) for k in ("FilterPolicy","RedrivePolicy","DeliveryPolicy","SubscriptionRoleArn","ReplayPolicy")),
        "Live exact confirmed unfiltered queue subscription differs")
def main():
    require(len(sys.argv)==2,"Pass exact successful CloudTrail SNS plan folder")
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
    old_trail=git("show",f.f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_key=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.KEYFILE)
    original_source=git("show",v.ORIGINAL_COMMIT+":"+rel+"/"+q.FILE)
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-sns-apply-*")),
            "Prior or uncertain apply; preserve evidence; never repeat")
    no_attempt()
    ctx=completed_plan(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now())
    folder=ctx["sns_plan_folder"];candidate=ctx["sns_candidate"];pj=ctx["sns_plan_journal"];show=ctx["sns_show"]
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual0=ctx["actual"];bucket=actual0["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==pj["backend_sha256"],"Protected backend checksum differs")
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply","cw_final","audit_interrupted","audit_plan","audit_apply","audit_review","audit_final","sns_plan")),
            "Source/provider/backend or exact archive differs")
    guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Apply ONLY exact fresh saved plan: 3 creates (encrypted SNS topic, exact policy, existing queue subscription), 3 exact updates, 97 unchanged.")
    print("Keep two S3 Data-only selectors, existing encrypted destinations, queue S3 notifications and monitoring email unchanged.")
    print("No new KMS key, deletion/replacement, deployment, manual publication, message receive/delete or Project 2.")
    print("SNS/SQS requests and KMS usage may increase ongoing AWS charges; same INR 4000 estimate, NOT a hard cap; actual bill/headroom unknown. No added allowance.")
    print("25 bounded metadata reads, two state pulls, one exact saved-plan apply/temporary lock. Source reconciliation and real SNS delivery remain separate.")
    require(input("Type "+APPROVAL+" to authorize exact changes and possible ongoing charges: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt();fresh(folder,pj,show,now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-sns-apply-",dir=root))
    print("Private CloudTrail SNS apply evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    (out/"approved-workload.tfvars.json").write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-sns.tf.json").write_bytes(candidate)
    saved=out/"approved-cloudtrail-sns.tfplan";saved.write_bytes((folder/"cloudtrail-sns.tfplan").read_bytes())
    require(p.digest(saved.read_bytes())==pj["plan_sha256"],"Exact binary copy differs")
    reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "plan_evidence":folder.name,"plan_manifest_sha256":ctx["sns_plan_manifest_sha256"],"plan_sha256":pj["plan_sha256"],
        "candidate_sha256":p.digest(candidate),
        "apply_attempted":False,"apply_returned_zero":False,"apply_succeeded":False,"state_verified":False,
        "live_configuration_verified":False,"source_reconciled":False,"final_noop":False,
        "prior_actual_cloudwatch_delivery_verified":True,"prior_post_change_s3_delivery_verified":True,"prior_actual_notification_delivery_verified":True,"actual_sns_delivery_verified":False,"formal_acceptance":False}
    def save():
        with (out/"results.json").open("w") as file:
            file.write(json.dumps(report,indent=2)+"\n");file.flush();os.fsync(file.fileno())
    def call(label,args,timeout=120,missing_topic=False):
        if not report["apply_attempted"]:d.time_gate(now(),approved)
        x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_topic:
            require(x.returncode!=0,"Exact topic absence not proven");absence_topic(x.stdout,x.stderr)
        else:require(x.returncode==0,label+" failed; preserve evidence, never repeat attempted apply")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in OPS,"Unexpected direct read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_topic=missing)
        if missing:return None
        return json.loads(raw)
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def trail(suffix=""):
        arn=actual0[s.TRAIL]["arn"]
        return (aws("trail"+suffix,"cloudtrail","get-trail","--name",arn),
            aws("trail-status"+suffix,"cloudtrail","get-trail-status","--name",arn),
            aws("trail-selectors"+suffix,"cloudtrail","get-event-selectors","--trail-name",arn),
            aws("trail-key"+suffix,"kms","get-key-policy","--key-id",actual0[s.KEY]["arn"],"--policy-name","default"))
    def queue(suffix=""):
        url=q.queue_url(account)
        return (aws("queue-url"+suffix,"sqs","get-queue-url","--queue-name",q.NAME,"--queue-owner-aws-account-id",account),
            aws("queue-attributes"+suffix,"sqs","get-queue-attributes","--queue-url",url,"--attribute-names","All"),
            aws("queue-tags"+suffix,"sqs","list-queue-tags","--queue-url",url),
            aws("notification"+suffix,"s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account))
    save()
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-private-cloudtrail-sns-apply-",dir=root) as tmp:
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
            require(decoded==show,"Exact saved binary re-decode differs");s.verify_plan(decoded,ctx["audit_final_show"],account,bucket)
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            s.verify_trail_before(*trail(),ctx)
            F.verify_live(*queue(),account,bucket)
            aws("topic-absence","sns","get-topic-attributes","--topic-arn",s.topic_arn(account),missing=True)
            candidate_guard();d.time_gate(now(),approved);fresh(folder,pj,decoded,now(),start=True)
            require((d.END-now()).total_seconds()>=600 and p.digest(saved.read_bytes())==pj["plan_sha256"],"Approval or saved plan checksum differs")
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            report["apply_attempted"]=True;save()
            print("Exact saved plan, live scoped trail/key/queue, topic absence, protected state and cost consent verified. Applying once.",flush=True)
            result=terraform("apply",args,600);report["apply_returned_zero"]=True;save()
            require(b"Apply complete! Resources: 3 added, 3 changed, 0 destroyed." in result,"Apply summary differs; never retry")
            report["apply_succeeded"]=True;save()
            after=json.loads(terraform("state-after",["state","pull"]))
            canon=json.loads(terraform("canonical-after",["show","-json",str(out/"state-after.stdout")]))
            actual=verify_post(before,after,decoded,ctx["canonical"],canon,account,bucket)
            newhead=head("state-head-after");p.verify_head(newhead,newhead,ctx["key"])
            require(newhead["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            report["state_verified"]=True;save()
            verify_trail_after(*trail("-after"),ctx,actual)
            report["approximate_visible_messages"]=verify_queue_after(*queue("-after"),account,bucket)
            topic=s.topic_arn(account);sub=actual[s.SUB]["arn"]
            verify_topic(aws("topic-attributes","sns","get-topic-attributes","--topic-arn",topic),
                aws("topic-tags","sns","list-tags-for-resource","--resource-arn",topic),
                aws("subscriptions","sns","list-subscriptions-by-topic","--topic-arn",topic),
                aws("subscription-attributes","sns","get-subscription-attributes","--subscription-arn",sub),actual,account)
            candidate_guard();require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(live_configuration_verified=True,managed=103,create_count=3,update_count=3,existing_noops=97)
            print("STAGE 7 CLOUDTRAIL SNS APPLY PASS: encrypted SNS topic, exact subscribed queue, live trail destination; 103 identities, 97 unchanged.")
            print("Source reconciliation, final no-op and real SNS message delivery pending. Do not run other Terraform commands.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; preserve private evidence, never repeat an attempted apply.",file=sys.stderr);sys.exit(1)
