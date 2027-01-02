"""Recover the exact failed SNS partial apply and preview only the remaining corrected changes."""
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
spec=importlib.util.spec_from_file_location("sns_apply",HERE/"stage7-cloudtrail-sns-apply.py")
u=importlib.util.module_from_spec(spec);spec.loader.exec_module(u)
s,F,v,a,q,f,g,e,c,d,r,p,require=u.s,u.F,u.v,u.a,u.q,u.f,u.g,u.e,u.c,u.d,u.r,u.p,u.require
FAILED="stage7-cloudtrail-sns-apply-xshvc50q"
FAILED_COMMIT="6f14279d4fc15723ec83100394f294eff3edddf6"
MARKER="stage7-cloudtrail-sns-corrected-plan-attempt.txt"
APPROVAL="PLAN-PROJECT1-CLOUDTRAIL-SNS-CORRECTED"
INTERRUPTED="stage7-cloudtrail-sns-corrected-plan-fjntugw4"
INTERRUPTED_COMMIT="39716ef302f522c972574efcc2990b23dc6481bb"
RECOVERY_MARKER="stage7-cloudtrail-sns-corrected-plan-recovery-attempt.txt"
RECOVERY_PREFIX="stage7-cloudtrail-sns-corrected-plan-recovery-"
RECOVERY_APPROVAL="RECOVER-PROJECT1-CLOUDTRAIL-SNS-CORRECTED-PLAN"
INTERRUPTED_LABELS=("version","workspace","validate","identity","state-head-before","state-old-version",
                    "state-before","canonical-partial")
FEEDBACK_PROTOCOLS=("application","firehose","http","lambda","sqs")
EMPTY_TOPIC_TEXT=frozenset({"archive_policy","delivery_policy","display_name"} |
    {kind+"_"+suffix for kind in FEEDBACK_PROTOCOLS
        for suffix in ("failure_feedback_role_arn","success_feedback_role_arn")})
ZERO_TOPIC_RATES=frozenset(kind+"_success_feedback_sample_rate" for kind in FEEDBACK_PROTOCOLS)

def topic_optional_default(field,planned,observed):
    # Only explicit reviewed absent role/text or zero sampling defaults. Never permit
    # an actual role ARN, a nonzero rate, an active policy or another field to differ.
    if field in EMPTY_TOPIC_TEXT:
        return planned is None and observed==""
    return field in ZERO_TOPIC_RATES and planned is None and type(observed) is int and observed==0
LABELS=("version","workspace","canonical-before","show-approved","identity","state-head-before","state-before",
    "trail","trail-status","trail-selectors","trail-key","queue-url","queue-attributes","queue-tags","notification","topic-absence","apply")
MAX_READS=15
ERROR=b"Invalid parameter: Policy statement action out of service scope!"
NEW={s.POLICY,s.SUB}
PARTIAL_COUNT=101
COMPLETED={s.KEY,s.TOPIC,q.POLICY}

def corrected_policy(account):
    policy=s.topic_policy(account)
    owner,publish,deny=policy["Statement"]
    require(deny["Action"]=="sns:*" and publish["Action"]=="sns:Publish","Original topic policy scope differs")
    # The existing monitoring topic already accepted the same exact owner actions.
    # SNS rejects wildcard actions in topic policies; retain the TLS deny on explicit
    # topic-scoped actions, including Publish and the two native permission-management operations.
    deny["Action"]=sorted(set(owner["Action"])|{"sns:Publish","sns:AddPermission","sns:RemovePermission"})
    return policy

def candidate_source(raw):
    original=json.loads(s.candidate_source(raw));desired=deepcopy(original)
    rs=desired["resource"]["aws_sns_topic_policy"]["stage7_cloudtrail_notifications"]
    require(json.loads(rs["policy"])==s.topic_policy(q.ACCOUNT_VAR),"Original candidate policy differs")
    rs["policy"]=s.packed(corrected_policy(q.ACCOUNT_VAR))
    return (json.dumps(desired,indent=2)+"\n").encode()

def failed_apply(folder,root,ctx,now):
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-sns-apply-")
    marker=root/u.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==FAILED and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==FAILED
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-sns.tf.json","approved-cloudtrail-sns.tfplan","results.json"}
            |{label+x for label in LABELS for x in (".stdout",".stderr")},"Exact failed SNS apply archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==FAILED_COMMIT and j["owner_approved"] is True and j["apply_attempted"] is True
        and all(j[k] is False for k in ("apply_returned_zero","apply_succeeded","state_verified","live_configuration_verified",
            "source_reconciled","final_noop","actual_sns_delivery_verified","formal_acceptance"))
        and all(j[k] is True for k in ("prior_actual_cloudwatch_delivery_verified","prior_post_change_s3_delivery_verified","prior_actual_notification_delivery_verified"))
        and (j["aws_reads"],j["state_pulls"])==(11,1)
        and j["plan_evidence"]==ctx["sns_plan_folder"].name and j["plan_manifest_sha256"]==ctx["sns_plan_manifest_sha256"]
        and j["plan_sha256"]==ctx["sns_plan_journal"]["plan_sha256"]==mf["approved-cloudtrail-sns.tfplan"]
        and j["candidate_sha256"]==p.digest(ctx["sns_candidate"])==mf["candidate-sns.tf.json"]
        and (folder/"candidate-sns.tf.json").read_bytes()==ctx["sns_candidate"]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n","Exact partial failed SNS journal differs")
    stdout=(folder/"apply.stdout").read_bytes();stderr=(folder/"apply.stderr").read_bytes()
    done=[line for line in stdout.splitlines() if b"Creation complete" in line or b"Modifications complete" in line]
    require(len(done)==3 and {line.split(b": ",1)[0].decode() for line in done}==COMPLETED
        and b"aws_sns_topic_policy.stage7_cloudtrail_notifications: Creating..." in stdout
        and b"aws_cloudtrail.stage7_object_audit: Modifying..." not in stdout
        and b"aws_sns_topic_subscription.stage7_cloudtrail_notifications: Creating..." not in stdout
        and stderr.count(b"Error:")==1 and ERROR in stderr and b"operation error SNS: SetTopicAttributes" in stderr,
        "Exact reported partial changes and rejected SNS policy error required")
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and identity["Account"]==ctx["owner"]["Account"]
        and identity["Arn"]==ctx["owner"]["Arn"] and read("canonical-before")==ctx["canonical"]
        and read("show-approved")==ctx["sns_show"],"Original pinned tools, state or plan differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["sns_plan_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Apply chronology differs")
    d.time_gate(approved,approved);u.fresh(ctx["sns_plan_folder"],ctx["sns_plan_journal"],ctx["sns_show"],approved,start=True)
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"]);p.verify_state_same(ctx["state"],read("state-before"))
    s.verify_trail_before(read("trail"),read("trail-status"),read("trail-selectors"),read("trail-key"),ctx)
    account=ctx["owner"]["Account"];bucket=ctx["actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    F.verify_live(read("queue-url"),read("queue-attributes"),read("queue-tags"),read("notification"),account,bucket)
    u.absence_topic((folder/"topic-absence.stdout").read_bytes(),(folder/"topic-absence.stderr").read_bytes())
    return folder,mf,j

DEFAULT_ACTIONS={"sns:subscribe","sns:settopicattributes","sns:removepermission","sns:deletetopic",
                 "sns:listsubscriptionsbytopic","sns:addpermission","sns:publish","sns:gettopicattributes"}

def owner_default(raw,account):
    """Only a same-owner SNS-created default policy; no unrelated principals or grants."""
    policy=json.loads(raw);stm=policy["Statement"]
    # AWS documents the legacy 2008 version for its autogenerated topic policy:
    # https://docs.aws.amazon.com/sns/latest/dg/example_sns_GetTopicAttributes_section.html
    require(policy["Version"] in ("2008-10-17","2012-10-17") and set(policy)=={"Version","Id","Statement"}
        and policy.get("Id")=="__default_policy_ID"
        and isinstance(stm,list) and len(stm)==1,"Unexpected initial topic policy inventory")
    row=stm[0];actions=row["Action"]
    require(set(row)=={"Sid","Effect","Principal","Action","Resource","Condition"} and row.get("Sid")=="__default_statement_ID"
        and row["Effect"]=="Allow" and row["Principal"] in ("*",{"AWS":"*"})
        and row["Resource"] in (s.topic_arn(account),[s.topic_arn(account)])
        and isinstance(actions,list) and len(actions)==len(DEFAULT_ACTIONS)
        and all(isinstance(x,str) for x in actions) and {x.lower() for x in actions}==DEFAULT_ACTIONS
        and isinstance(row["Condition"],dict) and set(row["Condition"])=={"StringEquals"}
        and len(row["Condition"]["StringEquals"])==1
        and {k.lower():val for k,val in row["Condition"]["StringEquals"].items()}=={"aws:sourceowner":account},
        "Unexpected initial SNS owner-only policy")
    return policy

def verify_partial(state,canon,ctx):
    before=ctx["state"];learned=ctx["sns_show"];account=ctx["owner"]["Account"]
    bucket=ctx["actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    require(state["lineage"]==before["lineage"] and state["serial"]>before["serial"],"Expected partial state advancement missing")
    original=g.values(ctx["canonical"]["values"],100);actual=g.values(canon["values"],PARTIAL_COUNT);rows=g.rows(learned,103)
    require(set(actual)==set(original)|{s.TOPIC} and set(rows)==set(actual)|NEW,"Exactly one new SNS topic expected, policy/subscription still absent")
    for addr,old in original.items():
        ch=rows[addr]["change"];new=actual[addr]
        require(all(new.get(k)==old[k] for k in ("id","arn") if k in old),"Existing resource identity differs: "+addr)
        if addr in (s.KEY,q.POLICY):
            require(ch["actions"]==["update"] and u.without(new,{"policy"})==u.without(ch["after"],{"policy"}),"Partial policy changed other fields: "+addr)
            r.f.v.verify_policy(new["policy"],ch["after"]["policy"])
        elif addr==q.QUEUE:
            require(ch["actions"]==["no-op"] and u.without(new,{"policy"}) in (u.without(old,{"policy"}),u.without(ch["before"],{"policy"})),
                "Existing queue changed outside policy mirror")
            u.queue_mirror(new.get("policy"),account,bucket)
        elif addr==s.TRAIL:
            require(ch["actions"]==["update"] and new in (old,ch["before"]) and not new.get("sns_topic_name") and not new.get("sns_topic_arn"),
                "Trail changed despite policy rejection")
        else:require(ch["actions"]==["no-op"] and new in (old,ch["before"]),"Another resource changed: "+addr)
    topic=actual[s.TOPIC];ch=rows[s.TOPIC]["change"];arn=s.topic_arn(account)
    require(ch["actions"]==["create"] and topic["id"]==topic["arn"]==arn and topic["name"]==s.NAME
        and topic["kms_master_key_id"]==actual[s.KEY]["arn"] and topic.get("fifo_topic",False) is False
        and topic["tags_all"]==q.TAGS,"New partial topic differs")
    for field,val in ch["after"].items():
        if r.f.cp.unknown(ch.get("after_unknown",{}).get(field)):continue
        got=topic.get(field)
        if field=="policy" and not val:
            if got:owner_default(got,account)
            continue
        if topic_optional_default(field,val,got):continue
        if field in ("name_prefix","display_name","delivery_policy","archive_policy") and val in (None,"") and got in (None,""):continue
        if field=="signature_version" and val in (None,0,1) and got in (1,"1"):continue
        if field=="tags" and val in (None,{}) and got in (None,{}):continue
        require(got==val,"Partial new topic field differs: "+field)
    if topic.get("policy"):owner_default(topic["policy"],account)
    return actual

def interrupted_preview(prior,root,ctx,failed_folder,candidate,now):
    prior=p.m.scope.checked_folder(prior,root,"stage7-cloudtrail-sns-corrected-plan-")
    marker=root/MARKER;mf=p.m.native.complete_manifest(prior)
    require(prior.name==INTERRUPTED and marker.is_file() and not marker.is_symlink()
        and marker.read_text().strip()==INTERRUPTED
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-corrected-sns.tf.json","results.json"}
            |{label+x for label in INTERRUPTED_LABELS for x in (".stdout",".stderr")},
        "Exact interrupted SNS preview required; no earlier plan")
    j=json.loads((prior/"results.json").read_text());read=lambda label:json.loads((prior/(label+".stdout")).read_text())
    require(j["source_commit"]==INTERRUPTED_COMMIT and j["owner_approved"] is True
        and all(j[k] is False for k in ("partial_state_verified","live_configuration_verified","plan_verified",
            "state_unchanged_verified","apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(3,1)
        and j["failed_apply_evidence"]==failed_folder.name
        and j["failed_apply_manifest_sha256"]==p.digest((failed_folder/"checksums.txt").read_bytes())
        and j["plan_evidence"]==ctx["sns_plan_folder"].name
        and j["plan_manifest_sha256"]==ctx["sns_plan_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["sns_plan_journal"]["backend_sha256"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-corrected-sns.tf.json"]
        and (prior/"candidate-corrected-sns.tf.json").read_bytes()==candidate
        and json.loads((prior/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (prior/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n","Interrupted SNS preview journal differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    failed_j=json.loads((failed_folder/"results.json").read_text())
    require(r.ep.utc(failed_j["observed_at_utc"])<=approved<=stamp<=now,"Interrupted SNS chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");valid=read("validate");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"]
        and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (prior/"workspace.stdout").read_bytes().strip()==b"default"
        and valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],
        "Interrupted SNS tools/operator differs")
    head=read("state-head-before");p.verify_head(head,head,ctx["key"])
    require(head["VersionId"]!=ctx["head"]["VersionId"],"Partial state version missing")
    p.verify_head(ctx["head"],read("state-old-version"),ctx["key"])
    state=read("state-before");canon=read("canonical-partial");actual=verify_partial(state,canon,ctx)
    topic=actual[s.TOPIC];ch=g.rows(ctx["sns_show"],103)[s.TOPIC]["change"]
    differences={k for k,val in ch["after"].items()
        if not r.f.cp.unknown(ch.get("after_unknown",{}).get(k)) and val!=topic.get(k)}
    require(differences==EMPTY_TOPIC_TEXT|ZERO_TOPIC_RATES
        and all(topic_optional_default(k,ch["after"][k],topic.get(k)) for k in differences),
        "Expected exact 18 reported absent/zero SNS defaults")
    return prior,mf,j,head,state,canon

def verify_topic_partial(response,tags,subscriptions,actual,account):
    z=response["Attributes"]
    require(z["TopicArn"]==s.topic_arn(account) and z["Owner"]==account and z["KmsMasterKeyId"]==actual[s.KEY]["arn"]
        and z.get("FifoTopic","false")=="false" and z["SubscriptionsConfirmed"]=="0"
        and z["SubscriptionsPending"]=="0" and z.get("SubscriptionsDeleted","0")=="0","Live partial topic differs or existing subscription present")
    owner_default(z["Policy"],account)
    rows=tags["Tags"];require(not tags.get("NextToken") and len(rows)==len(q.TAGS)
        and {x["Key"]:x["Value"] for x in rows}==q.TAGS,"Partial topic tags differ")
    require(not subscriptions.get("NextToken") and subscriptions["Subscriptions"]==[],"Unexpected existing topic subscriber")

def equivalent(addr,value,refreshed,learned,account,bucket):
    if value==refreshed:return True
    if addr in (s.KEY,q.POLICY):
        if u.without(value,{"policy"})!=u.without(refreshed,{"policy"}):return False
        r.f.v.verify_policy(refreshed["policy"],value["policy"]);return True
    if addr==q.QUEUE:
        if u.without(value,{"policy"}) not in (u.without(refreshed,{"policy"}),u.without(learned,{"policy"})):return False
        if u.without(refreshed,{"policy"}) not in (u.without(value,{"policy"}),u.without(learned,{"policy"})):return False
        u.queue_mirror(refreshed.get("policy"),account,bucket);return True
    if addr==s.TOPIC and u.without(value,{"policy"})==u.without(refreshed,{"policy"}):
        if value.get("policy"):owner_default(value["policy"],account)
        if refreshed.get("policy"):owner_default(refreshed["policy"],account)
        return True
    return addr not in COMPLETED and refreshed==learned

def verify_corrected_plan(show,ctx,partial_canon):
    old=ctx["sns_show"];prior=g.values(show["prior_state"]["values"],PARTIAL_COUNT)
    actual=g.values(partial_canon["values"],PARTIAL_COUNT);planned=g.values(show["planned_values"],103);rows=g.rows(show,103)
    learned=g.rows(old,103);account=ctx["owner"]["Account"];bucket=ctx["actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    require(show.get("applyable") is True and show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(z.get("previous_address") or z.get("deposed") for z in show["resource_changes"])
        and show["variables"]==old["variables"] and show.get("output_changes",{})==old.get("output_changes",{})
        and e.keyed([z for z in show["resource_changes"] if z["mode"]!="managed"])==e.keyed([z for z in old["resource_changes"] if z["mode"]!="managed"])
        and set(prior)==set(actual) and set(rows)==set(planned)==set(learned)==set(actual)|NEW,"Corrected plan inventory/scope differs")
    mirrors={}
    for addr,value in actual.items():
        ch=rows[addr]["change"];before=ch["before"];after=ch["after"];unknown=ch.get("after_unknown",{})
        prior_value=learned[addr]["change"]["before"]
        require(before==prior[addr] and not ch.get("replace_paths") and not ch.get("importing")
            and equivalent(addr,value,before,prior_value,account,bucket),"Unexpected corrected plan refresh: "+addr)
        if before!=value:mirrors[addr]=(value,before)
        if addr==s.TRAIL:
            fields={"sns_topic_name","sns_topic_arn"};expected=s.topic_arn(account)
            require(ch["actions"]==["update"] and not before.get("sns_topic_name") and not before.get("sns_topic_arn")
                and after.get("sns_topic_name")==s.NAME and after.get("sns_topic_arn") in (None,"",expected)
                and not r.f.cp.unknown({k:val for k,val in unknown.items() if k!="sns_topic_arn"})
                and u.without(before,fields)==u.without(after,fields)==u.without(planned[addr],fields)
                and planned[addr].get("sns_topic_name")==s.NAME and planned[addr].get("sns_topic_arn") in (None,"",expected),
                "Only exact existing trail SNS attachment may change")
        else:require(ch["actions"]==["no-op"] and before==after==planned[addr] and not r.f.cp.unknown(unknown),
                "Completed or unrelated resource must remain unchanged: "+addr)
    drift=e.keyed(show.get("resource_drift",[]));require(set(drift)<=set(mirrors),"Unexpected corrected plan drift")
    for addr,z in drift.items():
        before,after=mirrors[addr];ch=z["change"]
        require(z.get("mode")=="managed" and ch["actions"]==["update"] and ch["before"]==before and ch["after"]==after
            and not ch.get("replace_paths") and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),"Unexpected drift record: "+addr)
    for addr in NEW:
        ch=rows[addr]["change"];unknown=ch.get("after_unknown",{})
        require(ch["actions"]==["create"] and ch["before"] is None and not ch.get("replace_paths") and not ch.get("importing")
            and all(planned[addr].get(k)==val for k,val in ch["after"].items() if not r.f.cp.unknown(unknown.get(k))),
            "Only exact missing policy/subscription may be created")
    pol=rows[s.POLICY]["change"]["after"];sub=rows[s.SUB]["change"]["after"]
    require(pol["arn"]==s.topic_arn(account),"Corrected topic policy destination differs");g.policy_equal(pol["policy"],corrected_policy(account))
    require(sub["topic_arn"]==s.topic_arn(account) and sub["protocol"]=="sqs" and sub["endpoint"]==q.queue_arn(account)
        and sub.get("raw_message_delivery",False) is False and not any(sub.get(k) for k in
            ("filter_policy","redrive_policy","delivery_policy","subscription_role_arn","replay_policy")),"Corrected exact private subscription differs")
    return {"create_count":2,"update_count":1,"existing_noops":100,"delete_count":0,"replacement_count":0,"reviewed_metadata_mirrors":sorted(mirrors)}
def main():
    recover=len(sys.argv)==4 and sys.argv[2]=="--recover"
    require(len(sys.argv)==2 or recover,"Pass exact failed CloudTrail SNS apply folder; optional --recover exact interrupted preview")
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
    old_trail=git("show",f.f.APPLY_COMMIT+":"+rel+"/"+s.FILE)
    multi_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+s.FILE)
    multi_key=git("show",f.APPLY_COMMIT+":"+rel+"/"+s.KEYFILE)
    original_source=git("show",v.ORIGINAL_COMMIT+":"+rel+"/"+s.FILE)
    ctx=u.completed_plan(root/u.PLAN,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,original_source,now(),check_age=False)
    folder,mf,j=failed_apply(Path(sys.argv[1]),root,ctx,now())
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual=ctx["actual"]
    candidate=candidate_source((tf/s.FILE).read_bytes());bucket=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["sns_plan_journal"]["backend_sha256"],"Protected backend checksum differs")
    prior=interrupted_preview(Path(sys.argv[3]),root,ctx,folder,candidate,now()) if recover else None
    marker_name=RECOVERY_MARKER if prior else MARKER
    prefix=RECOVERY_PREFIX if prior else "stage7-cloudtrail-sns-corrected-plan-"
    approval=RECOVERY_APPROVAL if prior else APPROVAL
    def no_attempt():
        marker=root/marker_name
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob(prefix+"*")),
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
            and p.m.native.complete_manifest(folder)==mf
            and all(p.m.native.complete_manifest(ctx[k+"_folder"])==ctx[k+"_manifest"]
                for k in ("final","archived_review","recovery","interrupted","plan","multiregion_plan","multiregion_interrupted",
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply","cw_final","audit_interrupted","audit_plan","audit_apply","audit_review","audit_final","sns_plan")),
            "Source/provider/backend or exact archive differs")
        if prior:require(p.m.native.complete_manifest(prior[0])==prior[1],"Interrupted SNS archive differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Original apply partially succeeded: existing KMS key policy, existing queue policy and one encrypted SNS topic.")
    print("SNS rejected wildcard action in topic policy; preserve original evidence. Replace wildcard TLS deny with explicit topic actions, retaining exact trail/publisher restrictions.")
    print("Read-only partial recovery then PLAN ONLY: 2 creates (missing policy and SQS subscription), 1 existing trail update, 100 unchanged expected.")
    print("No repeat apply, new topic/key, deletes/replacements, email change, event publication, queue receipt/deletion, deployment or Project 2.")
    print("15 scoped metadata reads, two state pulls, one pinned preview/temporary lock. Same INR 4000 estimate, not a cap; no additional recurring charges approved here.")
    if prior:print("Prior three reads and partial state archive verified: only 18 absent/zero topic defaults. No previous plan. One separately approved continuation.")
    require(input("Type "+approval+" to approve partial recovery and corrected PLAN ONLY: ").strip()==approval,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix=prefix,dir=root))
    print("Private corrected CloudTrail SNS plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-corrected-sns.tf.json").write_bytes(candidate)
    saved=out/"corrected-cloudtrail-sns.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "failed_apply_evidence":folder.name,"failed_apply_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "plan_evidence":ctx["sns_plan_folder"].name,"plan_manifest_sha256":ctx["sns_plan_manifest_sha256"],
        "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),"candidate_sha256":p.digest(candidate),
        "partial_state_verified":False,"live_configuration_verified":False,"plan_verified":False,
        "state_unchanged_verified":False,"apply_attempted":False,"aws_mutations":False,"formal_acceptance":False}
    if prior:report.update(interrupted_corrected_plan=prior[0].name,
        interrupted_corrected_manifest_sha256=p.digest((prior[0]/"checksums.txt").read_bytes()),
        reviewed_topic_defaults=sorted(EMPTY_TOPIC_TEXT|ZERO_TOPIC_RATES))
    def call(label,args,timeout=120,code=0):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==code,label+" failed or unexpected result; no apply")
        return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in u.OPS,"Unexpected direct metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def enough_time():
        d.time_gate(now(),approved);require((d.END-now()).total_seconds()>=600 and (now()-approved).total_seconds()<=3000,"Less than ten minutes remain")
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-private-cloudtrail-sns-corrected-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==s.FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,s.FILE:p.digest(candidate)}
                    and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
            def terraform(label,argv,timeout=120,code=0):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
                    ["show","-json",str(saved)],["show","-json",str(out/"state-before.stdout")],args),"Unexpected Terraform action")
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
            current_head=head("state-head-before");p.verify_head(current_head,current_head,ctx["key"])
            require(current_head["VersionId"]!=ctx["head"]["VersionId"],"Expected partial state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]))
            partial_canon=json.loads(terraform("canonical-partial",["show","-json",str(out/"state-before.stdout")]))
            if prior:
                p.verify_head(prior[3],current_head,ctx["key"]);p.verify_state_same(prior[4],before)
                require(partial_canon==prior[5],"Prior exact partial state differs")
            partial=verify_partial(before,partial_canon,ctx);report["partial_state_verified"]=True
            arn=partial[s.TRAIL]["arn"];url=q.queue_url(account);topic=s.topic_arn(account)
            trail=aws("trail","cloudtrail","get-trail","--name",arn)
            status=aws("trail-status","cloudtrail","get-trail-status","--name",arn)
            selectors=aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn)
            key=aws("trail-key","kms","get-key-policy","--key-id",partial[s.KEY]["arn"],"--policy-name","default")
            s.verify_trail_before(trail,status,selectors,key,{**ctx,"actual":partial})
            u.verify_queue_after(aws("queue-url","sqs","get-queue-url","--queue-name",q.NAME,"--queue-owner-aws-account-id",account),
                aws("queue-attributes","sqs","get-queue-attributes","--queue-url",url,"--attribute-names","All"),
                aws("queue-tags","sqs","list-queue-tags","--queue-url",url),
                aws("notification","s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account),account,bucket)
            verify_topic_partial(aws("topic-attributes","sns","get-topic-attributes","--topic-arn",topic),
                aws("topic-tags","sns","list-tags-for-resource","--resource-arn",topic),
                aws("subscriptions","sns","list-subscriptions-by-topic","--topic-arn",topic),partial,account)
            report["live_configuration_verified"]=True
            print("PARTIAL SNS RECOVERY PASS: 101 managed identities, approved key/queue/topic active, zero subscribers, trail unchanged.")
            candidate_guard();enough_time();terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]));counts=verify_corrected_plan(show,ctx,partial_canon)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(current_head,head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 CORRECTED CLOUDTRAIL SNS PLAN PASS: 2 creates, 1 update, 100 unchanged; zero deletes/replacements.")
            print("Already completed key, queue policy and SNS topic unchanged. No apply; separate approval required.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
