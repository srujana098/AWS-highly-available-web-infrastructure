"""Read-only plan: forward only the existing scoped CloudTrail events to encrypted CloudWatch Logs."""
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
spec=importlib.util.spec_from_file_location("multi_final",HERE/"stage7-cloudtrail-multiregion-final-review.py")
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
ac,m,a,g,e,c,d,r,p,require=f.ac,f.m,f.a,f.g,f.e,f.c,f.d,f.r,f.p,f.require
FINAL="stage7-cloudtrail-multiregion-final-review-ohfpkcmw"
FINAL_COMMIT="2905a9b6b10247df7116a1ded1950718417bbe91"
MARKER="stage7-cloudtrail-cloudwatch-plan-attempt.txt"
APPROVAL="PLAN-PROJECT1-CLOUDTRAIL-CLOUDWATCH"
FILE=m.FILE
KEYFILE=g.KEYFILE
TRAIL=m.TRAIL
KEY=g.KEY
LOG="aws_cloudwatch_log_group.stage7_cloudtrail"
IAM="aws_iam_role.stage7_cloudtrail_cloudwatch"
INLINE="aws_iam_role_policy.stage7_cloudtrail_cloudwatch"
NEW={LOG,IAM,INLINE}
GROUP="/aws/cloudtrail/project1-object-audit"
ROLE="project1-cloudtrail-cloudwatch"
POLICY="project1-cloudtrail-log-delivery"
TAGS=g.TAGS
MAX_READS=10
FINAL_LABELS=("version","workspace","validate","canonical-enabled","identity","state-head-before","state-before",
    "trail","trail-status","trail-selectors","key-policy","plan","show","state-after","state-head-after")
ACCOUNT_VAR="${var.expected_account_id}"

def arns(account):
    return ("arn:aws:logs:us-east-1:"+account+":log-group:"+GROUP,
            "arn:aws:iam::"+account+":role/"+ROLE,
            "arn:aws:cloudtrail:us-east-1:"+account+":trail/project1-object-audit")

def trust(account):
    return {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},
        "Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":account,"aws:SourceArn":arns(account)[2]}}}]}

def permissions(account):
    return {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
        "Action":["logs:CreateLogStream","logs:PutLogEvents"],
        "Resource":arns(account)[0]+":log-stream:"+account+"_CloudTrail_*"}]}

def candidate_source(raw):
    desired=json.loads(raw)
    resource=desired["resource"];trail=resource["aws_cloudtrail"]["stage7_object_audit"]
    require(trail["enable_logging"] is True and trail["is_multi_region_trail"] is True
        and trail["include_global_service_events"] is True and trail["is_organization_trail"] is False
        and not any(k in trail for k in ("cloud_watch_logs_group_arn","cloud_watch_logs_role_arn"))
        and not set(("aws_cloudwatch_log_group","aws_iam_role","aws_iam_role_policy"))&set(resource),
        "Exact reconciled active trail without CloudWatch integration required")
    logarn,rolearn,_=arns(ACCOUNT_VAR)
    trail.update(cloud_watch_logs_group_arn=logarn+":*",cloud_watch_logs_role_arn=rolearn)
    trail["depends_on"] += [LOG,INLINE]
    resource["aws_cloudwatch_log_group"]={"stage7_cloudtrail":{"name":GROUP,"retention_in_days":365,
        "kms_key_id":"${aws_kms_key.logs.arn}","log_group_class":"STANDARD","depends_on":[KEY]}}
    resource["aws_iam_role"]={"stage7_cloudtrail_cloudwatch":{"name":ROLE,"path":"/",
        "assume_role_policy":json.dumps(trust(ACCOUNT_VAR),separators=(",",":"))}}
    resource["aws_iam_role_policy"]={"stage7_cloudtrail_cloudwatch":{"name":POLICY,"role":"${aws_iam_role.stage7_cloudtrail_cloudwatch.name}",
        "policy":json.dumps(permissions(ACCOUNT_VAR),separators=(",",":")),"depends_on":[LOG]}}
    result=(json.dumps(desired,indent=2)+"\n").encode()
    return result

def candidate_key(raw):
    old=b'              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-accepted",\n'
    require(raw.count(old)==1 and GROUP.encode() not in raw,"Exact existing narrow CloudWatch key source required")
    return raw.replace(old,old+old.replace(b"/vpc/project1-accepted",GROUP.encode()))

def expected_policy(raw,account):
    original=json.loads(raw);desired=deepcopy(original)
    statements=[z for z in desired["Statement"] if z.get("Sid")=="CloudWatchLogs"]
    require(len(statements)==1,"Exact CloudWatch key statement required")
    contexts=statements[0]["Condition"]["ArnEquals"]["kms:EncryptionContext:aws:logs:arn"]
    prefix="arn:aws:logs:us-east-1:"+account+":log-group:"
    require(isinstance(contexts,list) and set(contexts)=={prefix+x for x in ("/ecs/project1-secure-apache",
        "/vpc/project1-rejected","/vpc/project1-accepted","aws-waf-logs-project1")} and len(contexts)==4,
        "Exact four current log-group encryption contexts required")
    contexts.append(arns(account)[0]);return desired

def final_archive(folder,root,repo,old_retention,old_key,old_trail,now):
    ctx=f.completed_apply(root/f.APPLY,root,repo,old_retention,old_key,old_trail,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-multiregion-final-review-")
    marker=root/f.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==FINAL and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==FINAL
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","multiregion-noop.tfplan","results.json"}
        |{label+s for label in FINAL_LABELS for s in (".stdout",".stderr")},"Exact completed multi-region final archive required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==FINAL_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("source_reconciled","live_configuration_verified","final_noop","state_unchanged_verified"))
        and all(j[k] is False for k in ("actual_post_change_delivery_verified","aws_mutations","apply_attempted","formal_acceptance"))
        and j["apply_evidence"]==f.APPLY and j["apply_manifest_sha256"]==ctx["apply_manifest_sha256"]
        and j["source_sha256"]==p.digest(ctx["corrected_candidate"]) and j["tracked_source_hashes"]==ctx["hashes"]
        and j["backend_sha256"]==ctx["corrected_plan_journal"]["backend_sha256"]
        and (j["managed_noops"],j["state_pulls"])==(94,2) and 7<=j["aws_reads"]<=16
        and j["plan_sha256"]==mf["multiregion-noop.tfplan"] and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"],
        "Final multi-region journal or plan differs")
    sample=j["delivery_sample"]
    require(sample["home_region_only"] is True and sample["actual_post_change_delivery_verified"] is False
        and sample["state_data_event_delivery"] is False and sample["access_log_data_event_delivery"] is False
        and sample["matched_events"]==[] and isinstance(sample["samples"],list) and len(sample["samples"])<=8,
        "Exact pending delivery disposition differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["apply_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Final chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");valid=read("validate");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-enabled")==ctx["canonical"],"Final pinned tool/identity/state differs")
    p.verify_state_same(ctx["state"],read("state-before"));p.verify_state_same(ctx["state"],read("state-after"))
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    ac.verify_live_after(read("trail"),read("trail-status"),read("trail-selectors"),read("key-policy"),ctx,ctx["actual"])
    show=read("show");require(f.verify_noop(show,ctx)==j["reviewed_metadata_mirrors"],"Final no-op evidence differs")
    return {**ctx,"multi_final_folder":folder,"multi_final_manifest":mf,"multi_final_journal":j,"multi_final_show":show,
        "multi_final_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes())}

def verify_plan(show,baseline,account):
    require(show.get("applyable") is True and show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(z.get("previous_address") or z.get("deposed") for z in show["resource_changes"])
        and show["variables"]==baseline["variables"] and show.get("output_changes",{})==baseline.get("output_changes",{})
        and e.keyed(show.get("resource_drift",[]))==e.keyed(baseline.get("resource_drift",[]))
        and e.keyed([z for z in show["resource_changes"] if z["mode"]!="managed"])
        ==e.keyed([z for z in baseline["resource_changes"] if z["mode"]!="managed"]),"Unexpected plan scope, drift or data changes")
    old=g.rows(baseline,94);new=g.rows(show,97)
    prior=g.values(show["prior_state"]["values"],94);planned=g.values(show["planned_values"],97)
    require(set(new)==set(old)|NEW and not set(old)&NEW and set(prior)==set(old)
        and prior==g.values(baseline["prior_state"]["values"],94) and set(planned)==set(new),
        "Exact 94 prior plus 3 new resource inventory required")
    logarn,rolearn,trailarn=arns(account)
    for addr,row in old.items():
        base=row["change"];ch=new[addr]["change"];before=prior[addr];after=planned[addr]
        require(base["actions"]==["no-op"] and base["before"]==base["after"]==before
            and ch["before"]==before and ch["after"]==after and not ch.get("replace_paths")
            and not ch.get("importing") and not r.f.cp.unknown(ch.get("after_unknown")),
            "Unexpected existing resource scope: "+addr)
        if addr==TRAIL:
            require(ch["actions"]==["update"] and before["arn"]==trailarn
                and before["enable_logging"] is True and before["is_multi_region_trail"] is True
                and before["include_global_service_events"] is True and before["is_organization_trail"] is False
                and not before.get("cloud_watch_logs_group_arn") and not before.get("cloud_watch_logs_role_arn")
                and after=={**before,"cloud_watch_logs_group_arn":logarn+":*","cloud_watch_logs_role_arn":rolearn},
                "Only exact CloudWatch endpoint/role may change on active trail")
        elif addr==KEY:
            require(ch["actions"]==["update"] and {k:v for k,v in before.items() if k!="policy"}
                =={k:v for k,v in after.items() if k!="policy"},"Only narrow log key context may update")
            g.policy_equal(after["policy"],expected_policy(before["policy"],account))
        else:require(ch["actions"]==["no-op"] and before==after,"Other existing resource changed: "+addr)
    require(TRAIL in old and KEY in old,"Exact existing trail and key required")
    for addr in NEW:
        ch=new[addr]["change"];unknown=ch.get("after_unknown",{})
        require(ch["actions"]==["create"] and ch["before"] is None and not ch.get("replace_paths")
            and not ch.get("importing") and all(planned[addr].get(k)==v for k,v in ch["after"].items() if not r.f.cp.unknown(unknown.get(k))),
            "New resource action or known value differs: "+addr)
    log=new[LOG]["change"]["after"];role=new[IAM]["change"]["after"];inline=new[INLINE]["change"]["after"]
    require(log["name"]==GROUP and log["retention_in_days"]==365 and log["kms_key_id"]==prior[KEY]["arn"]
        and log.get("log_group_class","STANDARD")=="STANDARD" and not log.get("skip_destroy")
        and log.get("tags_all")==TAGS,"Exact encrypted log group/retention differs")
    require(role["name"]==ROLE and role["path"]=="/" and role.get("max_session_duration",3600)==3600
        and not role.get("permissions_boundary") and not role.get("force_detach_policies")
        and not role.get("managed_policy_arns") and not role.get("inline_policy") and role.get("tags_all")==TAGS,
        "Exact dedicated role configuration differs")
    g.policy_equal(role["assume_role_policy"],trust(account))
    require(inline["name"]==POLICY and inline["role"]==ROLE,"Exact inline delivery identity differs")
    g.policy_equal(inline["policy"],permissions(account))
    return {"create_count":3,"update_count":2,"existing_noops":92,"delete_count":0,"replacement_count":0}

def main():
    require(len(sys.argv)==2,"Pass exact completed multi-region final review")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc);d.time_gate(now());c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True)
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
    old_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+FILE)
    ctx=final_archive(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,now())
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual=ctx["actual"]
    key_candidate=candidate_key((tf/KEYFILE).read_bytes());candidate=candidate_source((tf/FILE).read_bytes())
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["multi_final_journal"]["backend_sha256"],"Protected backend checksum differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-cloudwatch-plan-*")),
            "Prior or uncertain preview; preserve evidence")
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final")),
            "Source/provider/backend or exact archive differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Previous multi-region final 94 no-ops verified. Post-change S3 delivery remains OPEN, not treated as passed.")
    print("Plan ONLY: one 365-day encrypted CloudWatch log group, one exact trail delivery role and inline policy.")
    print("One narrow existing encryption-key context update; one existing trail CloudWatch endpoint/role update; 92 unchanged.")
    print("Same exact two S3 Data-only selectors, active multi-region logging, existing S3 delivery and no Management selector preserved.")
    print("No new KMS key, apply, deployment, forced events, or Project 2. Future log ingestion/storage/KMS costs may rise; no new costs approved here.")
    print("10 direct reads, two protected state pulls and one pinned private preview/temporary lock. INR 4000 estimate not a cap.")
    require(input("Type "+APPROVAL+" to approve plan only: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-cloudwatch-plan-",dir=root))
    print("Private CloudTrail CloudWatch plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-cloudtrail.tf.json").write_bytes(candidate);(out/"candidate-log-encryption.tf").write_bytes(key_candidate)
    saved=out/"cloudtrail-cloudwatch.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "multi_final_evidence":FINAL,"multi_final_manifest_sha256":ctx["multi_final_manifest_sha256"],
        "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),
        "candidate_sha256":p.digest(candidate),"candidate_key_sha256":p.digest(key_candidate),
        "plan_verified":False,"state_unchanged_verified":False,"apply_attempted":False,"aws_mutations":False,
        "prior_post_change_s3_delivery_verified":False,"formal_acceptance":False}
    def call(label,args,timeout=120,code=0,missing_role=False):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_role:require(r.monitor.m.missing(x,["NoSuchEntity","NoSuchEntityException"],"GetRole"),"Exact new role absence not proven")
        else:require(x.returncode==code,label+" failed or unexpected return code; no apply")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in ac.u.OPS|{("logs","describe-log-groups"),("iam","get-role")},
            "Unexpected direct metadata read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_role=missing)
        return None if missing else json.loads(raw)
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    def enough_time():
        d.time_gate(now(),approved);require((d.END-now()).total_seconds()>=600 and (now()-approved).total_seconds()<=3000,"Less than ten minutes remain")
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-private-cloudtrail-cloudwatch-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==FILE else key_candidate if name==KEYFILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,FILE:p.digest(candidate),KEYFILE:p.digest(key_candidate)}
                    and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
            def terraform(label,argv,timeout=120,code=0):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
                    ["fmt","-check","-no-color",KEYFILE],["show","-json",str(saved)],args),"Unexpected Terraform action")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout,code)
            candidate_guard()
            version=json.loads(terraform("version",["version","-json"]))
            require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools/workspace differs")
            terraform("fmt-key",["fmt","-check","-no-color",KEYFILE])
            valid=json.loads(terraform("validate",["validate","-json"]))
            require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Candidate validation failed")
            candidate_guard();enough_time()
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"]);before=json.loads(terraform("state-before",["state","pull"]))
            p.verify_state_same(ctx["state"],before)
            arn=actual[TRAIL]["arn"];trail=aws("trail","cloudtrail","get-trail","--name",arn)
            require(not trail["Trail"].get("CloudWatchLogsLogGroupArn") and not trail["Trail"].get("CloudWatchLogsRoleArn"),"Existing CloudWatch integration unexpected")
            ac.verify_live_after(trail,aws("trail-status","cloudtrail","get-trail-status","--name",arn),
                aws("trail-selectors","cloudtrail","get-event-selectors","--trail-name",arn),
                aws("trail-key","kms","get-key-policy","--key-id",actual[m.KEY]["arn"],"--policy-name","default"),ctx,actual)
            r.f.v.verify_policy(aws("logs-key","kms","get-key-policy","--key-id",actual[KEY]["arn"],"--policy-name","default")["Policy"],actual[KEY]["policy"])
            absence=aws("log-absence","logs","describe-log-groups","--log-group-name-prefix",GROUP)
            require(not absence.get("nextToken") and not absence.get("NextToken") and all(z["logGroupName"]!=GROUP for z in absence["logGroups"]),
                "Exact new group absence not verified")
            aws("role-absence","iam","get-role","--role-name",ROLE,missing=True)
            candidate_guard();enough_time();terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]));counts=verify_plan(show,ctx["multi_final_show"],account)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 CLOUDTRAIL CLOUDWATCH PLAN PASS: 3 creates, 2 exact updates, 92 unchanged; zero deletes/replacements.")
            print("No apply; separate cost/change approval required. Post-change S3 delivery remains OPEN.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
