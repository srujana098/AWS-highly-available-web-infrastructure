"""Private plan: add ACCEPT logs to the exact VPC without replacing REJECT logs."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("retention_final",HERE/"stage7-deployment-retention-final-review.py")
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
a,e,c,d,r,p,require=f.a,f.e,f.c,f.d,f.r,f.p,f.require
FINAL="stage7-deployment-retention-final-review-lqgz6277"
FINAL_COMMIT="cd280c98fd150c15608bb0b50ecc1f1966898d21"
MARKER="stage7-accept-flow-plan-attempt.txt"
APPROVAL="PLAN-PROJECT1-ACCEPT-TRAFFIC-LOGS"
FILE="flow-logs-accept.tf"
KEYFILE="log-encryption.tf"
GROUP="/vpc/project1-accepted"
ROLE="project1-vpc-flow-logs-accept"
POLICY="project1-flow-log-delivery-accept"
KEY="aws_kms_key.logs"
LOG="aws_cloudwatch_log_group.flow_accept"
IAM="aws_iam_role.flow_accept"
INLINE="aws_iam_role_policy.flow_accept"
FLOW="aws_flow_log.accept"
NEW={LOG,IAM,INLINE,FLOW}
LABELS=("version","workspace","validate","canonical-enabled","identity","state-head-before","state-before","log","plan","show","state-after","state-head-after")
TAGS={"Project":"secure-container-infrastructure","ManagedBy":"Terraform"}
CANDIDATE=b'''resource "aws_cloudwatch_log_group" "flow_accept" {
  name              = "/vpc/project1-accepted"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  depends_on        = [aws_kms_key.logs]
}

resource "aws_iam_role" "flow_accept" {
  name = "project1-vpc-flow-logs-accept"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.expected_account_id }
        ArnLike      = { "aws:SourceArn" = "arn:aws:ec2:us-east-1:${var.expected_account_id}:vpc-flow-log/*" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "flow_accept" {
  name = "project1-flow-log-delivery-accept"
  role = aws_iam_role.flow_accept.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-accepted:*"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups"]
        Resource = "*"
      }
    ]
  })
  depends_on = [aws_cloudwatch_log_group.flow_accept]
}

resource "aws_flow_log" "accept" {
  vpc_id                   = aws_vpc.app.id
  traffic_type             = "ACCEPT"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_accept.arn
  iam_role_arn             = aws_iam_role.flow_accept.arn
  max_aggregation_interval = 600
  depends_on               = [aws_iam_role_policy.flow_accept]
}
'''
def candidate_key(raw):
    old=b'              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-rejected",\n'
    require(raw.count(old)==1 and b"/vpc/project1-accepted" not in raw,"Exact prior key-policy source differs")
    return raw.replace(old,old+old.replace(b"project1-rejected",b"project1-accepted"))

def expected_policy(raw,account):
    old=json.loads(raw);result=deepcopy(old)
    statements=[z for z in result["Statement"] if z.get("Sid")=="CloudWatchLogs"]
    require(len(statements)==1,"Exact existing CloudWatch key statement required")
    s=statements[0];values=s["Condition"]["ArnEquals"]["kms:EncryptionContext:aws:logs:arn"]
    prefix="arn:aws:logs:us-east-1:"+account+":log-group:"
    require(isinstance(values,list) and set(values)=={prefix+"/ecs/project1-secure-apache",prefix+"/vpc/project1-rejected",
        prefix+"aws-waf-logs-project1"} and len(values)==3,"Existing exact permitted log groups differ")
    values.append(prefix+GROUP)
    return result

def policy_equal(left,right):
    require(isinstance(left,str),"Unknown policy value")
    r.f.v.verify_policy(left,json.dumps(right))

def check_created(rows,base,account):
    logarn="arn:aws:logs:us-east-1:"+account+":log-group:"+GROUP
    rolearn="arn:aws:iam::"+account+":role/"+ROLE
    for addr in NEW:
        chg=rows[addr]["change"]
        require(chg["actions"]==["create"] and chg["before"] is None and not chg.get("importing")
            and not chg.get("replace_paths"),"Only exact new resource create permitted: "+addr)
    log=rows[LOG]["change"]["after"]
    require(log["name"]==GROUP and log["retention_in_days"]==365 and log["kms_key_id"]==base[KEY]["arn"]
        and log.get("log_group_class","STANDARD")=="STANDARD" and not log.get("skip_destroy")
        and log.get("tags_all")==TAGS,"New log group scope/encryption/retention differs")
    iam=rows[IAM]["change"]["after"]
    require(iam["name"]==ROLE and iam["path"]=="/" and not iam.get("permissions_boundary")
            and not iam.get("force_detach_policies") and not iam.get("managed_policy_arns") and not iam.get("inline_policy")
            and iam.get("tags_all")==TAGS,"New flow role scope differs")
    policy_equal(iam["assume_role_policy"],json.loads(base["aws_iam_role.flow"]["assume_role_policy"]))
    inline=rows[INLINE]["change"]["after"]
    require(inline["name"]==POLICY and inline["role"]==ROLE,"Exact role policy identity differs")
    policy_equal(inline["policy"],{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["logs:CreateLogStream","logs:PutLogEvents","logs:DescribeLogStreams"],"Resource":logarn+":*"},
        {"Effect":"Allow","Action":["logs:DescribeLogGroups"],"Resource":"*"}]})
    flow=rows[FLOW]["change"]["after"];unknown=rows[FLOW]["change"].get("after_unknown",{})
    require(flow["vpc_id"]==base["aws_flow_log.app"]["vpc_id"] and flow["traffic_type"]=="ACCEPT"
            and flow["log_destination_type"]=="cloud-watch-logs" and flow["max_aggregation_interval"]==600
            and not any(flow.get(k) for k in ("subnet_id","eni_id","transit_gateway_id","transit_gateway_attachment_id",
                "deliver_cross_account_role","log_destination_options")) and flow.get("tags_all")==TAGS,"Exact ACCEPT flow scope differs")
    for name,expected in (("log_destination",logarn),("iam_role_arn",rolearn)):
        require(flow.get(name)==expected or flow.get(name) is None and unknown.get(name) is True,
                "Unexpected new flow reference: "+name)
    fmt=flow.get("log_format")
    require(fmt==base["aws_flow_log.app"].get("log_format") or fmt is None and unknown.get("log_format") is True,
            "Unexpected flow record format")

def rows(plan,n):
    v=e.keyed([x for x in plan["resource_changes"] if x["mode"]=="managed"])
    require(len(v)==n,"Exact managed resource count differs")
    return v

def values(section,n):
    root=section["root_module"];require(not root.get("child_modules"),"Nested module unexpected")
    v=e.keyed([x for x in root["resources"] if x["mode"]=="managed"])
    require(len(v)==n,"Exact values inventory differs");return {k:x["values"] for k,x in v.items()}

def verify_plan(show,baseline,account):
    require(show.get("applyable") is True and show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(x.get("previous_address") or x.get("deposed") for x in show["resource_changes"])
        and show["variables"]==baseline["variables"] and show.get("output_changes",{})==baseline.get("output_changes",{}),
        "Incomplete or unexpected plan scope")
    require(e.keyed(show.get("resource_drift",[]))==e.keyed(baseline.get("resource_drift",[])),"Unexpected refresh drift")
    require(e.keyed([x for x in show["resource_changes"] if x["mode"]!="managed"])
        ==e.keyed([x for x in baseline["resource_changes"] if x["mode"]!="managed"]),"Nonmanaged changes differ")
    old=rows(baseline,90);new=rows(show,94)
    require(set(new)==set(old)|NEW and not set(old)&NEW,"Exact four new addresses required")
    prior=values(show["prior_state"]["values"],90);planned=values(show["planned_values"],94)
    require(prior==values(baseline["prior_state"]["values"],90) and set(planned)==set(new),"Prior/planned inventory differs")
    base=values(baseline["planned_values"],90)
    for addr,item in old.items():
        prior_change=item["change"];chg=new[addr]["change"]
        require(prior_change["actions"]==["no-op"] and prior_change["before"]==prior_change["after"]==prior[addr]
                and chg["before"]==prior[addr] and not chg.get("replace_paths") and not chg.get("importing")
                and not r.f.cp.unknown(chg.get("after_unknown")),"Existing resource scope differs: "+addr)
        require(chg["after"]==planned[addr],"Planned existing value differs")
        if addr==KEY:
            require(chg["actions"]==["update"] and {k:v for k,v in chg["after"].items() if k!="policy"}
                    =={k:v for k,v in chg["before"].items() if k!="policy"},"Only existing key-policy context may update")
            policy_equal(chg["after"]["policy"],expected_policy(chg["before"]["policy"],account))
        else:require(chg["actions"]==["no-op"] and chg["after"]==prior[addr],"Existing resource changed: "+addr)
    # Terraform removes unknown values from planned_values. Require every
    # configured/known value in the new rows to match the corresponding plan.
    for addr in NEW:
        chg=new[addr]["change"];after=chg["after"];unk=chg.get("after_unknown",{})
        require(all(planned[addr].get(k)==v for k,v in after.items() if not r.f.cp.unknown(unk.get(k))),
            "New planned known values differ: "+addr)
    check_created(new,base,account)
    return {"create_count":4,"update_count":1,"existing_noops":89,"delete_count":0,"replacement_count":0}

def completed_final(folder,root,repo,original_source,now):
    ctx=f.completed_apply(root/f.APPLY,root,repo,original_source,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-deployment-retention-final-review-")
    marker=root/f.MARKER;mf=p.m.native.complete_manifest(folder);j=json.loads((folder/"results.json").read_text())
    require(folder.name==FINAL and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==FINAL
            and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","retention-noop.tfplan","results.json"}
                |{label+s for label in LABELS for s in (".stdout",".stderr")},
            "Exact completed retention final archive required")
    require(j["source_commit"]==FINAL_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("source_reconciled","final_noop","state_unchanged_verified","live_retention_verified"))
        and all(j[k] is False for k in ("apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["managed_noops"])==(4,2,90)
        and j["apply_evidence"]==f.APPLY and j["apply_manifest_sha256"]==ctx["apply_manifest_sha256"]
        and j["plan_manifest_sha256"]==ctx["plan_manifest_sha256"]
        and j["source_candidate_sha256"]==p.digest(ctx["candidate"])
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["journal"]["backend_sha256"]
        and j["plan_sha256"]==mf["retention-noop.tfplan"]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and b"No changes." in (folder/"plan.stdout").read_bytes(),"Exact final retention evidence differs")
    read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"]
        and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-enabled")==ctx["canonical"],"Final tools/identity/canonical state differs")
    for suffix in ("before","after"):
        p.verify_head(ctx["head"],read("state-head-"+suffix),ctx["key"]);p.verify_state_same(ctx["state"],read("state-"+suffix))
    require(a.verify_live_after(read("log"),r.ca.canonical_values(ctx["canonical"])[e.ADDR])==j["stored_bytes"],
            "Archived live retention differs")
    show=read("show")
    require(f.verify_noop(show,ctx)==j["reviewed_metadata_mirrors"],"Archived retention final plan differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["apply_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Final chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    return {**ctx,"final_folder":folder,"final_manifest":mf,"final_journal":j,"final_show":show,
        "final_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes())}

def main():
    require(len(sys.argv)==2,"Pass exact completed retention final review folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    d.time_gate(now());c.verify_source(repo,retention_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
            AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",AWS_CLI_ERROR_FORMAT="json",
            TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip()
    original=git("show",a.PLAN_COMMIT+":automation/terraform/workload/"+e.FILE)
    ctx=completed_final(Path(sys.argv[1]),root,repo,original,now())
    account=ctx["owner"]["Account"];hashes=ctx["hashes"];actual=r.ca.canonical_values(ctx["canonical"])
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    key_candidate=candidate_key((tf/KEYFILE).read_bytes())
    require(p.digest(backend_raw)==ctx["final_journal"]["backend_sha256"] and not (tf/FILE).exists()
            and not (tf/FILE).is_symlink(),"Unexpected backend or ACCEPT source already exists")
    rel=tf.relative_to(repo).as_posix()
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-accept-flow-plan-*")),
                "Prior or uncertain plan; preserve evidence")
    def guard():
        c.verify_source(repo,retention_reconciled=True)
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
            and p.m.native.complete_manifest(ctx["final_folder"])==ctx["final_manifest"]
            and p.digest((ctx["final_folder"]/"checksums.txt").read_bytes())==ctx["final_manifest_sha256"],
            "Source, backend, provider, or final retention evidence differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Previous 365-day log fix verified; 90 existing resources.")
    print("Plan ONLY: add separate ACCEPT VPC flow log, encrypted log group, dedicated role and exact delivery policy.")
    print("One existing KMS policy adds only the new log group ARN; all 89 other resources unchanged, existing REJECT logs remain.")
    print("No edits to network routing/firewall, no new KMS key, no apply or deployment.")
    print("ACCEPT logs can increase ingestion and storage charges if later applied; no new recurring costs approved here.")
    print("Same INR 4000 estimate, not a cap. Six direct reads, two state pulls and one pinned provider preview/temporary lock.")
    require(input("Type "+APPROVAL+" to approve plan only: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-accept-flow-plan-",dir=root))
    print("Private ACCEPT flow plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-flow-logs-accept.tf").write_bytes(CANDIDATE);(out/"candidate-log-encryption.tf").write_bytes(key_candidate)
    saved=out/"accept-flow.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
            "final_evidence":ctx["final_folder"].name,"final_manifest_sha256":ctx["final_manifest_sha256"],
            "tracked_source_hashes":hashes,"backend_sha256":p.digest(backend_raw),
            "candidate_flow_sha256":p.digest(CANDIDATE),"candidate_key_sha256":p.digest(key_candidate),
            "plan_verified":False,"state_unchanged_verified":False,"apply_attempted":False,"aws_mutations":False,"formal_acceptance":False}
    def call(label,args,timeout=120,code=0,missing_role=False):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_role:
            require(r.monitor.m.missing(x,["NoSuchEntity","NoSuchEntityException"],"GetRole"),"Exact new role absence not proven")
        else:require(x.returncode==code,label+" failed or unexpected result; preserve evidence")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=6 and (service,op) in {("sts","get-caller-identity"),("s3api","head-object"),
            ("ec2","describe-flow-logs"),("logs","describe-log-groups"),("iam","get-role")},"Unexpected direct read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
                       "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_role=missing)
        return None if missing else json.loads(raw)
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    def enough_time():
        d.time_gate(now(),approved);require((d.END-now()).total_seconds()>=600 and (now()-approved).total_seconds()<=3000,
            "Less than ten minutes left for preview")
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-accept-flow-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(key_candidate if name==KEYFILE else (tf/name).read_bytes())
            (work/FILE).write_bytes(CANDIDATE);(data/"terraform.tfstate").write_bytes(backend_raw)
            (data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,KEYFILE:p.digest(key_candidate),FILE:p.digest(CANDIDATE)}
                    and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                  "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
            def terraform(label,argv,timeout=120,code=0):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
                    ["fmt","-check","-no-color",FILE],["fmt","-check","-no-color",KEYFILE],["show","-json",str(saved)],args),"Unexpected Terraform action")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout,code)
            candidate_guard()
            version=json.loads(terraform("version",["version","-json"]))
            require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Tools or workspace differs")
            terraform("fmt-flow",["fmt","-check","-no-color",FILE])
            terraform("fmt-key",["fmt","-check","-no-color",KEYFILE])
            valid=json.loads(terraform("validate",["validate","-json"]))
            require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Candidate validation failed")
            candidate_guard();enough_time()
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            r.verify_flow(aws("existing-flow","ec2","describe-flow-logs","--filter","Name=resource-id,Values="+actual["aws_flow_log.app"]["vpc_id"]),
                          actual["aws_flow_log.app"])
            absence=aws("log-absence","logs","describe-log-groups","--log-group-name-prefix",GROUP)
            require(not absence.get("NextToken") and not absence.get("nextToken") and all(z["logGroupName"]!=GROUP for z in absence["logGroups"]),
                    "Exact new log group absence not proven")
            aws("role-absence","iam","get-role","--role-name",ROLE,missing=True)
            candidate_guard();enough_time()
            terraform("plan",args,420,2)
            show=json.loads(terraform("show",["show","-json",str(saved)]))
            counts=verify_plan(show,ctx["final_show"],account)
            p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
            p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(6,2),"Unexpected read count")
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                          state_lineage=before["lineage"],state_serial=before["serial"],**counts)
            print("STAGE 7 ACCEPT FLOW PLAN PASS: 4 creates, 1 key-policy update, 89 unchanged, 0 deletes/replacements.")
            print("Existing REJECT delivery remains verified. Nothing applied; separate cost and apply approval required.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
