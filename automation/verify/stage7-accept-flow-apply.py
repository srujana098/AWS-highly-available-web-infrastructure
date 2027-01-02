"""One exact, separately approved saved ACCEPT VPC flow-log plan apply."""
from datetime import datetime,timezone,timedelta
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("accept_flow_plan",HERE/"stage7-accept-flow-plan.py")
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
e,c,d,r,p,require=g.e,g.c,g.d,g.r,g.p,g.require
PLAN="stage7-accept-flow-plan-0eqcqnpu"
PLAN_COMMIT="5b3fc0afb3298ac4c84ac9c65fb8fd08bc9ad230"
APPROVAL="APPLY-PROJECT1-ACCEPT-TRAFFIC-LOGS"
MARKER="stage7-accept-flow-apply-attempt.txt"
LABELS=("version","workspace","fmt-flow","fmt-key","validate","identity","state-head-before","state-before",
        "existing-flow","log-absence","role-absence","plan","show","state-after","state-head-after")
MAX_READS=15
OPS={("sts","get-caller-identity"),("s3api","head-object"),("ec2","describe-flow-logs"),("logs","describe-log-groups"),
     ("iam","get-role"),("iam","get-role-policy"),("iam","list-role-policies"),("iam","list-attached-role-policies"),
     ("kms","get-key-policy")}

def fresh(folder,j,show,now,*,start=False):
    times=[r.ep.utc(j["observed_at_utc"]),r.ep.utc(show["timestamp"]),
        datetime.fromtimestamp((folder/"accept-flow.tfplan").stat().st_mtime,timezone.utc)]
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=3600,"Original plan older than 60 minutes; no apply")
    if start:require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,"Less than ten minutes of plan freshness remain")

def absence_log(response):
    require(not response.get("NextToken") and not response.get("nextToken")
        and all(z["logGroupName"]!=g.GROUP for z in response["logGroups"]),"Exact new log group absence not proven")

def absence_role(stdout,stderr):
    require(r.monitor.m.missing(SimpleNamespace(returncode=1,stdout=stdout,stderr=stderr),
        ["NoSuchEntity","NoSuchEntityException"],"GetRole"),"Exact new role absence not proven")

def completed_plan(folder,root,repo,original_retention_source,now,*,check_age=True,original_key_source=None):
    ctx=g.completed_final(root/g.FINAL,root,repo,original_retention_source,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-accept-flow-plan-")
    marker=root/g.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==PLAN and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==PLAN
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-flow-logs-accept.tf",
                      "candidate-log-encryption.tf","accept-flow.tfplan","results.json"}
          |{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact completed ACCEPT flow plan required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    tf=repo/"automation/terraform/workload"
    key_candidate=g.candidate_key((tf/g.KEYFILE).read_bytes() if original_key_source is None else original_key_source)
    require(j["source_commit"]==PLAN_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("plan_verified","state_unchanged_verified"))
        and all(j[k] is False for k in ("apply_attempted","aws_mutations","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(6,2)
        and j["final_evidence"]==g.FINAL and j["final_manifest_sha256"]==ctx["final_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and j["backend_sha256"]==ctx["final_journal"]["backend_sha256"]
        and j["candidate_flow_sha256"]==mf["candidate-flow-logs-accept.tf"]==p.digest(g.CANDIDATE)
        and j["candidate_key_sha256"]==mf["candidate-log-encryption.tf"]==p.digest(key_candidate)
        and (folder/"candidate-flow-logs-accept.tf").read_bytes()==g.CANDIDATE
        and (folder/"candidate-log-encryption.tf").read_bytes()==key_candidate
        and (folder/"accept-flow.tfplan").stat().st_size>0 and j["plan_sha256"]==mf["accept-flow.tfplan"]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n",
        "Archived plan, candidates or binary differs")
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"]
        and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Prior tools or identity differs")
    before=read("state-before");p.verify_state_same(ctx["state"],before);p.verify_state_same(before,read("state-after"))
    require(j["state_lineage"]==before["lineage"] and j["state_serial"]==before["serial"],"Original state identity differs")
    for suffix in ("before","after"):p.verify_head(ctx["head"],read("state-head-"+suffix),ctx["key"])
    r.verify_flow(read("existing-flow"),r.ca.canonical_values(ctx["canonical"])["aws_flow_log.app"])
    absence_log(read("log-absence"));absence_role((folder/"role-absence.stdout").read_bytes(),(folder/"role-absence.stderr").read_bytes())
    show=read("show");counts=g.verify_plan(show,ctx["final_show"],ctx["owner"]["Account"])
    require(all(j[k]==v for k,v in counts.items()),"Archived plan counts differ")
    approved=r.ep.utc(j["approved_at_utc"]);observed=r.ep.utc(j["observed_at_utc"]);stamp=r.ep.utc(show["timestamp"])
    require(r.ep.utc(ctx["final_journal"]["observed_at_utc"])<=approved<=stamp<=observed<=now,"Plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(observed,approved)
    if check_age:fresh(folder,j,show,now,start=True)
    return {**ctx,"plan_folder":folder,"plan_manifest":mf,"plan_journal":j,"accept_show":show,
        "key_candidate":key_candidate,"accept_plan_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes())}

def live_key(response,expected):
    r.f.v.verify_policy(response["Policy"],expected["policy"])

def verify_post(before,after,show,canonical_before,canonical_after,account):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"Applied state identity did not advance")
    original=g.values(canonical_before["values"],90);actual=g.values(canonical_after["values"],94);planned=g.rows(show,94)
    require(set(actual)==set(original)|g.NEW==set(planned),"Exact applied identity inventory differs")
    for addr,prior in original.items():
        observed=actual[addr];chg=planned[addr]["change"];expected=chg["after"]
        require(all(observed.get(k)==prior[k] for k in ("id","arn") if k in prior),"Existing identity changed")
        if addr==g.KEY:
            require(chg["actions"]==["update"] and {k:v for k,v in observed.items() if k!="policy"}
                =={k:v for k,v in expected.items() if k!="policy"},"Existing KMS key fields changed")
            r.f.v.verify_policy(observed["policy"],expected["policy"])
        else:require(chg["actions"]==["no-op"] and observed in (prior,expected),"Other resource differs: "+addr)
    # All explicitly known values must agree (including policy structure). Only
    # provider-computed values can resolve from unknown; new identities below are checked.
    for addr in g.NEW:
        chg=planned[addr]["change"];known=chg["after"];unk=chg.get("after_unknown",{});observed=actual[addr]
        for k,v in known.items():
            if r.f.cp.unknown(unk.get(k)):continue
            if k in ("assume_role_policy","policy"):
                r.f.v.verify_policy(observed[k],v)
            elif addr==g.IAM and k=="inline_policy" and not v:
                # The new inline policy can appear as a provider-computed legacy mirror.
                if observed.get(k):
                    mirror=observed[k];require(isinstance(mirror,list) and len(mirror)==1 and mirror[0]["name"]==g.POLICY,
                        "Unexpected legacy inline role policy")
                    r.f.v.verify_policy(mirror[0]["policy"],actual[g.INLINE]["policy"])
            else:require(observed.get(k)==v,"Applied new known field differs: "+addr+"."+k)
    synthetic={addr:{"change":{"actions":["create"],"before":None,"after":deepcopy(actual[addr]),"after_unknown":{}}} for addr in g.NEW}
    mirror=synthetic[g.IAM]["change"]["after"].get("inline_policy")
    if mirror:
        require(isinstance(mirror,list) and len(mirror)==1 and mirror[0]["name"]==g.POLICY,"Unexpected inline policy mirror")
        r.f.v.verify_policy(mirror[0]["policy"],actual[g.INLINE]["policy"])
        synthetic[g.IAM]["change"]["after"]["inline_policy"]=[]
    g.check_created(synthetic,actual,account)
    logarn="arn:aws:logs:us-east-1:"+account+":log-group:"+g.GROUP
    rolearn="arn:aws:iam::"+account+":role/"+g.ROLE
    flowid=actual[g.FLOW]["id"]
    require(actual[g.LOG]["arn"]==logarn and actual[g.LOG]["id"]==g.GROUP
        and actual[g.IAM]["arn"]==rolearn and actual[g.IAM]["id"]==g.ROLE
        and bool(actual[g.INLINE]["id"]) and re.fullmatch(r"fl-[0-9a-f]+",flowid)
        and actual[g.FLOW]["arn"]=="arn:aws:ec2:us-east-1:"+account+":vpc-flow-log/"+flowid,
        "Resolved new resource identities differ")
    return actual

def verify_flows(response,actual):
    require(not response.get("NextToken"),"Incomplete flow inventory")
    entries=response["FlowLogs"];old=actual["aws_flow_log.app"];new=actual[g.FLOW]
    require(len(entries)==2 and {z["FlowLogId"] for z in entries}=={old["id"],new["id"]},"Exact two-flow inventory differs")
    r.verify_flow({"FlowLogs":[z for z in entries if z["FlowLogId"]==old["id"]]},old)
    x=next(z for z in entries if z["FlowLogId"]==new["id"])
    require(x["ResourceId"]==new["vpc_id"] and x["TrafficType"]=="ACCEPT"
        and x["LogDestinationType"]=="cloud-watch-logs" and x["LogDestination"]==new["log_destination"]
        and x["DeliverLogsPermissionArn"]==new["iam_role_arn"] and x["MaxAggregationInterval"]==600
        and x["FlowLogStatus"]=="ACTIVE","Live ACCEPT flow configuration differs")
    status=x.get("DeliverLogsStatus","NOT_RETURNED")
    require(status in ("SUCCESS","FAILED","PENDING","NOT_RETURNED"),"Unknown delivery status")
    return status

def verify_log(response,expected):
    entries=[x for x in response["logGroups"] if x.get("logGroupName")==g.GROUP]
    require(not response.get("nextToken") and not response.get("NextToken") and len(entries)==1,"Exact new group not returned")
    row=entries[0];arn=expected["arn"]
    require(row.get("arn") in (arn,arn+":*") and row.get("logGroupArn",arn)==arn
        and row["kmsKeyId"]==expected["kms_key_id"] and row["retentionInDays"]==365
        and row.get("logGroupClass","STANDARD")=="STANDARD" and not row.get("retentionPolicyName"),
        "Live new encrypted group differs")
    require(type(row["storedBytes"]) is int and row["storedBytes"]>=0,"Invalid stored byte count")
    return row["storedBytes"]

def verify_role(role,inline,policies,attached,actual):
    row=role["Role"];expected=actual[g.IAM]
    require(row["Arn"]==expected["arn"] and row["RoleName"]==g.ROLE and row["Path"]=="/"
        and not row.get("PermissionsBoundary"),"Live role identity differs")
    r.f.v.verify_policy(json.dumps(row["AssumeRolePolicyDocument"]),expected["assume_role_policy"])
    require(not policies.get("IsTruncated") and not policies.get("NextToken") and policies["PolicyNames"]==[g.POLICY]
        and not attached.get("IsTruncated") and not attached.get("NextToken") and attached["AttachedPolicies"]==[],
        "Unexpected role policy inventory")
    require(inline["RoleName"]==g.ROLE and inline["PolicyName"]==g.POLICY,"Live inline policy name differs")
    r.f.v.verify_policy(json.dumps(inline["PolicyDocument"]),actual[g.INLINE]["policy"])

def main():
    require(len(sys.argv)==2,"Pass exact completed ACCEPT plan folder")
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
    original=git("show",g.a.PLAN_COMMIT+":automation/terraform/workload/"+e.FILE)
    ctx=completed_plan(Path(sys.argv[1]),root,repo,original,now());folder=ctx["plan_folder"]
    account=ctx["owner"]["Account"];actual0=g.values(ctx["canonical"]["values"],90)
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["plan_journal"]["backend_sha256"],"Backend checksum differs")
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix()
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-accept-flow-apply-*")),
            "Prior or uncertain apply; never repeat")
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
            and p.m.native.complete_manifest(folder)==ctx["plan_manifest"]
            and p.digest((folder/"checksums.txt").read_bytes())==ctx["accept_plan_manifest_sha256"],
            "Source/provider/backend or exact plan evidence differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Apply ONLY the exact saved ACCEPT flow plan: 4 creates, 1 narrow KMS policy update, 89 unchanged.")
    print("Existing REJECT logs, website, firewall, routing, tasks and existing key remain; no new KMS key or deployment.")
    print("Additional log ingestion/storage/KMS usage charges start after apply. AWS N. Virginia first-tier vended logs listed USD 0.50/GB plus storage; actual volume/bill unknown.")
    print("Same INR 4000 estimate, not a cap; may exceed estimate. No additional allowance.")
    print("At most 15 direct reads, two state pulls, exact saved-plan apply/temporary lock; no new plan or Project 2.")
    print("Source must be reconciled separately. Delivery may take time, do not retry or run other Terraform operations.")
    require(input("Type "+APPROVAL+" to authorize exact changes and ongoing log charges: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt();fresh(folder,ctx["plan_journal"],ctx["accept_show"],now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-accept-flow-apply-",dir=root))
    print("Private ACCEPT flow apply evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    (out/"approved-workload.tfvars.json").write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-flow-logs-accept.tf").write_bytes(g.CANDIDATE);(out/"candidate-log-encryption.tf").write_bytes(ctx["key_candidate"])
    saved=out/"approved-accept-flow.tfplan";saved.write_bytes((folder/"accept-flow.tfplan").read_bytes())
    require(p.digest(saved.read_bytes())==ctx["plan_journal"]["plan_sha256"],"Copied plan checksum differs")
    reads=pulls=0;report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "plan_evidence":folder.name,"plan_manifest_sha256":ctx["accept_plan_manifest_sha256"],
        "plan_sha256":ctx["plan_journal"]["plan_sha256"],"candidate_flow_sha256":p.digest(g.CANDIDATE),
        "candidate_key_sha256":p.digest(ctx["key_candidate"]),"apply_attempted":False,"apply_returned_zero":False,
        "apply_succeeded":False,"state_verified":False,"live_configuration_verified":False,"actual_log_delivery_verified":False,
        "source_reconciled":False,"final_noop":False,"formal_acceptance":False}
    def save():
        with (out/"results.json").open("w") as f:f.write(json.dumps(report,indent=2)+"\n");f.flush();os.fsync(f.fileno())
    def call(label,args,timeout=120,missing_role=False):
        if not report["apply_attempted"]:d.time_gate(now(),approved)
        x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_role:
            require(x.returncode!=0,"Exact role absence not proven");absence_role(x.stdout,x.stderr)
        else:require(x.returncode==0,label+" failed; preserve evidence, never repeat an attempted apply")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in OPS,"Unexpected direct read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_role=missing)
        return None if missing else json.loads(raw)
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def flow(label):
        return aws(label,"ec2","describe-flow-logs","--filter","Name=resource-id,Values="+actual0["aws_flow_log.app"]["vpc_id"])
    def logs(label):
        return aws(label,"logs","describe-log-groups","--log-group-name-prefix",g.GROUP)
    def key(label):
        return aws(label,"kms","get-key-policy","--key-id",actual0[g.KEY]["arn"],"--policy-name","default")
    save()
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-accept-flow-apply-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(ctx["key_candidate"] if name==g.KEYFILE else (tf/name).read_bytes())
            (work/g.FILE).write_bytes(g.CANDIDATE);(data/"terraform.tfstate").write_bytes(backend_raw)
            (data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,g.KEYFILE:p.digest(ctx["key_candidate"]),g.FILE:p.digest(g.CANDIDATE)}
                    and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            args=["apply","-input=false","-no-color","-lock-timeout=60s","-parallelism=4",str(saved)]
            def terraform(label,argv,timeout=120):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["state","pull"],
                    ["show","-json",str(folder/"state-before.stdout")],["show","-json",str(saved)],
                    ["show","-json",str(out/"state-after.stdout")],args),"Unexpected Terraform operation")
                if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv],timeout)
            candidate_guard()
            version=json.loads(terraform("version",["version","-json"]))
            require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools or workspace differs")
            require(json.loads(terraform("canonical-before",["show","-json",str(folder/"state-before.stdout")]))==ctx["canonical"],"Canonical baseline differs")
            decoded=json.loads(terraform("show-approved",["show","-json",str(saved)]))
            require(decoded==ctx["accept_show"],"Saved plan re-decode differs");g.verify_plan(decoded,ctx["final_show"],account)
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            r.verify_flow(flow("flow-before"),actual0["aws_flow_log.app"])
            absence_log(logs("log-absence"));aws("role-absence","iam","get-role","--role-name",g.ROLE,missing=True)
            live_key(key("key-before"),actual0[g.KEY])
            candidate_guard();d.time_gate(now(),approved);fresh(folder,ctx["plan_journal"],decoded,now(),start=True)
            require((d.END-now()).total_seconds()>=600 and p.digest(saved.read_bytes())==ctx["plan_journal"]["plan_sha256"],"Approval or checksum differs")
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
            report["apply_attempted"]=True;save()
            print("Exact saved plan and current state, REJECT flow, new resource absence and key policy PASS. Applying once.",flush=True)
            result=terraform("apply",args,600);report["apply_returned_zero"]=True;save()
            require(b"Apply complete! Resources: 4 added, 1 changed, 0 destroyed." in result,"Apply summary differs; never retry")
            report["apply_succeeded"]=True;save()
            after=json.loads(terraform("state-after",["state","pull"]))
            canonical=json.loads(terraform("canonical-after",["show","-json",str(out/"state-after.stdout")]))
            actual=verify_post(before,after,decoded,ctx["canonical"],canonical,account)
            newhead=head("state-head-after");p.verify_head(newhead,newhead,ctx["key"])
            require(newhead["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            report["state_verified"]=True;save()
            status=verify_flows(flow("flow-after"),actual);report["accept_delivery_status"]=status
            report["stored_bytes"]=verify_log(logs("log-after"),actual[g.LOG])
            verify_role(aws("role-after","iam","get-role","--role-name",g.ROLE),
                aws("policy-after","iam","get-role-policy","--role-name",g.ROLE,"--policy-name",g.POLICY),
                aws("role-policies","iam","list-role-policies","--role-name",g.ROLE),
                aws("attached-policies","iam","list-attached-role-policies","--role-name",g.ROLE),actual)
            live_key(key("key-after"),actual[g.KEY])
            candidate_guard();require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(live_configuration_verified=True,managed=94,create_count=4,update_count=1,existing_noops=89)
            print("STAGE 7 ACCEPT FLOW APPLY PASS: both flow configurations retained; 94 managed; 4 creates and 1 exact key policy update.")
            print("ACCEPT delivery status:",status,"; actual log content delivery NOT verified.")
            print("Source reconciliation and final preview/delivery proof pending. Do not run other Terraform operations.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; preserve private evidence, never repeat attempted apply.",file=sys.stderr);sys.exit(1)
