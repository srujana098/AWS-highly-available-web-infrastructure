"""Apply only the exact fresh saved CloudTrail-to-CloudWatch plan, once."""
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
spec=importlib.util.spec_from_file_location("cloudwatch_plan",HERE/"stage7-cloudtrail-cloudwatch-plan.py")
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
f,ac,m,a,g,e,c,d,r,p,require=q.f,q.ac,q.m,q.a,q.g,q.e,q.c,q.d,q.r,q.p,q.require
PLAN="stage7-cloudtrail-cloudwatch-plan-9f9l80z9"
PLAN_COMMIT="83fe582902d29c6c2495e34e5e7d11a668606c98"
MARKER="stage7-cloudtrail-cloudwatch-apply-attempt.txt"
APPROVAL="APPLY-PROJECT1-CLOUDTRAIL-CLOUDWATCH"
LABELS=("version","workspace","fmt-key","validate","identity","state-head-before","state-before","trail","trail-status",
    "trail-selectors","trail-key","logs-key","log-absence","role-absence","plan","show","state-after","state-head-after")
OPS=ac.u.OPS|{("logs","describe-log-groups"),("iam","get-role"),("iam","get-role-policy"),
    ("iam","list-role-policies"),("iam","list-attached-role-policies")}
MAX_READS=21

def fresh(folder,j,show,now,*,start=False):
    times=[r.ep.utc(j["observed_at_utc"]),r.ep.utc(show["timestamp"]),
        datetime.fromtimestamp((folder/"cloudtrail-cloudwatch.tfplan").stat().st_mtime,timezone.utc)]
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=3600,"Original plan older than 60 minutes or invalid; no apply")
    if start:require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,"Less than ten minutes of plan freshness remain")

def absence_log(response):
    require(not response.get("nextToken") and not response.get("NextToken")
        and all(z["logGroupName"]!=q.GROUP for z in response["logGroups"]),"Exact new CloudWatch group absence not proven")

def absence_role(stdout,stderr):
    require(r.monitor.m.missing(SimpleNamespace(returncode=1,stdout=stdout,stderr=stderr),
        ["NoSuchEntity","NoSuchEntityException"],"GetRole"),"Exact new role absence not proven")

def verify_trail(trail,status,selectors,key,ctx,actual,*,enabled):
    t=trail["Trail"];group=t.get("CloudWatchLogsLogGroupArn");role=t.get("CloudWatchLogsRoleArn")
    if enabled:
        logarn,rolearn,_=q.arns(ctx["owner"]["Account"])
        require(group in (logarn,logarn+":*") and role==rolearn
            and actual[q.TRAIL]["cloud_watch_logs_group_arn"]==logarn+":*"
            and actual[q.TRAIL]["cloud_watch_logs_role_arn"]==rolearn,"Live exact CloudWatch trail endpoint/role differs")
    else:require(not group and not role,"Unexpected existing CloudWatch integration")
    # Only these two explicitly approved fields differ from prior verifier.
    clean={**trail,"Trail":{k:v for k,v in t.items() if k not in ("CloudWatchLogsLogGroupArn","CloudWatchLogsRoleArn")}}
    ac.verify_live_after(clean,status,selectors,key,ctx,actual)

def completed_plan(folder,root,repo,old_retention,old_key,old_trail,now,*,check_age=True,original_trail=None,original_logs_key=None):
    ctx=q.final_archive(root/q.FINAL,root,repo,old_retention,old_key,old_trail,now)
    folder=p.m.scope.checked_folder(folder,root,"stage7-cloudtrail-cloudwatch-plan-")
    marker=root/q.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==PLAN and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==PLAN
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-cloudtrail.tf.json",
            "candidate-log-encryption.tf","cloudtrail-cloudwatch.tfplan","results.json"}
            |{label+s for label in LABELS for s in (".stdout",".stderr")},"Exact completed CloudWatch plan required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    tf=repo/"automation/terraform/workload"
    raw=(tf/q.FILE).read_bytes() if original_trail is None else original_trail
    keyraw=(tf/q.KEYFILE).read_bytes() if original_logs_key is None else original_logs_key
    candidate=q.candidate_source(raw);key_candidate=q.candidate_key(keyraw);saved=folder/"cloudtrail-cloudwatch.tfplan"
    require(j["source_commit"]==PLAN_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("plan_verified","state_unchanged_verified"))
        and all(j[k] is False for k in ("apply_attempted","aws_mutations","formal_acceptance","prior_post_change_s3_delivery_verified"))
        and (j["aws_reads"],j["state_pulls"])==(10,2)
        and j["multi_final_evidence"]==q.FINAL and j["multi_final_manifest_sha256"]==ctx["multi_final_manifest_sha256"]
        and j["tracked_source_hashes"]==ctx["hashes"] and p.digest(raw)==ctx["hashes"][q.FILE]
        and p.digest(keyraw)==ctx["hashes"][q.KEYFILE]
        and j["backend_sha256"]==ctx["multi_final_journal"]["backend_sha256"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-cloudtrail.tf.json"]
        and j["candidate_key_sha256"]==p.digest(key_candidate)==mf["candidate-log-encryption.tf"]
        and (folder/"candidate-cloudtrail.tf.json").read_bytes()==candidate
        and (folder/"candidate-log-encryption.tf").read_bytes()==key_candidate
        and saved.stat().st_size>0 and j["plan_sha256"]==mf[saved.name]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n",
        "Exact plan journal/candidates/bin differs")
    version=read("version");identity=read("identity");valid=read("validate")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default" and valid.get("valid") is True
        and valid.get("error_count")==valid.get("warning_count")==0
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"],"Archived tools or identity differs")
    before=read("state-before");p.verify_state_same(ctx["state"],before);p.verify_state_same(before,read("state-after"))
    require(j["state_lineage"]==before["lineage"] and j["state_serial"]==before["serial"],"Exact protected state lineage/serial differs")
    for label in ("state-head-before","state-head-after"):p.verify_head(ctx["head"],read(label),ctx["key"])
    verify_trail(read("trail"),read("trail-status"),read("trail-selectors"),read("trail-key"),ctx,ctx["actual"],enabled=False)
    r.f.v.verify_policy(read("logs-key")["Policy"],ctx["actual"][q.KEY]["policy"])
    absence_log(read("log-absence"));absence_role((folder/"role-absence.stdout").read_bytes(),(folder/"role-absence.stderr").read_bytes())
    show=read("show");counts=q.verify_plan(show,ctx["multi_final_show"],ctx["owner"]["Account"])
    require(all(j[k]==v for k,v in counts.items()),"Exact saved plan counts differ")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"]);planned=r.ep.utc(show["timestamp"])
    require(r.ep.utc(ctx["multi_final_journal"]["observed_at_utc"])<=approved<=planned<=stamp<=now,"Plan chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    if check_age:fresh(folder,j,show,now,start=True)
    return {**ctx,"cw_plan_folder":folder,"cw_plan_manifest":mf,"cw_plan_journal":j,
        "cw_plan_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "cw_show":show,"cw_candidate":candidate,"cw_key_candidate":key_candidate}

def verify_post(before,after,show,canonical_before,canonical_after,account):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"Applied state identity did not advance")
    original=g.values(canonical_before["values"],94);actual=g.values(canonical_after["values"],97);rows=g.rows(show,97)
    require(set(actual)==set(original)|q.NEW==set(rows),"Exact 97 resource identity inventory differs")
    for addr,old in original.items():
        observed=actual[addr];ch=rows[addr]["change"];expected=ch["after"]
        require(all(observed.get(k)==old[k] for k in ("id","arn") if k in old),"Existing identity changed: "+addr)
        if addr==q.KEY:
            require(ch["actions"]==["update"] and {k:v for k,v in observed.items() if k!="policy"}
                =={k:v for k,v in expected.items() if k!="policy"},"Unexpected existing logs key change")
            r.f.v.verify_policy(observed["policy"],expected["policy"])
        elif addr==q.TRAIL:
            require(ch["actions"]==["update"] and observed==expected,"Unexpected trail state change")
        else:require(ch["actions"]==["no-op"] and observed in (old,expected),"Other existing resource changed: "+addr)
    for addr in q.NEW:
        ch=rows[addr]["change"];known=ch["after"];unknown=ch.get("after_unknown",{});observed=actual[addr]
        require(ch["actions"]==["create"],"Unexpected new resource action")
        for k,v in known.items():
            if r.f.cp.unknown(unknown.get(k)):continue
            w=observed.get(k)
            if k in ("assume_role_policy","policy"):r.f.v.verify_policy(w,v);continue
            # Exact optional null-to-empty normalization observed in prior AWS provider apply.
            if addr==q.IAM and k in ("description","permissions_boundary") and v is None and w=="":continue
            if addr in (q.LOG,q.IAM) and k=="tags" and v is None and w=={}:continue
            if addr==q.IAM and k=="inline_policy" and not v:
                if w:
                    require(isinstance(w,list) and len(w)==1 and w[0]["name"]==q.POLICY,"Unexpected inline role mirror")
                    r.f.v.verify_policy(w[0]["policy"],actual[q.INLINE]["policy"])
                else:require(w in (None,[]),"Unexpected empty policy mirror")
                continue
            require(w==v,"Applied new known field differs: "+addr+"."+k)
    log=actual[q.LOG];role=actual[q.IAM];inline=actual[q.INLINE];logarn,rolearn,trailarn=q.arns(account)
    require(log["id"]==q.GROUP and log["arn"]==logarn and log["name"]==q.GROUP and log["retention_in_days"]==365
        and log["kms_key_id"]==actual[q.KEY]["arn"] and log.get("log_group_class","STANDARD")=="STANDARD"
        and not log.get("skip_destroy") and log.get("tags_all")==q.TAGS,"Exact new encrypted log group differs")
    require(role["id"]==q.ROLE and role["name"]==q.ROLE and role["arn"]==rolearn and role["path"]=="/"
        and not role.get("permissions_boundary") and not role.get("managed_policy_arns")
        and not role.get("force_detach_policies") and role.get("max_session_duration",3600)==3600
        and role.get("tags_all")==q.TAGS,"Exact new role differs")
    mirror=role.get("inline_policy")
    if mirror:
        require(isinstance(mirror,list) and len(mirror)==1 and mirror[0]["name"]==q.POLICY,"Unexpected inline mirror")
        r.f.v.verify_policy(mirror[0]["policy"],inline["policy"])
    require(inline["id"]==q.ROLE+":"+q.POLICY and inline["name"]==q.POLICY and inline["role"]==q.ROLE,
        "Exact new inline policy identity differs")
    g.policy_equal(role["assume_role_policy"],q.trust(account));g.policy_equal(inline["policy"],q.permissions(account))
    return actual

def verify_log(response,expected):
    rows=[x for x in response["logGroups"] if x.get("logGroupName")==q.GROUP]
    require(not response.get("nextToken") and not response.get("NextToken") and len(rows)==1,"Exact new group not returned")
    row=rows[0];arn=expected["arn"]
    require(row.get("arn") in (arn,arn+":*") and row.get("logGroupArn",arn)==arn
        and row["kmsKeyId"]==expected["kms_key_id"] and row["retentionInDays"]==365
        and row.get("logGroupClass","STANDARD")=="STANDARD" and not row.get("retentionPolicyName"),"Live encrypted log group differs")
    require(type(row["storedBytes"]) is int and row["storedBytes"]>=0,"Invalid stored byte count")
    return row["storedBytes"]

def verify_role(role,inline,policies,attached,actual):
    row=role["Role"];expected=actual[q.IAM]
    require(row["Arn"]==expected["arn"] and row["RoleName"]==q.ROLE and row["Path"]=="/"
        and row.get("MaxSessionDuration",3600)==3600 and not row.get("PermissionsBoundary"),"Live role identity differs")
    r.f.v.verify_policy(json.dumps(row["AssumeRolePolicyDocument"]),expected["assume_role_policy"])
    require(not policies.get("IsTruncated") and not policies.get("NextToken") and policies["PolicyNames"]==[q.POLICY]
        and not attached.get("IsTruncated") and not attached.get("NextToken") and attached["AttachedPolicies"]==[],
        "Unexpected live role policy inventory")
    require(inline["RoleName"]==q.ROLE and inline["PolicyName"]==q.POLICY,"Live inline policy name differs")
    r.f.v.verify_policy(json.dumps(inline["PolicyDocument"]),actual[q.INLINE]["policy"])

def main():
    require(len(sys.argv)==2,"Pass exact successful CloudWatch plan folder")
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
    old_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-cloudtrail-cloudwatch-apply-*")),
            "Prior or uncertain apply; preserve evidence; never repeat")
    no_attempt()
    ctx=completed_plan(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,now())
    folder=ctx["cw_plan_folder"];candidate=ctx["cw_candidate"];key_candidate=ctx["cw_key_candidate"];pj=ctx["cw_plan_journal"];show=ctx["cw_show"]
    hashes=ctx["hashes"];account=ctx["owner"]["Account"];actual0=ctx["actual"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==pj["backend_sha256"],"Protected backend checksum differs")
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan")),
            "Source/provider/backend or exact archive differs")
    guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("Apply ONLY exact fresh saved plan: 3 creates (365-day encrypted group, trail delivery role/policy), 2 narrow updates, 92 unchanged.")
    print("Keep active multi-region trail, same two S3 Data-only selectors and existing encrypted S3 destination. No new KMS key, deletion/replacement, broad management logging, deployment or Project 2.")
    print("CloudWatch ingestion, 365-day storage and KMS usage can increase ongoing charges; actual log volume, current bill and headroom unknown.")
    print("Same INR 4000 estimate, NOT a hard cap; may exceed. No added allowance. Separate terminal consent accepts these exact changes and charge uncertainty.")
    print("21 bounded metadata reads, two state pulls, one exact saved-plan apply/temporary lock; no new plan/event test.")
    print("Earlier S3 delivery sample checked 8 encrypted files with no matching post-change events; remains OPEN. No repeat apply. Tracked source remains unchanged until reconciliation.")
    require(input("Type "+APPROVAL+" to approve exact changes and ongoing log charges: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt();fresh(folder,pj,show,now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-cloudwatch-apply-",dir=root))
    print("Private CloudTrail CloudWatch apply evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    (out/"approved-workload.tfvars.json").write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    (out/"candidate-cloudtrail.tf.json").write_bytes(candidate);(out/"candidate-log-encryption.tf").write_bytes(key_candidate)
    saved=out/"approved-cloudtrail-cloudwatch.tfplan";saved.write_bytes((folder/"cloudtrail-cloudwatch.tfplan").read_bytes())
    require(p.digest(saved.read_bytes())==pj["plan_sha256"],"Exact binary copy differs")
    reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "plan_evidence":folder.name,"plan_manifest_sha256":ctx["cw_plan_manifest_sha256"],"plan_sha256":pj["plan_sha256"],
        "candidate_sha256":p.digest(candidate),"candidate_key_sha256":p.digest(key_candidate),
        "apply_attempted":False,"apply_returned_zero":False,"apply_succeeded":False,"state_verified":False,
        "live_configuration_verified":False,"source_reconciled":False,"final_noop":False,
        "actual_cloudwatch_delivery_verified":False,"post_change_s3_delivery_verified":False,"formal_acceptance":False}
    def save():
        with (out/"results.json").open("w") as file:
            file.write(json.dumps(report,indent=2)+"\n");file.flush();os.fsync(file.fileno())
    def call(label,args,timeout=120,missing_role=False):
        if not report["apply_attempted"]:d.time_gate(now(),approved)
        x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        if missing_role:
            require(x.returncode!=0,"Exact role absence not proven");absence_role(x.stdout,x.stderr)
        else:require(x.returncode==0,label+" failed; preserve evidence, never repeat attempted apply")
        return x.stdout
    def aws(label,service,op,*args,missing=False):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in OPS,"Unexpected direct read")
        raw=call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60,missing_role=missing)
        return None if missing else json.loads(raw)
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    def trail(suffix):
        arn=actual0[q.TRAIL]["arn"]
        return (aws("trail-"+suffix,"cloudtrail","get-trail","--name",arn),
            aws("trail-status-"+suffix,"cloudtrail","get-trail-status","--name",arn),
            aws("trail-selectors-"+suffix,"cloudtrail","get-event-selectors","--trail-name",arn),
            aws("trail-key-"+suffix,"kms","get-key-policy","--key-id",actual0[m.KEY]["arn"],"--policy-name","default"))
    def log_key(label):
        return aws(label,"kms","get-key-policy","--key-id",actual0[q.KEY]["arn"],"--policy-name","default")
    def logs(label):
        return aws(label,"logs","describe-log-groups","--log-group-name-prefix",q.GROUP)
    save()
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-private-cloudtrail-cloudwatch-apply-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(candidate if name==q.FILE else key_candidate if name==q.KEYFILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw);(data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,q.FILE:p.digest(candidate),q.KEYFILE:p.digest(key_candidate)}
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
            require(decoded==show,"Exact saved binary re-decode differs");q.verify_plan(decoded,ctx["multi_final_show"],account)
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
            before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
            verify_trail(*trail("before"),ctx,actual0,enabled=False)
            r.f.v.verify_policy(log_key("logs-key-before")["Policy"],actual0[q.KEY]["policy"])
            absence_log(logs("log-absence"));aws("role-absence","iam","get-role","--role-name",q.ROLE,missing=True)
            candidate_guard();d.time_gate(now(),approved);fresh(folder,pj,decoded,now(),start=True)
            require((d.END-now()).total_seconds()>=600 and p.digest(saved.read_bytes())==pj["plan_sha256"],"Approval or saved plan checksum differs")
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            report["apply_attempted"]=True;save()
            print("Exact saved plan, active scoped trail, resource absence, protected state and cost consent verified. Applying once.",flush=True)
            result=terraform("apply",args,600);report["apply_returned_zero"]=True;save()
            require(b"Apply complete! Resources: 3 added, 2 changed, 0 destroyed." in result,"Apply summary differs; never retry")
            report["apply_succeeded"]=True;save()
            after=json.loads(terraform("state-after",["state","pull"]))
            canon=json.loads(terraform("canonical-after",["show","-json",str(out/"state-after.stdout")]))
            actual=verify_post(before,after,decoded,ctx["canonical"],canon,account)
            newhead=head("state-head-after");p.verify_head(newhead,newhead,ctx["key"])
            require(newhead["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            report["state_verified"]=True;save()
            verify_trail(*trail("after"),ctx,actual,enabled=True)
            r.f.v.verify_policy(log_key("logs-key-after")["Policy"],actual[q.KEY]["policy"])
            report["stored_bytes"]=verify_log(logs("log-after"),actual[q.LOG])
            verify_role(aws("role-after","iam","get-role","--role-name",q.ROLE),
                aws("policy-after","iam","get-role-policy","--role-name",q.ROLE,"--policy-name",q.POLICY),
                aws("role-policies","iam","list-role-policies","--role-name",q.ROLE),
                aws("attached-policies","iam","list-attached-role-policies","--role-name",q.ROLE),actual)
            candidate_guard();require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
            report.update(live_configuration_verified=True,managed=97,create_count=3,update_count=2,existing_noops=92)
            print("STAGE 7 CLOUDTRAIL CLOUDWATCH APPLY PASS: exact encrypted 365-day group and delivery role active; 97 identities, 92 unchanged.")
            print("Source reconciliation, final no-op, actual CloudWatch and post-change S3 delivery still pending. Do not run other Terraform commands.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        reason=str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno)
        print("STOP:",reason,"; preserve private evidence, never repeat an attempted apply.",file=sys.stderr);sys.exit(1)
