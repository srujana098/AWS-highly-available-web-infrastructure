"""Reconcile exact ACCEPT source, verify all 94 no-ops and sample natural delivered logs."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("accept_recovery",HERE/"stage7-accept-flow-apply-recovery.py")
rec=importlib.util.module_from_spec(spec);spec.loader.exec_module(rec)
a,g,e,c,d,r,p,require=rec.a,rec.g,rec.e,rec.c,rec.d,rec.r,rec.p,rec.require
RECOVERY="stage7-accept-flow-recovery-1vy1kp48"
RECOVERY_COMMIT="fb638a66ae3ead72f5e73dbf025e7e5d6a772cd1"
APPROVAL="VERIFY-PROJECT1-ACCEPT-FINAL"
MARKER="stage7-accept-flow-final-review-attempt.txt"
LABELS=("version","workspace","identity","state-head-before","state-old-version","state-current","canonical-current",
        "flows","log","role","policy","role-policies","attached-policies","key","state-head-after")
MAX_READS=6
PATTERN="[version, account_id, interface_id, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes, start, end, action = ACCEPT, log_status = OK]"

def completed_recovery(folder,root,repo,original_retention,original_key,now):
    ctx=rec.interrupted(root/rec.ORIGINAL,root,repo,original_retention,now,original_key_source=original_key)
    folder=p.m.scope.checked_folder(folder,root,"stage7-accept-flow-recovery-")
    marker=root/rec.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==RECOVERY and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==RECOVERY
        and set(mf)=={"terraform-cli.tfrc","results.json"}|{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact completed ACCEPT recovery evidence required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==RECOVERY_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("archived_apply_verified","state_verified","state_unchanged_verified","live_configuration_verified"))
        and all(j[k] is False for k in ("actual_log_delivery_verified","aws_mutations","apply_attempted","source_reconciled","final_noop","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"],j["managed"],j["create_count"],j["update_count"],j["existing_noops"])==(11,1,94,4,1,89)
        and j["interrupted_evidence"]==rec.ORIGINAL and j["interrupted_manifest_sha256"]==ctx["interrupted_manifest_sha256"]
        and j["plan_manifest_sha256"]==ctx["accept_plan_manifest_sha256"]
        and j["reviewed_empty_fields"]=={k:sorted(v) for k,v in rec.MIRRORS.items()}
        and j["accept_delivery_status"]=="SUCCESS" and j["stored_bytes"]==0
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n",
        "Completed recovery journal differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["interrupted_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Recovery chronology differs")
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-current")==ctx["applied_canonical"],"Recovered tools or exact state differs")
    p.verify_state_same(ctx["applied_state"],read("state-current"))
    head=read("state-head-before");p.verify_head(head,read("state-head-after"),ctx["key"])
    require(head["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
    p.verify_head(ctx["head"],read("state-old-version"),ctx["key"])
    actual=ctx["applied_actual"]
    require(a.verify_flows(read("flows"),actual)==j["accept_delivery_status"]
        and a.verify_log(read("log"),actual[g.LOG])==j["stored_bytes"],"Recovered flow and log evidence differs")
    a.verify_role(read("role"),read("policy"),read("role-policies"),read("attached-policies"),actual)
    a.live_key(read("key"),actual[g.KEY])
    return {**ctx,"recovery_folder":folder,"recovery_manifest":mf,
        "recovery_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),"recovery_journal":j,
        "state":ctx["applied_state"],"canonical":ctx["applied_canonical"],"head":head,
        "hashes":{**ctx["hashes"],g.FILE:p.digest(g.CANDIDATE),g.KEYFILE:p.digest(ctx["key_candidate"])}}

def equivalent(address,actual,fresh,known,all_actual):
    if actual==fresh:return True
    if address not in g.NEW and fresh==known:return True
    if set(actual)!=set(fresh):return False
    for field,v in actual.items():
        w=fresh[field]
        if v==w:continue
        if field in rec.MIRRORS.get(address,set()) and (v,w) in ((None,""),("",None)):continue
        if field in ("assume_role_policy","policy") and address in (g.KEY,g.IAM,g.INLINE):
            try:r.f.v.verify_policy(v,w)
            except (ValueError,TypeError):return False
            continue
        if address==g.IAM and field=="inline_policy":
            def mirror_ok(x):
                if not x:return x in (None,[])
                if not isinstance(x,list) or len(x)!=1 or x[0].get("name")!=g.POLICY:return False
                try:r.f.v.verify_policy(x[0]["policy"],all_actual[g.INLINE]["policy"])
                except (ValueError,KeyError,TypeError):return False
                return True
            if mirror_ok(v) and mirror_ok(w):continue
        return False
    return True

def verify_noop(show,ctx):
    require(show.get("complete") is True and show.get("errored") is False
        and not show.get("deferred_changes") and not show.get("action_invocations")
        and not any(z.get("previous_address") or z.get("deposed") for z in show["resource_changes"])
        and show["variables"]==ctx["accept_show"]["variables"]
        and show.get("output_changes",{})==ctx["accept_show"].get("output_changes",{}),"Final plan scope differs")
    actual=g.values(ctx["canonical"]["values"],94);rows=g.rows(show,94);approved=g.rows(ctx["accept_show"],94)
    prior=g.values(show["prior_state"]["values"],94);planned=g.values(show["planned_values"],94)
    require(set(actual)==set(rows)==set(approved)==set(prior)==set(planned),"Final 94-resource inventory differs")
    require(e.keyed([x for x in show["resource_changes"] if x["mode"]!="managed"])
        ==e.keyed([x for x in ctx["accept_show"]["resource_changes"] if x["mode"]!="managed"]),
        "Nonmanaged changes differ")
    mirrors={}
    for address,item in rows.items():
        chg=item["change"];before=chg["before"];old=actual[address]
        require(chg["actions"]==["no-op"] and before==chg["after"]==prior[address]==planned[address]
            and not chg.get("replace_paths") and not chg.get("importing") and not r.f.cp.unknown(chg.get("after_unknown"))
            and equivalent(address,old,before,approved[address]["change"]["after"],actual),"Unexpected final change or refresh value: "+address)
        if old!=before:mirrors[address]=(old,before)
    drift=e.keyed(show.get("resource_drift",[]))
    require(set(drift)<=set(mirrors),"Unexpected refresh drift")
    for address,z in drift.items():
        before,after=mirrors[address];chg=z["change"]
        require(chg["actions"]==["update"] and chg["before"]==before and chg["after"]==after,"Unexpected refresh difference")
    return sorted(mirrors)

def summarize_delivery(response,account,start_ms,end_ms):
    events=response["events"]
    require(isinstance(events,list) and len(events)<=10,"Bounded delivery sample differs")
    matches=set()
    for event in events:
        ts=event.get("timestamp");ingested=event.get("ingestionTime");eid=event.get("eventId")
        require(type(ts) is int and type(ingested) is int and start_ms<=ts<=end_ms
            and ingested>=ts and isinstance(eid,str) and bool(eid),"Log event timestamp or identity differs")
        parts=event["message"].split()
        if (len(parts)==14 and parts[0]=="2" and parts[1]==account and re.fullmatch(r"eni-[0-9a-f]+",parts[2])
                and parts[12:]==["ACCEPT","OK"] and parts[10].isdigit() and parts[11].isdigit()
                and int(parts[10])<=int(parts[11]) and int(parts[11])*1000>=start_ms
                and int(parts[11])*1000<=end_ms+600000):
            matches.add(eid)
    return {"sampled_events":len(events),"matching_unique_accept_events":len(matches),
        "additional_page_available":bool(response.get("nextToken") or response.get("NextToken")),
        "actual_log_delivery_verified":bool(matches)}

def main():
    require(len(sys.argv)==2,"Pass exact completed ACCEPT recovery evidence folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    d.time_gate(now());c.verify_source(repo,retention_reconciled=True,accept_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source check failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip()
    original_retention=git("show",g.a.PLAN_COMMIT+":automation/terraform/workload/"+e.FILE)
    original_key=git("show",a.PLAN_COMMIT+":automation/terraform/workload/"+g.KEYFILE)
    ctx=completed_recovery(Path(sys.argv[1]),root,repo,original_retention,original_key,now())
    require((tf/g.FILE).read_bytes()==g.CANDIDATE and (tf/g.KEYFILE).read_bytes()==ctx["key_candidate"],"Exact applied source differs")
    account=ctx["owner"]["Account"];actual=ctx["applied_actual"];hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix()
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["plan_journal"]["backend_sha256"],"Backend checksum differs")
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-accept-flow-final-review-*")),
            "Prior or uncertain final review; preserve evidence")
    def guard():
        c.verify_source(repo,retention_reconciled=True,accept_reconciled=True)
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
            and p.m.native.complete_manifest(ctx["recovery_folder"])==ctx["recovery_manifest"]
            and p.digest((ctx["recovery_folder"]/"checksums.txt").read_bytes())==ctx["recovery_manifest_sha256"]
            and p.m.native.complete_manifest(ctx["interrupted_folder"])==ctx["interrupted_manifest"]
            and p.m.native.complete_manifest(ctx["plan_folder"])==ctx["plan_manifest"],"Source/provider/backend or evidence differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("STAGE 7 ACCEPT SOURCE RECONCILIATION PASS: exact applied 94-resource candidate matches Git.")
    print("Read only: 6 direct reads, 2 state pulls, pinned provider preview and temporary lock.")
    print("Verify both flow configurations; sample up to 10 existing natural ACCEPT log events from exact encrypted group.")
    print("Raw log contents/IPs are not stored or printed. No forced traffic, apply, deployment or Project 2.")
    print("Same INR 4000 estimate, not a cap; no new allowance.")
    require(input("Type "+APPROVAL+" to approve final preview and bounded log sample: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-accept-flow-final-review-",dir=root))
    print("Private ACCEPT final review evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    vf=out/"approved-workload.tfvars.json";vf.write_text(json.dumps(ctx["inputs"],indent=2)+"\n")
    saved=out/"accept-noop.tfplan";reads=pulls=0
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "recovery_evidence":ctx["recovery_folder"].name,"recovery_manifest_sha256":ctx["recovery_manifest_sha256"],
        "source_flow_sha256":p.digest(g.CANDIDATE),"source_key_sha256":p.digest(ctx["key_candidate"]),
        "source_reconciled":True,"live_configuration_verified":False,"final_noop":False,"state_unchanged_verified":False,
        "actual_log_delivery_verified":False,"aws_mutations":False,"apply_attempted":False,"formal_acceptance":False}
    def call(label,args,timeout=120):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" failed or unexpected changes; no apply")
        return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in a.OPS,"Unexpected metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    args=["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
          "-parallelism=4","-var-file="+str(vf),"-out="+str(saved)]
    def terraform(label,argv,timeout=120):
        nonlocal pulls
        require(argv in (["version","-json"],["workspace","show"],["validate","-json"],["state","pull"],
            ["show","-json",str(ctx["recovery_folder"]/"state-current.stdout")],["show","-json",str(saved)],args),
            "Unexpected Terraform operation")
        if argv==["state","pull"]:pulls+=1;require(pulls<=2,"Too many state pulls")
        return call(label,["terraform","-chdir="+str(tf),*argv],timeout)
    def sample():
        # Never save raw traffic events or AWS error text; output only bounded counts.
        nonlocal reads
        d.time_gate(now(),approved);reads+=1;require(reads<=MAX_READS,"Unexpected sample read")
        start=int(r.ep.utc(ctx["interrupted_journal"]["approved_at_utc"]).timestamp()*1000)
        end=int(now().timestamp()*1000)
        try:
            x=subprocess.run(["aws","logs","filter-log-events","--log-group-name",g.GROUP,"--start-time",str(start),
                "--end-time",str(end),"--limit","10","--filter-pattern",PATTERN,"--region",p.REGION,
                "--output","json","--no-cli-pager","--no-paginate","--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],
                cwd=repo,env=env,capture_output=True,timeout=60)
            if x.returncode:return {"actual_log_delivery_verified":False,"read_error":"SCOPED_LOG_READ_FAILED"}
            return summarize_delivery(json.loads(x.stdout),account,start,end)
        except (ValueError,KeyError,TypeError,IndexError,subprocess.TimeoutExpired):
            return {"actual_log_delivery_verified":False,"read_error":"SAMPLE_INCOMPLETE_OR_UNEXPECTED"}
    try:
        version=json.loads(terraform("version",["version","-json"]))
        require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
            and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools or workspace differs")
        valid=json.loads(terraform("validate",["validate","-json"]))
        require(valid.get("valid") is True and valid.get("error_count")==valid.get("warning_count")==0,"Reconciled source validation failed")
        require(json.loads(terraform("canonical-enabled",["show","-json",str(ctx["recovery_folder"]/"state-current.stdout")]))==ctx["canonical"],
                "Recovered state re-decode differs")
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
        identity=aws("identity","sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
        p.verify_head(ctx["head"],head("state-head-before"),ctx["key"])
        before=json.loads(terraform("state-before",["state","pull"]));p.verify_state_same(ctx["state"],before)
        status=a.verify_flows(aws("flows","ec2","describe-flow-logs","--filter","Name=resource-id,Values="+actual["aws_flow_log.app"]["vpc_id"]),actual)
        require(status=="SUCCESS","Current ACCEPT flow delivery status differs")
        report["accept_delivery_status"]=status
        report["stored_bytes"]=a.verify_log(aws("log","logs","describe-log-groups","--log-group-name-prefix",g.GROUP),actual[g.LOG])
        report["live_configuration_verified"]=True
        guard();require((d.END-now()).total_seconds()>=600,"Less than ten minutes remain")
        terraform("plan",args,420)
        show=json.loads(terraform("show",["show","-json",str(saved)]))
        report["reviewed_metadata_mirrors"]=verify_noop(show,ctx)
        # Separate delivery proof is optional here; a missing natural sample does not
        # invalidate a verified no-op. Keep that control open.
        report["delivery_sample"]=sample();report["actual_log_delivery_verified"]=report["delivery_sample"]["actual_log_delivery_verified"]
        p.verify_state_same(before,json.loads(terraform("state-after",["state","pull"])))
        p.verify_head(ctx["head"],head("state-head-after"),ctx["key"])
        guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),"Unexpected read count")
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=94,plan_sha256=p.digest(saved.read_bytes()),
            backend_sha256=p.digest(backend_raw),tracked_source_hashes=hashes)
        print("STAGE 7 ACCEPT FLOW FINAL NO-OP PASS: Git matches AWS; all 94 managed no-ops; both flow configurations successful.")
        print("Natural ACCEPT log content delivery:", "PASS" if report["actual_log_delivery_verified"] else "PENDING",
              "; sanitized sample:",json.dumps(report["delivery_sample"],sort_keys=True))
        print("Protected state unchanged; no AWS mutations. Remaining Stage 7 controls stay open.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; no apply; preserve private evidence.",file=sys.stderr);sys.exit(1)
