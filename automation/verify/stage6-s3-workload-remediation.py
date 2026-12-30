"""Reconfigure the exact same backend with KMS and apply one S3 logging resource.
No state copy/push, delete, workload deployment, or changes outside Project 1.
"""
from datetime import datetime, timezone
from decimal import Decimal
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

spec=importlib.util.spec_from_file_location("recover",Path(__file__).with_name("stage6-s3-bootstrap-recover.py"))
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
b=r.b;m=b.m;require=b.require
ADD="aws_s3_bucket_logging.access_logs"
BUCKET="aws_s3_bucket.access_logs"
VAR="project1_s3_audit_bucket_name"
BASE="bc4b225b50cf3b967799d0fd5d3f5931f53a3bb7"
SOURCE="automation/terraform/workload/project1-s3-access-logging.tf"
BLOB="85b92d4850d337038b8bfdb65ae50fd235189342"

WORKLOAD_CEILING=Decimal("2000")
WORKLOAD_RESERVE=Decimal("50")

def workload_budget_guard(raw):
    require(re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,2})?",raw.strip()) is not None,
            "Current conservative INR cost unknown; do not authorize new spend")
    value=Decimal(raw.strip())
    require(0<=value<=WORKLOAD_CEILING-WORKLOAD_RESERVE,
            "Less than INR 50 estimated headroom; stop before paid resources")
    return value

def managed(plan):
    rows=[x for x in plan["resource_changes"] if x["mode"]=="managed"]
    out={x["address"]:x["change"] for x in rows}
    require(len(rows)==len(out),"Duplicate managed plan address")
    return out

def verify_logging(v,alb,sink):
    fmt=v.get("target_object_key_format")
    require(v["bucket"]==alb and v["target_bucket"]==sink and v["target_prefix"]=="alb-logs/"
            and not v.get("target_grant") and (not fmt or (isinstance(fmt,list) and len(fmt)==1
            and fmt[0].get("simple_prefix")==[{}] and not fmt[0].get("partitioned_prefix"))),
            "Logging destination, grants or prefix layout differs")

def verify_plan(plan, baseline, alb, sink):
    require(plan.get("applyable") is True and plan.get("complete") is True and not plan.get("errored")
            and not plan.get("deferred_changes") and not plan.get("resource_drift"),"Plan drift or incomplete changes")
    require(plan["variables"]=={**baseline["variables"],VAR:{"value":sink}},"Unexpected plan variables")
    old,new=managed(baseline),managed(plan)
    require(len(old)==63 and set(new)==set(old)|{ADD},"Unexpected workload resource inventory")
    for addr,c in old.items():
        n=new[addr]
        require(c["actions"]==["no-op"] and n["actions"]==["no-op"] and n["before"]==n["after"]
                and not n.get("replace_paths") and not n.get("importing")
                and all(n["before"].get(k)==c["after"][k] for k in ("id","arn") if k in c["after"]),
                "Existing workload change or identity differs")
    n=new[ADD]
    require(n["actions"]==["create"] and n["before"] is None and not n.get("importing") and not n.get("replace_paths"),"Unexpected logging action")
    verify_logging(n["after"],alb,sink)
    require(all(x["change"]["actions"] in (["no-op"],["read"]) for x in plan["resource_changes"] if x["mode"]!="managed")
            and all(x["actions"]==["no-op"] for x in plan.get("output_changes",{}).values()),"Unexpected non-managed or output changes")

def mirror_only(drift,alb,sink):
    if not drift: return False
    require(len(drift)==1 and drift[0]["address"]==BUCKET,"Unexpected post-apply drift")
    c=drift[0]["change"];before,after=c["before"],c["after"]
    require(c["actions"]==["update"] and before.get("bucket")==after.get("bucket")==alb
            and {k for k in before.keys()|after.keys() if before.get(k)!=after.get(k)}=={"logging"}
            and not before.get("logging"),"Unexpected legacy bucket mirror drift")
    log=after["logging"]
    require(isinstance(log,list) and len(log)==1 and log[0].get("target_bucket")==sink
            and log[0].get("target_prefix")=="alb-logs/" and not log[0].get("target_grant"),"Legacy logging mirror differs")
    return True

def verify_final(plan, saved,alb,sink):
    require(plan.get("complete") is True and not plan.get("errored") and not plan.get("deferred_changes")
            and plan["variables"]==saved["variables"],"Final plan incomplete or inputs differ")
    mirror=mirror_only(plan.get("resource_drift"),alb,sink)
    a,c=managed(saved),managed(plan)
    require(len(c)==64 and set(a)==set(c),"Final inventory differs")
    for addr,n in c.items():
        require(n["actions"]==["no-op"] and n["before"]==n["after"] and not n.get("replace_paths") and not n.get("importing"),
                "Final plan has a managed change")
        if addr==ADD:verify_logging(n["after"],alb,sink)
        else:
            prior=a[addr]["after"]
            if addr==BUCKET and n["after"]!=prior:
                # The provider may persist the legacy logging mirror at apply or
                # discover it at refresh. Accept only this exact metadata delta.
                mirror_only([{"address":BUCKET,"change":{"actions":["update"],"before":prior,"after":n["after"]}}],alb,sink)
                mirror=True
                prior={**prior,"logging":n["after"].get("logging")}
            require(n["after"]==prior,"Existing workload value differs in final plan")
    require(all(x["change"]["actions"] in (["no-op"],["read"]) for x in plan["resource_changes"] if x["mode"]!="managed")
            and all(x["actions"]==["no-op"] for x in plan.get("output_changes",{}).values()),"Unexpected final data or outputs")
    return mirror

def state_rows(state):
    result={}
    for row in state["resources"]:
        if row["mode"]!="managed":continue
        require(not row.get("module"),"Unexpected nested workload state")
        for i in row["instances"]:
            require(not i.get("deposed") and not i.get("status"),"Tainted/deposed state instance")
            idx=i.get("index_key")
            require(idx is None or type(idx) in (int,str),"Unexpected instance index")
            addr=row["type"]+"."+row["name"]+("["+json.dumps(idx,ensure_ascii=False)+"]" if idx is not None else "")
            require(addr not in result,"Duplicate state address")
            result[addr]=i["attributes"]
    return result

def verify_state(before,after,baseline,alb,sink):
    require(before["lineage"]==after["lineage"] and after["serial"]>before["serial"],"State lineage or serial differs")
    old,new=state_rows(before),state_rows(after)
    require(len(old)==63 and set(old)==set(managed(baseline)) and set(new)==set(old)|{ADD},"State resource inventory differs")
    for addr,v in old.items():
        require(all(new[addr].get(k)==v[k] for k in ("id","arn") if k in v),"Existing state resource identity differs")
    verify_logging(new[ADD],alb,sink)

def backend_guard(old,new,bucket,key):
    m.scope.backend_identity(old,bucket);m.scope.backend_identity(new,bucket)
    a,c=old["backend"]["config"],new["backend"]["config"]
    require(not a.get("kms_key_id") and not a.get("sse_customer_key") and c.get("kms_key_id")==key
            and {k:v for k,v in a.items() if k!="kms_key_id"}=={k:v for k,v in c.items() if k!="kms_key_id"},
            "Backend change is not exactly the dedicated key")

def permitted_interrupted_backend(old,interrupted,bucket,key,account):
    """Recognize only the precisely observed missing account guard; never accept it for planning."""
    m.scope.backend_identity(old,bucket);m.scope.backend_identity(interrupted,bucket)
    a,c=old["backend"]["config"],interrupted["backend"]["config"]
    require(a.get("allowed_account_ids")==[account] and not a.get("kms_key_id") and not a.get("sse_customer_key")
            and c=={**a,"allowed_account_ids":None,"kms_key_id":key},
            "Interrupted backend differs beyond exact omitted account guard")

def private_backend_config(bucket,key,account):
    require(re.fullmatch(r"[0-9]{12}",account) is not None,"Unexpected account input")
    return ("bucket = "+json.dumps(bucket)+"\nallowed_account_ids = "+json.dumps([account])+
            "\nkms_key_id = "+json.dumps(key)+"\n")

def restored_backend_status(original,interrupted,current,bucket,key,account):
    permitted_interrupted_backend(json.loads(original),json.loads(interrupted),bucket,key,account)
    if current==interrupted:return False
    backend_guard(json.loads(original),json.loads(current),bucket,key)
    require(json.loads(current)["backend"]["config"]["allowed_account_ids"]==[account],
            "Current backend account guard differs")
    return True

def restore_terraform_allowed(args):
    return args==["version","-json"] or args==["workspace","show"] or args==["state","pull"] or (
        args[:5]==["init","-reconfigure","-input=false","-no-color","-get=false"]
        and len(args)==7 and args[5]=="-lockfile=readonly" and args[6].startswith("-backend-config="))

def interrupted_evidence(folder, private, recovery, rr, current, bucket, key, account):
    folder=m.scope.checked_folder(folder,private,"stage6-s3-workload-remediation-")
    hashes=m.native.complete_manifest(folder)
    j=json.loads((folder/"results.json").read_text())
    require(j.get("source_recovery")==recovery.name and j.get("source_recovery_manifest_sha256")==m.sha((recovery/"checksums.txt").read_bytes())
            and j.get("backend_reconfigure_attempted") is True and
            all(j.get(k) is False for k in ("backend_reconfigured","apply_attempted","apply_succeeded",
                  "state_kms_verified","old_state_version_preserved","live_logging_verified","final_noop","unchanged_workload","formal_acceptance"))
            and "backend-before.json" in hashes and "backend-after.json" in hashes and "init.stdout" in hashes
            and "state-before.stdout" in hashes and "plan.stdout" not in hashes and "apply.stdout" not in hashes,
            "Not the exact pre-plan interrupted attempt")
    a=(folder/"backend-before.json").read_bytes()
    require(m.sha(a)==rr["workload_backend_sha256"],"Original backend input differs")
    bad=(folder/"backend-after.json").read_bytes()
    restored=restored_backend_status(a,bad,current,bucket,key,account)
    return a,json.loads((folder/"state-before.stdout").read_text()),folder,hashes,restored

def head_migration(old,new,key):
    require(old["ServerSideEncryption"]=="AES256" and old.get("VersionId") not in (None,"","null")
            and new.get("VersionId") not in (None,"","null",old["VersionId"])
            and new.get("ServerSideEncryption")=="aws:kms" and new.get("SSEKMSKeyId")==key,
            "Latest state object not verified under exact KMS key")

def main():
    restore_only=len(sys.argv)>1 and sys.argv[-1]=="--restore-backend-only"
    if restore_only:sys.argv.pop()
    require(len(sys.argv) in (11,12) and (not restore_only or len(sys.argv)==12),
            "Expected ten evidence directories, optionally exact interrupted workload attempt; restore-only requires that attempt")
    private=Path.home()/".local/share/project1-security"
    s=m.native.preflight(sys.argv[1:5],private)
    project,rep,scan=m.draft.load_evidence(s,Path(sys.argv[5]),private)
    selected=m.draft.classify(s,project,rep)
    ds=m.ready.check_saved_draft(Path(sys.argv[6]),private,selected,scan)
    m.readiness_report(Path(sys.argv[7]),private,ds)
    drift=m.scope.checked_folder(Path(sys.argv[3]),private,"final-drift-")
    original=m.scope.digest_entry(drift,"bootstrap-before.tfstate","state-checksums.txt")
    raw,inp,key,kj,old_plan=b.key_evidence(Path(sys.argv[8]),private,original,selected)
    account,bucket,alb=selected["account"],selected["state"],selected["logs"]
    sink=b.sink_name(bucket);owner=inp[m.VAR]
    bootstrap=m.scope.checked_folder(Path(sys.argv[9]),private,"stage6-s3-bootstrap-remediation-")
    recovery=m.scope.checked_folder(Path(sys.argv[10]),private,"stage6-s3-bootstrap-recovery-")
    bh,bj=r.completed_apply(bootstrap);rh=m.native.complete_manifest(recovery)
    rr=json.loads((recovery/"results.json").read_text())
    require(rr.get("source_folder")==bootstrap.name and rr.get("source_manifest_sha256")==m.sha((bootstrap/"checksums.txt").read_bytes())
            and all(rr.get(k) is True for k in ("apply_verified","live_verified"))
            and all(rr.get(k) is False for k in ("actual_state_object_migrated","formal_acceptance","aws_mutations"))
            and rr.get("aws_reads")==3,"Recovery result not verified")
    require((bootstrap/"bootstrap-before.tfstate").read_bytes()==raw and bj["key_evidence_folder"]==Path(sys.argv[8]).name,"Original bootstrap pre-state differs")
    inp.update(project1_alb_log_bucket_name=alb,project1_s3_audit_retention_days=b.DAYS)
    b.verify_plan(r.archived(bootstrap,"show"),b.state_rows(json.loads(raw)),inp,key,sink)
    newraw=(bootstrap/"bootstrap-after.tfstate").read_bytes()
    require(rr["bootstrap_state_sha256"]==m.sha(newraw),"Bootstrap state checksum differs")
    vals=b.state_rows(json.loads(newraw));b.expected_controls(vals,account,bucket,alb,sink,key)
    oldhead=r.verify_archived_live(bootstrap,account,bucket,alb,sink,key,owner)
    r.compare_head(oldhead,r.archived(recovery,"state-head-after"))
    require(not b.decode_aws_json((recovery/"sink-logging.stdout").read_bytes(),"s3api","get-bucket-logging").get("LoggingEnabled"),"Sink self-logging differs")
    repo=Path(__file__).resolve().parents[2];boot=repo/"automation/terraform/bootstrap";tf=repo/"automation/terraform/workload"
    bs=boot/"terraform.tfstate";backend=tf/".terraform/terraform.tfstate"
    require(all(x.is_file() and not x.is_symlink() for x in (bs,backend)) and bs.read_bytes()==newraw,"Local bootstrap state differs")
    start_backend_raw=backend.read_bytes()
    resume=None;pre_saved=None;restored=False
    if len(sys.argv)==12:
        backend_raw,pre_saved,resume,resume_hashes,restored=interrupted_evidence(Path(sys.argv[11]),private,recovery,rr,start_backend_raw,bucket,key,account)
        r.compare_head(oldhead,r.archived(resume,"state-head-before"))
        i=r.archived(resume,"identity")
        require(i["Account"]==account and i["Arn"]==owner,"Interrupted identity differs")
        print("Exact pre-plan interruption recognized; no apply. Backend metadata:", "account guard already restored" if restored else "account guard requires repair")
    else:
        backend_raw=start_backend_raw
    require(m.sha(backend_raw)==rr["workload_backend_sha256"]==json.loads((old_plan/"results.json").read_text())["workload_backend_sha256"],"Original workload backend changed")
    old_backend=json.loads(backend_raw);m.scope.backend_identity(old_backend,bucket)
    require(not old_backend["backend"]["config"].get("kms_key_id") and
            old_backend["backend"]["config"].get("allowed_account_ids")==[account],"Original backend account guard differs")
    b.source_guard(boot);b.local_backend_guard(boot)
    tagapply=m.scope.checked_folder(Path(sys.argv[2]),private,"stage6-ecs-cost-tag-apply-")
    baseline=json.loads((tagapply/"final-show.stdout").read_text())
    require(len(m.native.plan_values(baseline))==63,"Original workload baseline differs")
    variables={k:v["value"] for k,v in baseline["variables"].items()};variables[VAR]=sink
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","AWS_ENDPOINT_URL","CHECKPOINT_"))}
    env.update(AWS_REGION=m.REGION,AWS_DEFAULT_REGION=m.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",AWS_CLI_AUTO_PROMPT="off",
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        q=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(q.returncode==0,"Git command failed");return q.stdout.decode().strip()
    def source():
        require(git("branch","--show-current")=="feature/terraform-docker-automation" and not git("status","--porcelain"),"Expected clean project feature branch")
        require(git("diff","--name-only",BASE,"HEAD","--","automation/terraform/workload")==SOURCE,"Unexpected workload source changes")
        require(m.blob_sha((repo/SOURCE).read_bytes())==BLOB,"Logging source differs")
        rel=tf.relative_to(repo).as_posix()
        tracked={Path(x).name for x in git("ls-files","--",rel+"/").splitlines() if str(Path(x).parent)==rel and (x.endswith((".tf",".tf.json")) or x.endswith(".terraform.lock.hcl"))}
        actual={p.name for p in tf.iterdir() if p.name.endswith((".tf",".tf.json")) or p.name==".terraform.lock.hcl"}
        require(tracked==actual and all((tf/n).is_file() and not (tf/n).is_symlink() for n in actual),"Unexpected local workload override")
    source()
    if restore_only:
        print("Restore ONLY the original exact account restriction while retaining the approved KMS key. Same backend, no state migration, no plan or apply.")
        print("Three exact AWS metadata reads plus Terraform init/state read; possible metered requests, no infrastructure creation or deployment.")
        require(input("Type RESTORE-PROJECT1-BACKEND to approve: ").strip()=="RESTORE-PROJECT1-BACKEND","Owner declined backend restoration")
    else:
        age=(datetime.now(timezone.utc)-datetime.fromisoformat(kj["observed_at_utc"])).total_seconds()/3600
        require(age>=0,"Cost evidence clock differs")
        gross=Decimal(kj["owner_estimate_inr"])+Decimal(str(age))*Decimal("15")
        if age>4 or gross>WORKLOAD_CEILING-WORKLOAD_RESERVE:
            print("Total approved Project 1 budget is INR 2,000. This is NOT the value to enter below.")
            print("Enter estimated money ALREADY SPENT on Project 1 (before credits, including tax, untagged and delayed usage).")
            print("If you cannot verify the estimate, enter UNKNOWN. At least INR 50 estimated headroom is required.")
            gross=workload_budget_guard(input("Project 1 cost already incurred (INR, NOT budget, or UNKNOWN): "))
        require(gross<=WORKLOAD_CEILING-WORKLOAD_RESERVE,"Estimated remaining budget reserve inadequate")
        print("Recovered bootstrap checksums and 63-resource workload baseline verified. Estimate with elapsed allowance:",format(gross,".2f"),"INR (not a hard cap).")
        print("Reconfigure SAME state bucket/key/region/default workspace and S3 lockfile, adding ONLY the exact new KMS key. No copy or state push.")
        print("One logging configuration create only, 63 no-ops, zero deletes/replacements. Terraform reads/locks, up to 16 exact metadata/health reads and two HTTPS checks; no Project 2 or deployment.")
        require(input("Type PLAN-PROJECT1-WORKLOAD-S3 to approve: ").strip()=="PLAN-PROJECT1-WORKLOAD-S3","Owner declined plan")
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage6-s3-backend-restoration-" if restore_only else "stage6-s3-workload-remediation-",dir=private))
    print("Private evidence directory:",out,flush=True)
    (out/"backend-before.json").write_bytes(backend_raw)
    if resume:(out/"backend-recovery-start.json").write_bytes(start_backend_raw)
    cfg=out/"project1-kms-backend.hcl"
    cfg.write_text(private_backend_config(bucket,key,account))
    varfile=out/"approved-workload.tfvars.json";varfile.write_text(json.dumps(variables,indent=2)+"\n")
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    j={"source_recovery":recovery.name,"source_recovery_manifest_sha256":m.sha((recovery/"checksums.txt").read_bytes()),
       "backend_reconfigure_attempted":False,"backend_reconfigured":False,"apply_attempted":False,"apply_succeeded":False,
       "state_kms_verified":False,"old_state_version_preserved":False,"live_logging_verified":False,"final_noop":False,
       "unchanged_workload":False,"formal_acceptance":False,"restore_only":restore_only,"remote_state_unchanged":False}
    if not restore_only:
        j.update(owner_ceiling_inr=str(WORKLOAD_CEILING),owner_estimate_inr=str(gross),near_term_reserve_inr=str(WORKLOAD_RESERVE))
    if resume:
        j.update(interrupted_attempt=resume.name,interrupted_manifest_sha256=m.sha((resume/"checksums.txt").read_bytes()))
    calls=0
    def save(): (out/"results.json").write_text(json.dumps(j,indent=2)+"\n")
    def call(label,args,codes=(0,),timeout=120):
        q=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(q.stdout);(out/(label+".stderr")).write_bytes(q.stderr)
        require(q.returncode in codes,label+" failed; keep evidence private");return q.stdout
    def terraform(label,args,codes=(0,),timeout=120):
        require(not restore_only or restore_terraform_allowed(args),"Restore-only cannot plan, apply or mutate state")
        return call(label,["terraform","-chdir="+str(tf),*args],codes,timeout)
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1;require(calls<=(3 if restore_only else 16),"Unexpected AWS call count")
        require(not restore_only or (service,op) in (("sts","get-caller-identity"),("s3api","head-object")),
                "Restore-only AWS request is outside scope")
        return b.decode_aws_json(call(label,["aws",service,op,*args,"--region",m.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--cli-connect-timeout","10","--cli-read-timeout","20"],timeout=60),service,op)
    def read(service,op,*args):return aws("health-"+str(calls+1),service,op,*args)
    def head(label,*args):return aws(label,"s3api","head-object","--bucket",bucket,"--key",m.ready.STATE_PATH,"--expected-bucket-owner",account,*args)
    def https(label):
        require(call(label,["curl","--silent","--show-error","--fail","--max-time","15","--proto","=https","--output",os.devnull,
                            "--write-out","%{http_code}","https://cloudproject.projectstackhub.com/"]).strip()==b"200","HTTPS check failed")
    save()
    try:
        i=aws("identity","sts","get-caller-identity")
        require(i["Account"]==account and i["Arn"]==owner,"Current identity differs")
        h=head("state-head-before");r.compare_head(oldhead,h)
        if not restore_only:
            l=aws("alb-logging-before","s3api","get-bucket-logging","--bucket",alb,"--expected-bucket-owner",account)
            require(not l.get("LoggingEnabled"),"ALB access bucket already logs; review state")
            ev=aws("state-default-encryption","s3api","get-bucket-encryption","--bucket",bucket,"--expected-bucket-owner",account)["ServerSideEncryptionConfiguration"]["Rules"]
            require(len(ev)==1 and ev[0]["ApplyServerSideEncryptionByDefault"]=={"SSEAlgorithm":"aws:kms","KMSMasterKeyID":key},"Current state default encryption differs")
        version=json.loads(terraform("version",["version","-json"]))
        require(re.fullmatch(r"1\.17\.(?:[2-9]|[1-9][0-9]+)",version["terraform_version"]) and version["provider_selections"]["registry.terraform.io/hashicorp/aws"]=="6.75.0","Pinned Terraform/provider differs")
        require(terraform("workspace-before",["workspace","show"]).strip()==b"default","Unexpected workspace")
        # Reading a state file is sensitive; save private, never print contents.
        if resume:
            pre=pre_saved
            (out/"state-before.stdout").write_bytes((resume/"state-before.stdout").read_bytes())
        else:
            pre=json.loads(terraform("state-before",["state","pull"]))
        require(len(state_rows(pre))==63 and set(state_rows(pre))==set(managed(baseline)),"Current workload state scope differs")
        if not restore_only:
            expected=managed(baseline)[m.native.gate.ADDRESS]["after"]
            before=m.native.apply.snapshot(read,account,s["cluster"],s["service"],s["tg"],expected,s["approved"],"SERVICE",True)
            https("https-before")
        source();require(backend.read_bytes()==start_backend_raw,"Current backend changed")
        if resume:require(m.native.complete_manifest(resume)==resume_hashes,"Interrupted evidence changed")
        if not restored:
            j["backend_reconfigure_attempted"]=True;save()
            terraform("init",["init","-reconfigure","-input=false","-no-color","-get=false","-lockfile=readonly","-backend-config="+str(cfg)],timeout=240)
        else:
            print("Exact corrected backend already configured; skipping repeated init.")
        new_backend_raw=backend.read_bytes();(out/"backend-after.json").write_bytes(new_backend_raw)
        backend_guard(old_backend,json.loads(new_backend_raw),bucket,key)
        require(json.loads(new_backend_raw)["backend"]["config"]["allowed_account_ids"]==[account],"Backend account guard not restored")
        require(terraform("workspace-after",["workspace","show"]).strip()==b"default","Workspace changed")
        require(json.loads(terraform("state-after-init",["state","pull"]))==pre,"State content changed during backend reconfiguration")
        j["backend_reconfigured"]=True;save()
        if restore_only:
            r.compare_head(h,head("state-head-after"))
            require(bs.read_bytes()==newraw and backend.read_bytes()==new_backend_raw,"Bootstrap or backend changed")
            source()
            j["remote_state_unchanged"]=True;save()
            print("BACKEND ACCOUNT GUARD RESTORED AND VERIFIED. Same current remote state version and contents; no plan/apply or infrastructure changes.")
            print("Keep private project1-kms-backend.hcl for future init. Workload state object encryption and ALB source logging remain pending budget approval.")
            return
        v=json.loads(terraform("validate",["validate","-json"]))
        require(v["valid"] is True and v["error_count"]==v["warning_count"]==0,"Terraform validation differs")
        saved=out/"workload-logging.tfplan"
        terraform("plan",["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode","-var-file="+str(varfile),"-out="+str(saved)],(2,),360)
        plan=json.loads(terraform("show",["show","-json",str(saved)]));verify_plan(plan,baseline,alb,sink)
        digest=m.sha(saved.read_bytes())
        require(json.loads(terraform("state-preapply",["state","pull"]))==pre and bs.read_bytes()==newraw and backend.read_bytes()==new_backend_raw,"State or backend changed while planning")
        print("PLAN PASS: one S3 access logging create, 63 no-ops, zero drift/deletes/replacements. Same state, exact account guard and KMS backend verified.",flush=True)
        require(input("Type APPLY-PROJECT1-WORKLOAD-S3 to approve: ").strip()=="APPLY-PROJECT1-WORKLOAD-S3","Owner declined apply")
        require(0<=time.time()-saved.stat().st_mtime<=900 and m.sha(saved.read_bytes())==digest and backend.read_bytes()==new_backend_raw,"Plan or backend changed")
        source()
        r.compare_head(h,head("state-head-preapply"))
        require(bs.read_bytes()==newraw and backend.read_bytes()==new_backend_raw,"Bootstrap/backend changed before apply")
        j["apply_attempted"]=True;save()
        terraform("apply",["apply","-input=false","-no-color","-lock-timeout=60s",str(saved)],timeout=420)
        j["apply_succeeded"]=True;save()
        post=json.loads(terraform("state-after",["state","pull"]));verify_state(pre,post,baseline,alb,sink)
        latest=head("state-head-after");head_migration(h,latest,key);j["state_kms_verified"]=True;save()
        prior=head("state-old-version","--version-id",h["VersionId"]);r.compare_head(h,prior);j["old_state_version_preserved"]=True;save()
        lg=aws("alb-logging-after","s3api","get-bucket-logging","--bucket",alb,"--expected-bucket-owner",account)["LoggingEnabled"]
        require(lg["TargetBucket"]==sink and lg["TargetPrefix"]=="alb-logs/" and not lg.get("TargetGrants"),"Live ALB bucket logging differs")
        j["live_logging_verified"]=True;save()
        final=out/"final.tfplan"
        terraform("final-plan",["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode","-var-file="+str(varfile),"-out="+str(final)],(0,2),360)
        end=json.loads(terraform("final-show",["show","-json",str(final)]))
        j["reviewed_logging_mirror"]=verify_final(end,plan,alb,sink);j["final_noop"]=True;save()
        after=m.native.apply.snapshot(read,account,s["cluster"],s["service"],s["tg"],expected,s["approved"],"SERVICE",True)
        m.native.apply.unchanged(before,after,False);https("https-after");j["unchanged_workload"]=True
        require(bs.read_bytes()==newraw and backend.read_bytes()==new_backend_raw,"Bootstrap or backend changed")
        print("WORKLOAD S3 REMEDIATION PASS: latest actual Terraform state is encrypted by dedicated KMS key; old version preserved.")
        print("ALB access-bucket logging enabled, 64 no-op resources, original deployment/tasks and HTTPS unchanged.")
        print("Keep private project1-kms-backend.hcl and approved-workload.tfvars.json for future Terraform runs. Never init without the approved backend key.")
        print("Next: targeted Prowler retest and compatibility/delivery/acceptance review. No new formal signoff.")
    finally:
        j.update(aws_reads=calls,observed_at_utc=datetime.now(timezone.utc).isoformat());save()
        (out/"checksums.txt").write_text("".join(m.sha(f.read_bytes())+"  "+f.name+"\n" for f in sorted(out.iterdir()) if f.is_file() and f.name!="checksums.txt"))
        if not j["unchanged_workload"] and not (restore_only and j["remote_state_unchanged"]):
            print("Journal: backend reconfigured",j["backend_reconfigured"],"| apply attempted",j["apply_attempted"],"| apply succeeded",j["apply_succeeded"],"| state KMS verified",j["state_kms_verified"],flush=True)

if __name__=="__main__":
    try: main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print("STOP:",str(e) if type(e) is ValueError else type(e).__name__,"; do not rerun or manually change state; preserve private evidence.",file=sys.stderr)
        sys.exit(1)
