"""Read-only recovery of the already successful audit notification apply."""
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
spec=importlib.util.spec_from_file_location("audit_apply",HERE/"stage7-audit-notification-apply.py")
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
q,f,g,e,c,d,r,p,require=a.q,a.f,a.g,a.e,a.c,a.d,a.r,a.p,a.require
ORIGINAL="stage7-audit-notification-apply-kgi0yoqh"
ORIGINAL_COMMIT="cc8f3deaf0830d7e1f0fc2cfccd27e8eb738be48"
APPROVAL="VERIFY-PROJECT1-AUDIT-NOTIFICATIONS-APPLIED"
MARKER="stage7-audit-notification-recovery-attempt.txt"
LABELS=("version","workspace","canonical-before","show-approved","identity","state-head-before","state-before",
    "trail","trail-status","trail-selectors","notification-absence","queue-absence","apply","state-after","canonical-after")
MAX_READS=8

def verify_post(before,after,show,canonical_before,canonical_after,account,bucket):
    # AWS documents 300 seconds as the KMS reuse default. This queue uses SSE-SQS,
    # not SSE-KMS. Only the exact archived representation is normalized in memory.
    reviewed=deepcopy(canonical_after)
    rows=g.rows(show,100);observed=g.values(reviewed["values"],100)
    ch=rows[q.QUEUE]["change"];old=ch["after"];new=observed[q.QUEUE]
    require(ch["actions"]==["create"] and old["sqs_managed_sse_enabled"] is True and new["sqs_managed_sse_enabled"] is True
        and old["kms_master_key_id"] is None and new["kms_master_key_id"]==""
        and old["kms_data_key_reuse_period_seconds"]==0 and new["kms_data_key_reuse_period_seconds"]==300
        and not any(r.f.cp.unknown(ch.get("after_unknown",{}).get(k)) for k in ("kms_data_key_reuse_period_seconds","kms_master_key_id","sqs_managed_sse_enabled")),
        "Exact reported unused KMS metadata difference required; SSE-SQS must remain enabled")
    old_queue=rows[q.NOTIFY]["change"]["after"]["queue"];new_queue=observed[q.NOTIFY]["queue"]
    require(isinstance(old_queue,list) and isinstance(new_queue,list) and len(old_queue)==len(new_queue)==1
        and {**old_queue[0],"filter_suffix":old_queue[0].get("filter_suffix") or ""}
            =={**new_queue[0],"filter_suffix":new_queue[0].get("filter_suffix") or ""}
        and not old_queue[0].get("filter_suffix") and not new_queue[0].get("filter_suffix"),
        "Exact scoped notification queue or empty optional suffix differs")
    new["kms_data_key_reuse_period_seconds"]=0
    a.verify_post(before,after,show,canonical_before,reviewed,account,bucket)
    return g.values(canonical_after["values"],100)

def interrupted(folder,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now,*,original_source=None):
    ctx=a.completed_plan(root/a.PLAN,root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now,
        check_age=False,original_source=original_source)
    folder=p.m.scope.checked_folder(folder,root,"stage7-audit-notification-apply-");marker=root/a.MARKER
    mf=p.m.native.complete_manifest(folder)
    require(folder.name==ORIGINAL and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==ORIGINAL
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-notifications.tf.json",
            "approved-audit-notifications.tfplan","results.json"}|{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact interrupted completed apply evidence required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    pj=ctx["audit_plan_journal"];candidate=ctx["audit_candidate"]
    require(j["source_commit"]==ORIGINAL_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("apply_attempted","apply_returned_zero","apply_succeeded","actual_cloudwatch_delivery_verified","post_change_s3_delivery_verified"))
        and all(j[k] is False for k in ("state_verified","live_configuration_verified","source_reconciled","final_noop","actual_notification_delivery_verified","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(7,2)
        and j["plan_evidence"]==a.PLAN and j["plan_manifest_sha256"]==ctx["audit_plan_manifest_sha256"]
        and j["plan_sha256"]==pj["plan_sha256"]==mf["approved-audit-notifications.tfplan"]
        and j["candidate_sha256"]==p.digest(candidate)==mf["candidate-notifications.tf.json"]
        and (folder/"candidate-notifications.tf.json").read_bytes()==candidate
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and b"Apply complete! Resources: 3 added, 0 changed, 0 destroyed." in (folder/"apply.stdout").read_bytes(),
        "Archived successful apply journal/candidate/binary differs")
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-before")==ctx["canonical"] and read("show-approved")==ctx["audit_show"],
        "Archived tools, operator or decoded plan differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(pj["observed_at_utc"])<=approved<=stamp<=now,"Apply chronology differs")
    d.time_gate(approved,approved);a.fresh(ctx["audit_plan_folder"],pj,ctx["audit_show"],approved,start=True)
    before=read("state-before");p.verify_state_same(ctx["state"],before)
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"])
    f.ac.verify_trail(read("trail"),read("trail-status"),read("trail-selectors"),
        json.loads((ctx["cw_final_folder"]/"trail-key.stdout").read_text()),ctx,ctx["actual"],enabled=True)
    require((folder/"notification-absence.stderr").read_bytes()==b"","Earlier notification read warning/error")
    q.notification_absence((folder/"notification-absence.stdout").read_bytes())
    a.absence_queue((folder/"queue-absence.stdout").read_bytes(),(folder/"queue-absence.stderr").read_bytes())
    after=read("state-after");canonical=read("canonical-after")
    actual=verify_post(before,after,ctx["audit_show"],ctx["canonical"],canonical,ctx["owner"]["Account"],ctx["actual"]["aws_s3_bucket.stage7_cloudtrail"]["bucket"])
    return {**ctx,"audit_apply_folder":folder,"audit_apply_manifest":mf,
        "audit_apply_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),"audit_apply_journal":j,
        "applied_state":after,"applied_canonical":canonical,"applied_actual":actual}

def main():
    require(len(sys.argv)==2,"Pass exact interrupted successful audit notification apply folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    d.time_gate(now());c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source read failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip()
    rel=tf.relative_to(repo).as_posix()
    old_retention=git("show",g.a.PLAN_COMMIT+":"+rel+"/"+e.FILE)
    old_key=git("show",a.a.PLAN_COMMIT+":"+rel+"/"+g.KEYFILE)
    old_trail=git("show",f.f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_trail=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.FILE)
    multi_key=git("show",f.APPLY_COMMIT+":"+rel+"/"+q.KEYFILE)
    ctx=interrupted(Path(sys.argv[1]),root,repo,old_retention,old_key,old_trail,multi_trail,multi_key,now())
    account=ctx["owner"]["Account"];actual=ctx["applied_actual"];bucket=actual["aws_s3_bucket.stage7_cloudtrail"]["bucket"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["audit_plan_journal"]["backend_sha256"],"Backend checksum differs")
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix()
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-audit-notification-recovery-*")),
                "Prior or uncertain recovery; preserve evidence")
    def guard():
        c.verify_source(repo,retention_reconciled=True,accept_reconciled=True,multiregion_reconciled=True,cloudwatch_reconciled=True)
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
                    "failed_apply","corrected_interrupted","corrected_plan","apply","multi_final","cw_plan","cw_apply","cw_final",
                    "audit_interrupted","audit_plan","audit_apply"))
            and (root/a.MARKER).is_file() and not (root/a.MARKER).is_symlink()
            and (root/a.MARKER).read_text().strip()==ORIGINAL,"Source/backend or exact archives differ")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("OFFLINE PASS: exact saved apply succeeded; 100 identities; SSE-SQS enabled, no KMS key. Only unused KMS reuse default and empty optional fields reviewed.")
    print("Read ONLY: 8 exact direct metadata reads and one protected state pull; independently verify queue encryption, policy, tags and exact S3 notification.")
    print("No apply, plan, message receive/delete, deployment or Project 2. Never repeat original apply.")
    print("Same INR 4000 estimate, not a cap. No additional allowance; actual message delivery remains separate.")
    require(input("Type "+APPROVAL+" to approve read-only verification: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-audit-notification-recovery-",dir=root))
    print("Private audit notification recovery evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    reads=pulls=0;report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "interrupted_evidence":ctx["audit_apply_folder"].name,"interrupted_manifest_sha256":ctx["audit_apply_manifest_sha256"],
        "plan_manifest_sha256":ctx["audit_plan_manifest_sha256"],"reviewed_metadata":{"kms_data_key_reuse_period_seconds":[0,300],"kms_master_key_id":[None,""],"notification_optional_suffix":"empty"},
        "archived_apply_verified":True,"state_verified":False,"state_unchanged_verified":False,"live_configuration_verified":False,
        "actual_notification_delivery_verified":False,"actual_cloudwatch_delivery_verified":True,"post_change_s3_delivery_verified":True,"aws_mutations":False,"apply_attempted":False,
        "source_reconciled":False,"final_noop":False,"formal_acceptance":False}
    def call(label,args,timeout=120):
        d.time_gate(now(),approved);x=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(x.stdout);(out/(label+".stderr")).write_bytes(x.stderr)
        require(x.returncode==0,label+" read failed; preserve evidence");return x.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in a.OPS,"Unexpected metadata read")
        return json.loads(call(label,["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager","--no-paginate",
            "--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],60))
    def head(label,*args):
        return aws(label,"s3api","head-object","--bucket",ctx["bucket"],"--key",p.STATE_PATH,"--expected-bucket-owner",account,*args)
    try:
        with tempfile.TemporaryDirectory(prefix="stage7-audit-notification-recovery-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(ctx["audit_candidate"] if name==q.FILE else (tf/name).read_bytes())
            (data/"terraform.tfstate").write_bytes(backend_raw)
            (data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,q.FILE:p.digest(ctx["audit_candidate"])}
                    and (data/"terraform.tfstate").read_bytes()==backend_raw
                    and (data/"providers").resolve()==(tf/".terraform/providers").resolve(),"Private candidate differs")
            def terraform(label,argv):
                nonlocal pulls
                require(argv in (["version","-json"],["workspace","show"],["state","pull"],
                     ["show","-json",str(out/"state-current.stdout")]),"Unexpected Terraform operation")
                if argv==["state","pull"]:pulls+=1;require(pulls==1,"Excess state pulls")
                return call(label,["terraform","-chdir="+str(work),*argv])
            candidate_guard()
            version=json.loads(terraform("version",["version","-json"]))
            require(version["terraform_version"]==ctx["version"]["terraform_version"] and version["provider_selections"]==ctx["version"]["provider_selections"]
                and terraform("workspace",["workspace","show"]).strip()==b"default","Pinned tools or workspace differs")
            candidate_guard()
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as lock:lock.write(out.name+"\n");lock.flush();os.fsync(lock.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            current=head("state-head-before");p.verify_head(current,current,ctx["key"])
            require(current["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            state=json.loads(terraform("state-current",["state","pull"]));p.verify_state_same(ctx["applied_state"],state)
            canonical=json.loads(terraform("canonical-current",["show","-json",str(out/"state-current.stdout")]))
            require(canonical==ctx["applied_canonical"],"Current decoded state differs from archived exact applied state")
            report["state_verified"]=True
            url=q.queue_url(account)
            report["approximate_visible_messages"]=a.verify_live(
                aws("queue-url","sqs","get-queue-url","--queue-name",q.NAME,"--queue-owner-aws-account-id",account),
                aws("queue-attributes","sqs","get-queue-attributes","--queue-url",url,"--attribute-names","All"),
                aws("queue-tags","sqs","list-queue-tags","--queue-url",url),
                aws("notification","s3api","get-bucket-notification-configuration","--bucket",bucket,"--expected-bucket-owner",account),
                account,bucket)
            p.verify_head(current,head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,1),"Unexpected read count")
            report.update(live_configuration_verified=True,state_unchanged_verified=True,managed=100,create_count=3,update_count=0,existing_noops=97)
            print("STAGE 7 AUDIT NOTIFICATION APPLY RECOVERY PASS: 100 identities verified; exact encrypted queue, policy and S3 notification.")
            print("Approximate visible messages:",report["approximate_visible_messages"],"; actual message content delivery remains separate.")
            print("Protected state unchanged during recovery. No repeat apply; source reconciliation and final preview pending.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        loc=traceback.extract_tb(exc.__traceback__)[-1]
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__+" at "+Path(loc.filename).name+":"+str(loc.lineno),"; preserve private evidence, never repeat attempted apply.",file=sys.stderr);sys.exit(1)
