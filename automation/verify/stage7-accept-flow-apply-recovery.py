"""Verify one already-successful ACCEPT apply stopped only at three null/empty fields."""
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
spec=importlib.util.spec_from_file_location("accept_apply",HERE/"stage7-accept-flow-apply.py")
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
g,e,c,d,r,p,require=a.g,a.e,a.c,a.d,a.r,a.p,a.require
ORIGINAL="stage7-accept-flow-apply-d4imofow"
ORIGINAL_COMMIT="1c679757b26384554bc0a6ad313e4ca33df31834"
APPROVAL="VERIFY-PROJECT1-ACCEPT-APPLIED"
MARKER="stage7-accept-flow-recovery-attempt.txt"
LABELS=("version","workspace","canonical-before","show-approved","identity","state-head-before","state-before",
    "flow-before","log-absence","role-absence","key-before","apply","state-after","canonical-after")
MAX_READS=11
MIRRORS={g.IAM:{"description","permissions_boundary"},g.FLOW:{"deliver_cross_account_role"}}

def normalize(show,canonical):
    """Only the exact observed None -> empty strings, in a private in-memory copy."""
    result=deepcopy(canonical)
    rows=g.rows(show,94);actual=g.values(result["values"],94)
    for addr,fields in MIRRORS.items():
        change=rows[addr]["change"];require(change["actions"]==["create"],"Expected exact new resource")
        for field in fields:
            require(field in change["after"] and change["after"][field] is None
                and not r.f.cp.unknown(change.get("after_unknown",{}).get(field))
                and field in actual[addr] and actual[addr][field]=="",
                "Exact reported null-to-empty representation differs: "+addr+"."+field)
            actual[addr][field]=None
    return result

def verify_post(before,after,show,canonical_before,canonical_after,account):
    reviewed=normalize(show,canonical_after)
    a.verify_post(before,after,show,canonical_before,reviewed,account)
    return g.values(canonical_after["values"],94)

def interrupted(folder,root,repo,original_retention_source,now,*,original_key_source=None):
    ctx=a.completed_plan(root/a.PLAN,root,repo,original_retention_source,now,check_age=False,original_key_source=original_key_source)
    folder=p.m.scope.checked_folder(folder,root,"stage7-accept-flow-apply-")
    marker=root/a.MARKER;mf=p.m.native.complete_manifest(folder)
    require(folder.name==ORIGINAL and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==ORIGINAL
        and set(mf)=={"terraform-cli.tfrc","approved-workload.tfvars.json","candidate-flow-logs-accept.tf",
                       "candidate-log-encryption.tf","approved-accept-flow.tfplan","results.json"}
          |{label+s for label in LABELS for s in (".stdout",".stderr")},
        "Exact interrupted successful apply evidence required")
    j=json.loads((folder/"results.json").read_text());read=lambda label:json.loads((folder/(label+".stdout")).read_text())
    require(j["source_commit"]==ORIGINAL_COMMIT and j["owner_approved"] is True
        and all(j[k] is True for k in ("apply_attempted","apply_returned_zero","apply_succeeded"))
        and all(j[k] is False for k in ("state_verified","live_configuration_verified","actual_log_delivery_verified",
            "source_reconciled","final_noop","formal_acceptance"))
        and (j["aws_reads"],j["state_pulls"])==(6,2)
        and j["plan_evidence"]==a.PLAN and j["plan_manifest_sha256"]==ctx["accept_plan_manifest_sha256"]
        and j["plan_sha256"]==ctx["plan_journal"]["plan_sha256"]==mf["approved-accept-flow.tfplan"]
        and j["candidate_flow_sha256"]==mf["candidate-flow-logs-accept.tf"]==p.digest(g.CANDIDATE)
        and j["candidate_key_sha256"]==mf["candidate-log-encryption.tf"]==p.digest(ctx["key_candidate"])
        and (folder/"candidate-flow-logs-accept.tf").read_bytes()==g.CANDIDATE
        and (folder/"candidate-log-encryption.tf").read_bytes()==ctx["key_candidate"]
        and json.loads((folder/"approved-workload.tfvars.json").read_text())==ctx["inputs"]
        and (folder/"terraform-cli.tfrc").read_text()=="disable_checkpoint = true\n"
        and b"Apply complete! Resources: 4 added, 1 changed, 0 destroyed." in (folder/"apply.stdout").read_bytes(),
        "Interrupted apply journal or approved binary differs")
    version=read("version");identity=read("identity")
    require(version["terraform_version"]==ctx["version"]["terraform_version"]
        and version["provider_selections"]==ctx["version"]["provider_selections"]
        and (folder/"workspace.stdout").read_bytes().strip()==b"default"
        and identity["Account"]==ctx["owner"]["Account"] and identity["Arn"]==ctx["owner"]["Arn"]
        and read("canonical-before")==ctx["canonical"] and read("show-approved")==ctx["accept_show"],
        "Archived tools/operator or re-decoded plan differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(ctx["plan_journal"]["observed_at_utc"])<=approved<=stamp<=now,"Apply chronology differs")
    d.time_gate(approved,approved);a.fresh(ctx["plan_folder"],ctx["plan_journal"],ctx["accept_show"],approved,start=True)
    before=read("state-before");p.verify_state_same(ctx["state"],before)
    p.verify_head(ctx["head"],read("state-head-before"),ctx["key"])
    actual0=g.values(ctx["canonical"]["values"],90)
    r.verify_flow(read("flow-before"),actual0["aws_flow_log.app"]);a.absence_log(read("log-absence"))
    a.absence_role((folder/"role-absence.stdout").read_bytes(),(folder/"role-absence.stderr").read_bytes())
    a.live_key(read("key-before"),actual0[g.KEY])
    after=read("state-after");canonical=read("canonical-after")
    actual=verify_post(before,after,ctx["accept_show"],ctx["canonical"],canonical,ctx["owner"]["Account"])
    return {**ctx,"interrupted_folder":folder,"interrupted_manifest":mf,
        "interrupted_manifest_sha256":p.digest((folder/"checksums.txt").read_bytes()),
        "interrupted_journal":j,"applied_state":after,"applied_canonical":canonical,"applied_actual":actual}

def main():
    require(len(sys.argv)==2,"Pass exact interrupted successful ACCEPT apply folder")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1];tf=repo/"automation/terraform/workload"
    now=lambda:datetime.now(timezone.utc)
    d.time_gate(now());c.verify_source(repo,retention_reconciled=True)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git source read failed");return x.stdout
    commit=git("rev-parse","HEAD").decode().strip()
    original=git("show",g.a.PLAN_COMMIT+":automation/terraform/workload/"+e.FILE)
    ctx=interrupted(Path(sys.argv[1]),root,repo,original,now())
    account=ctx["owner"]["Account"];actual=ctx["applied_actual"]
    backend=tf/".terraform/terraform.tfstate";backend_raw=backend.read_bytes()
    require(p.digest(backend_raw)==ctx["plan_journal"]["backend_sha256"],"Backend checksum differs")
    hashes=ctx["hashes"];rel=tf.relative_to(repo).as_posix()
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-accept-flow-recovery-*")),
                "Prior or uncertain recovery; preserve evidence")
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
            and p.m.native.complete_manifest(ctx["interrupted_folder"])==ctx["interrupted_manifest"]
            and p.digest((ctx["interrupted_folder"]/"checksums.txt").read_bytes())==ctx["interrupted_manifest_sha256"]
            and p.m.native.complete_manifest(ctx["plan_folder"])==ctx["plan_manifest"],"Source/backend or archive differs")
    no_attempt();guard();require(sys.stdin.isatty(),"Use interactive terminal")
    print("OFFLINE PASS: exact apply succeeded, 94 identities; only three reviewed optional fields null -> empty text.")
    print("Read ONLY: 11 exact metadata reads and one protected state pull, local decoding; verify both flows and exact new role/log/key.")
    print("No new plan, apply, permissions change, deployment or Project 2. Never repeat original apply.")
    print("Same INR 4000 estimate, not a cap. No new allowance. Actual log delivery still separate.")
    require(input("Type "+APPROVAL+" to approve read-only verification: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage7-accept-flow-recovery-",dir=root))
    print("Private ACCEPT flow recovery evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n");env["TF_CLI_CONFIG_FILE"]=str(cli)
    reads=pulls=0;report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"owner_approved":True,
        "interrupted_evidence":ctx["interrupted_folder"].name,"interrupted_manifest_sha256":ctx["interrupted_manifest_sha256"],
        "plan_manifest_sha256":ctx["accept_plan_manifest_sha256"],"reviewed_empty_fields":{k:sorted(v) for k,v in MIRRORS.items()},
        "archived_apply_verified":True,"state_verified":False,"state_unchanged_verified":False,"live_configuration_verified":False,
        "actual_log_delivery_verified":False,"aws_mutations":False,"apply_attempted":False,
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
        with tempfile.TemporaryDirectory(prefix="stage7-accept-flow-recovery-candidate-",dir=root) as tmp:
            work=Path(tmp);data=work/".terraform";data.mkdir()
            for name in hashes:(work/name).write_bytes(ctx["key_candidate"] if name==g.KEYFILE else (tf/name).read_bytes())
            (work/g.FILE).write_bytes(g.CANDIDATE);(data/"terraform.tfstate").write_bytes(backend_raw)
            (data/"providers").symlink_to((tf/".terraform/providers").resolve(),target_is_directory=True)
            def candidate_guard():
                guard();require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**hashes,g.KEYFILE:p.digest(ctx["key_candidate"]),g.FILE:p.digest(g.CANDIDATE)}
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
            with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
            identity=aws("identity","sts","get-caller-identity")
            require(identity["Account"]==account and identity["Arn"]==ctx["owner"]["Arn"],"Operator differs")
            current=head("state-head-before");p.verify_head(current,current,ctx["key"])
            require(current["VersionId"]!=ctx["head"]["VersionId"],"New protected state version missing")
            p.verify_head(ctx["head"],head("state-old-version","--version-id",ctx["head"]["VersionId"]),ctx["key"])
            state=json.loads(terraform("state-current",["state","pull"]));p.verify_state_same(ctx["applied_state"],state)
            canonical=json.loads(terraform("canonical-current",["show","-json",str(out/"state-current.stdout")]))
            require(canonical==ctx["applied_canonical"],"Current decoded state differs from archived exact applied state")
            report["state_verified"]=True
            status=a.verify_flows(aws("flows","ec2","describe-flow-logs","--filter",
                "Name=resource-id,Values="+actual["aws_flow_log.app"]["vpc_id"]),actual)
            report["accept_delivery_status"]=status
            report["stored_bytes"]=a.verify_log(aws("log","logs","describe-log-groups","--log-group-name-prefix",g.GROUP),actual[g.LOG])
            a.verify_role(aws("role","iam","get-role","--role-name",g.ROLE),
                aws("policy","iam","get-role-policy","--role-name",g.ROLE,"--policy-name",g.POLICY),
                aws("role-policies","iam","list-role-policies","--role-name",g.ROLE),
                aws("attached-policies","iam","list-attached-role-policies","--role-name",g.ROLE),actual)
            a.live_key(aws("key","kms","get-key-policy","--key-id",actual[g.KEY]["arn"],"--policy-name","default"),actual[g.KEY])
            p.verify_head(current,head("state-head-after"),ctx["key"])
            candidate_guard();d.time_gate(now(),approved);require((reads,pulls)==(MAX_READS,1),"Unexpected read count")
            report.update(live_configuration_verified=True,state_unchanged_verified=True,managed=94,create_count=4,update_count=1,existing_noops=89)
            print("STAGE 7 ACCEPT FLOW APPLY RECOVERY PASS: 94 identities verified; both exact flows and new encrypted group, role and KMS policy verified.")
            print("ACCEPT delivery status:",status,"; stored bytes:",report["stored_bytes"],"; actual log content delivery remains separate.")
            print("Protected state unchanged during recovery. No repeat apply; source reconciliation and final preview pending.")
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());r.d.seal(out,report)
if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; preserve private evidence, never repeat attempted apply.",file=sys.stderr);sys.exit(1)
