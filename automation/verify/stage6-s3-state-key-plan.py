"""A real, opt-in Project 1 bootstrap plan: one new state key, no apply."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location("readiness",Path(__file__).with_name("stage6-s3-backend-readiness.py"))
ready=importlib.util.module_from_spec(spec);spec.loader.exec_module(ready)
draft,native,scope,require=ready.draft,ready.native,ready.scope,ready.require
REGION,PROJECT=ready.REGION,scope.PROJECT
KEY="aws_kms_key.project1_state[0]"
IDENTITY="data.aws_caller_identity.project1_state_key_operator[0]"
VAR="project1_state_key_operator_arn"
SOURCE={
    ".terraform.lock.hcl":"f8ce39f59a3f1f096cd9cb2983e0370e081acb7a",
    "main.tf":"27b8344448091cee2eff83be2ccb8535f17c2687",
    "state-observability.tf":"13ff635818dfa323e19d6dbd15ebaa98c33a6dab",
    "project1-state-key.tf":"617ade45da38e75a7def53c28f453da17b18a6aa",
}
ROOT_ACTIONS=["kms:DescribeKey","kms:GetKeyPolicy","kms:PutKeyPolicy","kms:CancelKeyDeletion","kms:EnableKey"]
ADMIN_ACTIONS=["kms:DescribeKey","kms:GetKeyPolicy","kms:PutKeyPolicy","kms:GetKeyRotationStatus",
               "kms:EnableKeyRotation","kms:ListResourceTags","kms:TagResource","kms:UntagResource","kms:UpdateKeyDescription"]
USE_ACTIONS=["kms:Encrypt","kms:Decrypt","kms:GenerateDataKey"]


def sha(blob):return hashlib.sha256(blob).hexdigest()
def blob_sha(blob):return hashlib.sha1(b"blob "+str(len(blob)).encode()+b"\0"+blob).hexdigest()


def readiness_report(folder,root,draft_sha):
    folder=scope.checked_folder(folder,root,"stage6-s3-backend-readiness-")
    hashes=native.complete_manifest(folder)
    require(set(hashes)=={"results.json"},"Unexpected baseline evidence files")
    r=json.loads((folder/"results.json").read_text())
    expected={"caller_type":"IAM_USER","default_bucket_encryption":"SSE-S3",
        "current_state_object_encryption":"SSE-S3","current_state_object_has_version":True,
        "kms_permissions_verified":False,"aws_reads":3,"aws_mutations":False,
        "state_object_contents_read":False,"formal_acceptance":False,"bootstrap_lineage_matches":True,
        "bootstrap_managed_resources":8,"workload_backend_key":"NOT_CONFIGURED","source_draft_sha256":draft_sha}
    require(all(r.get(k)==v and type(r.get(k)) is type(v) for k,v in expected.items())
            and set(r)==set(expected)|{"observed_at_utc"},"Baseline evidence differs")
    return hashes["results.json"]


def key_policy(account,bucket,owner):
    require(ready.identity_type({"Account":account,"Arn":owner},account)=="IAM_USER","Exact IAM user required")
    require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",bucket),"Invalid state bucket")
    root="arn:aws:iam::"+account+":root"
    arn="arn:aws:s3:::"+bucket
    def allow(sid,principal,actions,condition=None):
        s={"Sid":sid,"Effect":"Allow","Principal":{"AWS":principal},"Action":actions,"Resource":"*"}
        if condition:s["Condition"]=condition
        return s
    return {"Version":"2012-10-17","Statement":[
        allow("ExactRootRecovery",root,ROOT_ACTIONS,{"StringEquals":{"aws:PrincipalArn":root}}),
        allow("ApprovedStateKeyAdministrator",owner,ADMIN_ACTIONS),
        allow("ApprovedStateKeyThroughS3Only",owner,USE_ACTIONS,{
            "StringEquals":{"kms:CallerAccount":account,"kms:ViaService":"s3."+REGION+".amazonaws.com"},
            "StringLike":{"kms:EncryptionContext:aws:s3:arn":[arn,arn+"/"+ready.STATE_PATH,
                arn+"/"+ready.STATE_PATH+".tflock",arn+"/project1/workload/.kms-probe/*"]}})]}


def source_guard(boot,tracked):
    require(set(tracked)==set(SOURCE),"Unexpected tracked bootstrap source")
    candidates={p.name for p in boot.iterdir() if p.name.endswith((".tf",".tf.json")) or p.name==".terraform.lock.hcl"}
    require(candidates==set(SOURCE),"Unexpected local Terraform source/override")
    for name,digest in SOURCE.items():
        path=boot/name
        require(path.is_file() and not path.is_symlink() and blob_sha(path.read_bytes())==digest,
                "Bootstrap pinned source differs")


BUCKET_ADDRESS="aws_s3_bucket.state"
LIFECYCLE_ADDRESS="aws_s3_bucket_lifecycle_configuration.state"
RULE_ID="abort-incomplete-uploads-only"
INACTIVE=("expiration","noncurrent_version_expiration","noncurrent_version_transition","transition")


def exact_legacy_rule(value):
    """The v6.75.0 deprecated bucket attribute is an Optional+Computed mirror."""
    if not isinstance(value,list) or len(value)!=1 or not isinstance(value[0],dict):
        return False
    r=value[0]
    expected={"id","enabled","abort_incomplete_multipart_upload_days","prefix","tags",*INACTIVE}
    return (set(r)<=expected and r.get("id")==RULE_ID and r.get("enabled") is True
            and type(r.get("abort_incomplete_multipart_upload_days")) is int
            and r["abort_incomplete_multipart_upload_days"]==7
            and r.get("prefix") in (None,"") and r.get("tags") in (None,{})
            and all(r.get(k) in (None,[]) for k in INACTIVE))


def exact_managed_rule(value):
    if not isinstance(value,list) or len(value)!=1 or not isinstance(value[0],dict):
        return False
    r=value[0]
    allowed={"id","status","prefix","filter","abort_incomplete_multipart_upload",*INACTIVE}
    if not (set(r)<=allowed and r.get("id")==RULE_ID and r.get("status")=="Enabled"
            and r.get("prefix") in (None,"")
            and r.get("abort_incomplete_multipart_upload")==[{"days_after_initiation":7}]
            and all(r.get(k) in (None,[]) for k in INACTIVE)):
        return False
    f=r.get("filter")
    # The committed configuration uses filter {}. No prefix, tags, size bounds,
    # expiration, object deletion, or transition may be hidden in this review.
    if not isinstance(f,list) or len(f)!=1 or not isinstance(f[0],dict):
        return False
    f=f[0]
    return (set(f)<={"prefix","and","tag","object_size_greater_than","object_size_less_than"}
            and f.get("prefix") in (None,"") and f.get("and") in (None,[])
            and f.get("tag") in (None,[]) and f.get("object_size_greater_than") is None
            and f.get("object_size_less_than") is None)


def review_lifecycle_mirror(plan,state,bucket):
    """Admit only the one exact, independently managed 7-day cleanup mirror.
    Preserve the observed drift. Never accept a bucket change, conflicting rule,
    object expiry, rule deletion, additional drift, or an incomplete plan.
    """
    rows=plan.get("resource_drift") or []
    require(len(rows)==1 and rows[0].get("address")==BUCKET_ADDRESS
            and rows[0].get("mode")=="managed","Unexpected drift; no lifecycle mirror exception")
    c=rows[0]["change"];b,a=c["before"],c["after"]
    require(c["actions"]==["update"] and isinstance(b,dict) and isinstance(a,dict)
            and not c.get("replace_paths") and not c.get("importing")
            and {k for k in b.keys()|a.keys() if b.get(k)!=a.get(k)}=={"lifecycle_rule"},
            "Drift is not confined to the deprecated lifecycle mirror")
    require(all(x.get("id")==bucket and x.get("bucket")==bucket
                and x.get("arn")=="arn:aws:s3:::"+bucket for x in (b,a)),
            "Drift bucket identity differs")
    require((b.get("lifecycle_rule") in (None,[]) or exact_legacy_rule(b["lifecycle_rule"]))
            and exact_legacy_rule(a.get("lifecycle_rule")),
            "Legacy lifecycle values do not match the exact existing 7-day incomplete-upload cleanup")
    original={r["type"]+"."+r["name"]:r["instances"][0]["attributes"]
              for r in state["resources"] if r["mode"]=="managed"}
    old=original[BUCKET_ADDRESS];managed=original[LIFECYCLE_ADDRESS]
    require(old.get("lifecycle_rule")==b.get("lifecycle_rule")
            and managed.get("bucket")==bucket and exact_managed_rule(managed.get("rule")),
            "Current local state does not establish the exact existing lifecycle rule")
    changes={r["address"]:r["change"] for r in plan["resource_changes"] if r.get("mode")=="managed"}
    bucket_change=changes[BUCKET_ADDRESS];life=changes[LIFECYCLE_ADDRESS]
    require(bucket_change["actions"]==["no-op"] and bucket_change["before"]==bucket_change["after"]==a
            and life["actions"]==["no-op"] and life["before"]==life["after"]
            and life["before"].get("bucket")==bucket and exact_managed_rule(life["before"].get("rule")),
            "Refreshed bucket or dedicated lifecycle would actually change")
    prior={r["address"]:r["values"] for r in plan["prior_state"]["values"]["root_module"]["resources"]
           if r.get("mode")=="managed"}
    require(prior.get(BUCKET_ADDRESS)==a and prior.get(LIFECYCLE_ADDRESS)==life["before"],
            "Refreshed prior-state and no-op plan do not agree")
    return {"observed_drift":1,"reviewed_provider_mirror":1,"unreviewed_drift":0,
            "rule":"7_DAY_INCOMPLETE_MULTIPART_CLEANUP_ONLY","lifecycle_update_planned":False}


def caller_identity_evidence(plan,account,owner):
    """A normal plan-time data read has no planned change in Terraform v1.17.2.

    The provider result is written to the refresh/prior state. Verify every
    available representation instead of assuming it must be in planned_values.
    A missing, deferred, conflicting, unexpected, or failed identity is rejected.
    """
    planned_root=plan["planned_values"]["root_module"]
    prior_root=(plan.get("prior_state") or {}).get("values",{}).get("root_module",{})
    locations=[]
    for label,root in (("PLANNED_VALUES",planned_root),("REFRESHED_PRIOR_STATE",prior_root)):
        require(not root.get("child_modules"),"Unexpected nested provider identity scope")
        rows=[r for r in root.get("resources",[]) if r.get("mode")=="data"]
        if not rows:
            continue
        require(len(rows)==1 and rows[0].get("address")==IDENTITY
                and rows[0].get("type")=="aws_caller_identity"
                and rows[0].get("provider_name")=="registry.terraform.io/hashicorp/aws",
                "Unexpected provider data resource in "+label)
        v=rows[0].get("values") or {}
        require(v.get("account_id")==account and v.get("arn")==owner,
                "AWS provider caller/account differs in "+label)
        locations.append(label)
    require(bool(locations),"No exact observed provider caller in plan or refreshed prior state")
    # A normal plan-time lookup is already resolved. Do not accept a pending
    # apply-time Read as proof that the actor has been verified.
    changes=[r for r in plan["resource_changes"] if r.get("mode")=="data"]
    require(len(changes)<=1 and all(r.get("address")==IDENTITY and
                r.get("change",{}).get("actions")==["no-op"] for r in changes),
            "Unexpected or deferred provider identity action")
    for r in changes:
        v=r["change"].get("after") or {}
        require(v.get("account_id")==account and v.get("arn")==owner,
                "Provider identity change evidence differs")
    # Check the resource-specific precondition from the exact pinned HCL:
    # provider caller ARN and account must both equal the supplied inputs.
    checks=[r for r in plan.get("checks") or []
            if (r.get("address") or {}).get("to_display")==KEY.removesuffix("[0]")]
    require(len(checks)==1 and checks[0].get("status")=="pass",
            "Exact state-key caller precondition not recorded as PASS")
    instances=checks[0].get("instances") or []
    require(len(instances)==1 and (instances[0].get("address") or {}).get("to_display")==KEY
            and instances[0].get("status")=="pass" and not instances[0].get("problems"),
            "Exact state-key caller instance precondition not PASS")
    return "+".join(locations)


def verify_plan(plan,state,account,bucket,owner,*,review_exact_mirror=False):
    require(plan.get("applyable") is True and plan.get("complete",True) is True
            and plan.get("errored",False) is False
            and not plan.get("deferred_changes"),"Plan has errors or incomplete changes")
    if plan.get("resource_drift"):
        require(review_exact_mirror is True,"Plan has observed drift; exact review required")
        review_lifecycle_mirror(plan,state,bucket)
    values={"expected_account_id":account,"state_bucket_name":bucket,VAR:owner}
    require(set(plan["variables"])==set(values) and all(plan["variables"][k]["value"]==v for k,v in values.items()),
            "Unexpected bootstrap plan inputs")
    original={r["type"]+"."+r["name"]:r["instances"][0]["attributes"]
              for r in state["resources"] if r["mode"]=="managed"}
    scope.state_identity(state)
    rows=[r for r in plan["resource_changes"] if r.get("mode")=="managed"]
    by={r["address"]:r["change"] for r in rows}
    require(len(rows)==len(by)==9 and set(by)==set(original)|{KEY},"Unexpected managed addresses")
    for addr,old in original.items():
        c=by[addr]
        require(c["actions"]==["no-op"] and c["before"]==c["after"] and not c.get("replace_paths")
                and not c.get("importing") and isinstance(c["before"],dict)
                and all(c["before"].get(k)==old[k] for k in ("id","arn") if k in old),
                "Existing bootstrap resource changed or identity differs")
    c=by[KEY];a=c["after"]
    want={"description":"Project 1 Terraform state encryption only","customer_master_key_spec":"SYMMETRIC_DEFAULT",
          "key_usage":"ENCRYPT_DECRYPT","is_enabled":True,"enable_key_rotation":True,"multi_region":False,
          "deletion_window_in_days":30,"bypass_policy_lockout_safety_check":False}
    require(c["actions"]==["create"] and c["before"] is None and not c.get("replace_paths")
            and not c.get("importing") and all(a.get(k)==v for k,v in want.items()),
            "New key parameters differ")
    require(a.get("tags")=={"Name":"project1-terraform-state-key","Purpose":"TerraformState"}
            and a.get("tags_all")=={**a["tags"],"Project":PROJECT,"ManagedBy":"Terraform"},
            "Key tags differ")
    require(native.policy_equal(a["policy"],key_policy(account,bucket,owner)),"Key policy differs")
    caller_identity_evidence(plan,account,owner)
    require(all(r.get("mode")=="managed" or (r.get("mode")=="data" and r["address"]==IDENTITY
                and r["change"]["actions"] in (["no-op"],["read"])) for r in plan["resource_changes"])
            and all(c["actions"]==["no-op"] for c in plan.get("output_changes",{}).values()),
            "Unexpected data/output actions")
    return True


def main(apply_hook=None):
    require(len(sys.argv)==8,"Usage: STAGE6_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DIR PROWLER_DIR S3_DRAFT_DIR READINESS_DIR")
    private=Path.home()/".local/share/project1-security"
    s=native.preflight(sys.argv[1:5],private)
    p,r,scan_sha=draft.load_evidence(s,Path(sys.argv[5]),private)
    selected=draft.classify(s,p,r)
    draft_sha=ready.check_saved_draft(Path(sys.argv[6]),private,selected,scan_sha)
    baseline_sha=readiness_report(Path(sys.argv[7]),private,draft_sha)
    account,bucket=selected["account"],selected["state"]
    repo=Path(__file__).resolve().parents[2]
    boot=repo/"automation/terraform/bootstrap"
    state_path=boot/"terraform.tfstate"
    backend=repo/"automation/terraform/workload/.terraform/terraform.tfstate"
    require(all(f.is_file() and not f.is_symlink() for f in (state_path,backend)),"Local state metadata missing")
    state_raw=state_path.read_bytes();backend_raw=backend.read_bytes()
    current=json.loads(state_raw)
    drift=scope.checked_folder(Path(sys.argv[3]),private,"final-drift-")
    archived=scope.digest_entry(drift,"bootstrap-before.tfstate","state-checksums.txt")
    ready.local_state_guard(archived,current,json.loads(backend_raw),bucket)
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","AWS_ENDPOINT_URL","CHECKPOINT_"))}
    env.update(AWS_REGION=REGION,AWS_DEFAULT_REGION=REGION,AWS_PAGER="",AWS_CLI_AUTO_PROMPT="off",
               AWS_MAX_ATTEMPTS="1",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1")
    def git(*args):
        q=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(q.returncode==0,"Git source verification failed");return q.stdout.decode().strip()
    require(git("branch","--show-current")=="feature/terraform-docker-automation" and
            not git("status","--porcelain"),"Expected clean project feature branch")
    rel=boot.relative_to(repo).as_posix()
    tracked=[Path(x).name for x in git("ls-files","--",rel+"/").splitlines()
             if str(Path(x).parent)==rel]
    source_guard(boot,tracked)
    bmeta=boot/".terraform/terraform.tfstate"
    if bmeta.exists():
        b=json.loads(bmeta.read_text()).get("backend") or {}
        require(b.get("type") in (None,"local") and not (b.get("config") or {}).get("path")
                and not (b.get("config") or {}).get("workspace_dir"),"Unexpected bootstrap backend metadata")
    print("All S3 and baseline evidence verified; current local bootstrap and exact opt-in source match.",flush=True)
    print("Actual key-only Terraform plan: STS identity plus provider reads of the eight existing Project 1 bootstrap resources and exact caller; local lock only.",flush=True)
    print("Plan phase only: no key creation, workload state object reads, S3/config modifications, apply, or Project 2 lookup. API usage may be metered.",flush=True)
    require(input("Type PLAN-PROJECT1-STATE-KEY to approve: ").strip()=="PLAN-PROJECT1-STATE-KEY","Owner did not approve plan")
    reader=ready.Reader(selected)
    obj=reader("sts","get-caller-identity")
    owner=obj["Arn"]
    require(ready.identity_type(obj,account)=="IAM_USER","IAM user identity differs")
    key_policy(account,bucket,owner)
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="stage6-s3-state-key-plan-",dir=private))
    print("Private plan evidence directory:",out,flush=True)
    cli=out/"terraform-cli.tfrc";cli.write_text("disable_checkpoint = true\n")
    env["TF_CLI_CONFIG_FILE"]=str(cli)
    variables=out/"approved-inputs.tfvars.json"
    variables.write_text(json.dumps({"expected_account_id":account,"state_bucket_name":bucket,VAR:owner},indent=2)+"\n")
    def call(label,args,codes=(0,),timeout=120):
        q=subprocess.run(["terraform","-chdir="+str(boot),*args],env=env,capture_output=True,timeout=timeout)
        (out/(label+".stdout")).write_bytes(q.stdout);(out/(label+".stderr")).write_bytes(q.stderr)
        require(q.returncode in codes,"Terraform "+label+" failed; keep diagnostics private")
        return q.stdout
    version=json.loads(call("version",["version","-json"]))
    require(re.fullmatch(r"1\.17\.(?:[2-9]|[1-9][0-9]+)",version["terraform_version"])
            and version.get("provider_selections",{}).get("registry.terraform.io/hashicorp/aws")=="6.75.0",
            "Unexpected Terraform/provider version")
    require(call("workspace",["workspace","show"]).strip()==b"default","Unexpected workspace")
    v=json.loads(call("validate",["validate","-json"]))
    require(v.get("valid") is True and v.get("error_count")==v.get("warning_count")==0,
            "Terraform validation differs")
    saved=out/"state-key.tfplan"
    call("plan",["plan","-input=false","-no-color","-refresh=true","-lock-timeout=60s","-detailed-exitcode",
                 "-var-file="+str(variables),"-out="+str(saved)],codes=(2,),timeout=360)
    raw=call("show",["show","-json",str(saved)])
    decoded=json.loads(raw)
    # Only the separate apply entry point can admit the already reviewed exact mirror.
    verify_plan(decoded,current,account,bucket,owner,review_exact_mirror=apply_hook is not None)
    observed_drift=len(decoded.get("resource_drift") or [])
    identity_source=caller_identity_evidence(decoded,account,owner)
    require(state_path.read_bytes()==state_raw and backend.read_bytes()==backend_raw,
            "Local state or workload backend metadata changed while planning")
    source_guard(boot,tracked)
    report={"baseline_sha256":baseline_sha,"local_bootstrap_state_sha256":sha(state_raw),
            "workload_backend_sha256":sha(backend_raw),"bootstrap_source":SOURCE,
            "commit":git("rev-parse","HEAD"),"direct_aws_reads":reader.calls,"key_creates":1,
            "existing_noops":8,"updates":0,"deletes":0,"drift":observed_drift,"provider_identity_exact":True,
            "plan_policy_exact":True,"provider_identity_source":identity_source,
            "kms_live_permission_verified":False,"aws_mutations":False,
            "apply":False,"formal_acceptance":False}
    (out/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    (out/"checksums.txt").write_text("".join(sha(f.read_bytes())+"  "+f.name+"\n" for f in sorted(out.iterdir()) if f.is_file()))
    print("Actual plan verified: one new dedicated symmetric rotating KMS key; eight existing resources unchanged; observed drift:", observed_drift, "(exact reviewed mirror only, if present).",flush=True)
    print("Exact owner, restricted root recovery, and Project 1 S3-only key policy: PASS (plan, not effective permissions).")
    print("Existing local bootstrap state and workload backend unchanged; saved private plan checksums: PASS.")
    print("STATE KEY PLAN VERIFIED. Nothing applied yet; cost/owner approval and live KMS permissions remain pending.",flush=True)
    if apply_hook is not None:
        apply_hook(out=out, repo=repo, boot=boot, state_path=state_path, backend=backend,
                   state_raw=state_raw, backend_raw=backend_raw, account=account, bucket=bucket,
                   owner=owner, env=env, tracked=tracked, decoded=decoded, report=report)


if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print("BLOCKED:",str(e) if type(e) is ValueError else type(e).__name__,"; keep evidence private. No apply.",file=sys.stderr)
        sys.exit(1)
