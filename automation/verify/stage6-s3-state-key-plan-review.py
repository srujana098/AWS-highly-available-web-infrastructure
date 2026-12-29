"""Offline re-review of the failed real plan. No AWS calls, refresh, or apply."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location("keyplan",Path(__file__).with_name("stage6-s3-state-key-plan.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ready,draft,native,scope,require=m.ready,m.draft,m.native,m.scope,m.require
ORIGINAL_FILES={"terraform-cli.tfrc","approved-inputs.tfvars.json","state-key.tfplan"}|{
    label+"."+suffix for label in ("version","workspace","validate","plan","show") for suffix in ("stdout","stderr")}


def saved_inventory(folder):
    files=list(folder.iterdir())
    require({f.name for f in files}==ORIGINAL_FILES
            and all(f.is_file() and not f.is_symlink() for f in files),
            "Unexpected failed plan evidence inventory; preserve original evidence")
    return {f.name:m.sha(f.read_bytes()) for f in files}


def version_guard(v):
    require(re.fullmatch(r"1\.17\.(?:[2-9]|[1-9][0-9]+)",v["terraform_version"])
            and v.get("provider_selections",{}).get("registry.terraform.io/hashicorp/aws")=="6.75.0",
            "Unexpected pinned Terraform/provider")


def main():
    require(len(sys.argv)==9,"Usage: STAGE6_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DIR PROWLER_DIR S3_DRAFT_DIR READINESS_DIR FAILED_PLAN_DIR")
    private=Path.home()/".local/share/project1-security"
    s=native.preflight(sys.argv[1:5],private)
    p,r,scan_sha=draft.load_evidence(s,Path(sys.argv[5]),private)
    selected=draft.classify(s,p,r)
    draft_sha=ready.check_saved_draft(Path(sys.argv[6]),private,selected,scan_sha)
    baseline_sha=m.readiness_report(Path(sys.argv[7]),private,draft_sha)
    account,bucket=selected["account"],selected["state"]
    original=scope.checked_folder(Path(sys.argv[8]),private,"stage6-s3-state-key-plan-")
    hashes=saved_inventory(original)
    inputs=json.loads((original/"approved-inputs.tfvars.json").read_text())
    require(set(inputs)=={"expected_account_id","state_bucket_name",m.VAR}
            and inputs["expected_account_id"]==account and inputs["state_bucket_name"]==bucket,
            "Saved inputs do not match archived Project 1")
    owner=inputs[m.VAR]
    m.key_policy(account,bucket,owner)
    prior_version=json.loads((original/"version.stdout").read_text());version_guard(prior_version)
    v=json.loads((original/"validate.stdout").read_text())
    require(v.get("valid") is True and v.get("error_count")==v.get("warning_count")==0
            and (original/"workspace.stdout").read_text().strip()=="default",
            "Saved validation or workspace differs")
    repo=Path(__file__).resolve().parents[2];boot=repo/"automation/terraform/bootstrap"
    statepath=boot/"terraform.tfstate";backend=repo/"automation/terraform/workload/.terraform/terraform.tfstate"
    require(all(f.is_file() and not f.is_symlink() for f in (statepath,backend)),
            "Local bootstrap state or backend metadata missing")
    rawstate=statepath.read_bytes();rawbackend=backend.read_bytes();current=json.loads(rawstate)
    drift=scope.checked_folder(Path(sys.argv[3]),private,"final-drift-")
    archived=scope.digest_entry(drift,"bootstrap-before.tfstate","state-checksums.txt")
    ready.local_state_guard(archived,current,json.loads(rawbackend),bucket)
    def git(*args):
        q=subprocess.run(["git",*args],cwd=repo,capture_output=True,timeout=30)
        require(q.returncode==0,"Git source verification failed");return q.stdout.decode().strip()
    require(git("branch","--show-current")=="feature/terraform-docker-automation"
            and not git("status","--porcelain"),"Expected clean project feature branch")
    rel=boot.relative_to(repo).as_posix()
    tracked=[Path(x).name for x in git("ls-files","--",rel+"/").splitlines() if str(Path(x).parent)==rel]
    m.source_guard(boot,tracked)
    print("Exact archives, saved input identity, local state lineage and source checks: PASS",flush=True)
    print("Re-decode existing saved plan locally; no plan/refresh, AWS APIs, resource modifications or apply.",flush=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="stage6-key-plan-offline-",dir=private) as tmp:
        tmp=Path(tmp);empty=tmp/"empty-aws";empty.touch()
        cli=tmp/"terraform.tfrc";cli.write_text("disable_checkpoint = true\n")
        env={k:v for k,v in os.environ.items() if not k.startswith(("AWS_","TF_","TERRAFORM_","CHECKPOINT_"))}
        env.update(HOME=str(tmp),TF_CLI_CONFIG_FILE=str(cli),TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1",
                   AWS_EC2_METADATA_DISABLED="true",AWS_CONFIG_FILE=str(empty),AWS_SHARED_CREDENTIALS_FILE=str(empty))
        def run(*args):
            q=subprocess.run(["terraform","-chdir="+str(boot),*args],env=env,capture_output=True,timeout=120)
            require(q.returncode==0,"Local Terraform plan decoding failed; no need to run a new AWS plan")
            return q.stdout
        version=json.loads(run("version","-json"));version_guard(version)
        require(version["terraform_version"]==prior_version["terraform_version"],"Terraform version changed")
        plan=json.loads(run("show","-json",str(original/"state-key.tfplan")))
    require(plan==json.loads((original/"show.stdout").read_text()),"Saved binary plan JSON differs from original output")
    result=m.review_lifecycle_mirror(plan,current,bucket)
    print("Observed one legacy bucket lifecycle mirror difference; exact separate 7-day incomplete-upload rule unchanged.",flush=True)
    m.verify_plan(plan,current,account,bucket,owner,review_exact_mirror=True)
    identity_source=m.caller_identity_evidence(plan,account,owner)
    print("Exact provider caller and key precondition: PASS; evidence source:",identity_source,flush=True)
    require(saved_inventory(original)==hashes and statepath.read_bytes()==rawstate
            and backend.read_bytes()==rawbackend,"Private evidence or local state changed during review")
    m.source_guard(boot,tracked)
    out=Path(tempfile.mkdtemp(prefix="stage6-s3-state-key-review-",dir=private))
    summary={**result,"baseline_sha256":baseline_sha,"source_plan_folder":original.name,
             "original_plan_files_sha256":hashes,"bootstrap_state_sha256":m.sha(rawstate),
             "backend_metadata_sha256":m.sha(rawbackend),"bootstrap_source":m.SOURCE,
             "commit":git("rev-parse","HEAD"),"key_creates":1,"existing_noops":8,"updates":0,"deletes":0,
             "saved_plan_decoded_and_matched":True,"original_manifest_preexisted":False,
             "historical_plan_only":True,"provider_identity_source":identity_source,
             "provider_identity_exact":True,"caller_precondition_pass":True,
             "aws_reads":0,"aws_mutations":False,
             "kms_live_permissions_verified":False,"apply":False,"formal_acceptance":False}
    (out/"results.json").write_text(json.dumps(summary,indent=2)+"\n")
    (out/"checksums.txt").write_text(m.sha((out/"results.json").read_bytes())+"  results.json\n")
    print("Private review evidence directory:",out)
    print("Actual saved plan: one KMS create, eight no-ops; zero planned updates/deletes; one reviewed metadata drift.")
    print("Exact key scope, tags, policy and caller checks: PASS (plan only).")
    print("SAVED PLAN REVIEW PASS. Original failed output preserved. Zero AWS calls, no apply. Fresh cost/owner approval and current plan acceptance pending.")


if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as e:
        print("BLOCKED:",str(e) if type(e) is ValueError else type(e).__name__,"; preserve original private evidence. No AWS calls or apply.",file=sys.stderr)
        sys.exit(1)
