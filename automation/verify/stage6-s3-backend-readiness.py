"""Exact Project 1 state-encryption migration readiness; no state contents or writes.
Uses completed real schema validation and three explicitly approved AWS reads.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

spec=importlib.util.spec_from_file_location("draft",Path(__file__).with_name("stage6-s3-finding-remediation-draft.py"))
draft=importlib.util.module_from_spec(spec)
spec.loader.exec_module(draft)
native,require=draft.native,draft.require
scope=native.gate.scope
REGION=draft.REGION
STATE_PATH="project1/workload/terraform.tfstate"
EXPECTED_DRAFT={"version.stdout","version.stderr","init.stdout","init.stderr","validate.stdout","validate.stderr","results.json"}

def check_saved_draft(folder,root,selected,scan_sha):
    folder=scope.checked_folder(folder,root,"stage6-s3-finding-remediation-draft-")
    hashes=native.complete_manifest(folder)
    require(set(hashes)==EXPECTED_DRAFT,"Unexpected draft validation evidence inventory")
    r=json.loads((folder/"results.json").read_text())
    config=draft.configuration(selected)
    digest=hashlib.sha256((json.dumps(config,indent=2)+"\n").encode()).hexdigest()
    require(r["draft_sha256"]==digest and r["source_scan_sha256"]==scan_sha and
            r["decisions"]==selected["decisions"] and r["candidate_resources"]==10 and
            r["proposed_creates"]==9 and r["proposed_existing_updates"]==1 and
            r["provider_version"]=="6.75.0" and
            re.fullmatch(r"1\.17\.(?:[2-9]|[1-9][0-9]+)",r["terraform_version"]) and
            r["valid"] is True and r["warning_count"]==0 and r["aws_reads"]==0 and
            all(r[k] is False for k in ("new_log_sink_self_logging","exceptions_approved",
                  "active_config_modified","real_plan","aws_mutations","formal_acceptance")),
            "Saved draft results differ")
    v=json.loads((folder/"validate.stdout").read_text())
    require(v.get("valid") is True and v.get("error_count")==v.get("warning_count")==0,
            "Saved real schema validation differs")
    return hashes["results.json"]

def identity_map(state):
    scope.state_identity(state)
    return {(r["type"],r["name"]):(r["instances"][0]["attributes"].get("id"),
                                  r["instances"][0]["attributes"].get("arn"))
            for r in state["resources"] if r["mode"]=="managed"}

def local_state_guard(archived,current,backend,bucket):
    require(identity_map(archived)==identity_map(current) and
            isinstance(current.get("serial"),int) and current["serial"]>=archived["serial"] and
            current.get("lineage")==archived.get("lineage") and bool(current.get("lineage")),
            "Local bootstrap state lineage or managed identities differ")
    require(not current.get("backend") or current["backend"].get("type")=="local",
            "Unexpected bootstrap state backend")
    scope.backend_identity(backend,bucket)
    c=backend["backend"]["config"]
    require(not c.get("kms_key_id") and not c.get("sse_customer_key"),
            "Workload backend already uses explicit KMS/customer key; review before proceeding")
    require(not any(os.environ.get(k) for k in ("TF_DATA_DIR","TF_WORKSPACE")),
            "Unexpected Terraform data/workspace override")
    return {"bootstrap_lineage_matches":True,"bootstrap_managed_resources":8,"workload_backend_key":"NOT_CONFIGURED"}

def identity_type(obj,account):
    require(obj.get("Account")==account,"AWS account mismatch")
    arn=obj.get("Arn","")
    if re.fullmatch(r"arn:aws:iam::"+account+r":user/[A-Za-z0-9+=,.@_/-]+",arn):
        return "IAM_USER"
    if re.fullmatch(r"arn:aws:sts::"+account+r":assumed-role/[A-Za-z0-9+=,.@_-]+/[A-Za-z0-9+=,.@_-]+",arn):
        return "ASSUMED_ROLE"
    require(False,"Unexpected caller type; do not use root or federated identity for migration")

def read_requests(selected):
    b,a=selected["state"],selected["account"]
    return [("sts","get-caller-identity"),
            ("s3api","get-bucket-encryption","--bucket",b,"--expected-bucket-owner",a),
            ("s3api","head-object","--bucket",b,"--key",STATE_PATH,"--expected-bucket-owner",a)]

class Reader(native.Reader):
    def __init__(self,selected):
        super().__init__()
        self.commands=read_requests(selected)
    def __call__(self,service,op,*args):
        require(self.calls<len(self.commands) and (service,op,*args)==self.commands[self.calls],
                "Unexpected exact state-metadata request")
        old=native.ALLOWED
        try:
            native.ALLOWED={"sts":{"get-caller-identity"},"s3api":{"get-bucket-encryption","head-object"}}
            return super().__call__(service,op,*args)
        finally:native.ALLOWED=old

def review(read,selected):
    requests=read_requests(selected)
    identity=identity_type(read(*requests[0]),selected["account"])
    e=read(*requests[1])
    rules=e["ServerSideEncryptionConfiguration"]["Rules"]
    require(len(rules)==1,"Unexpected state default encryption configuration")
    algo=rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
    require(algo=="AES256","State bucket encryption differs; stop before changing backend")
    h=read(*requests[2])
    require(h.get("ServerSideEncryption")=="AES256" and not h.get("SSEKMSKeyId") and
            isinstance(h.get("ContentLength"),int) and h["ContentLength"]>0 and
            isinstance(h.get("VersionId"),str) and h["VersionId"] not in ("","null") and
            isinstance(h.get("ETag"),str) and bool(h["ETag"]) and not h.get("DeleteMarker"),
            "Exact existing state object's encryption/version metadata differs")
    return {"caller_type":identity,"default_bucket_encryption":"SSE-S3",
            "current_state_object_encryption":"SSE-S3","current_state_object_has_version":True,
            "kms_permissions_verified":False,
            "aws_reads":3,"aws_mutations":False,"state_object_contents_read":False,
            "formal_acceptance":False}

def main():
    require(len(sys.argv)==7,"Usage: STAGE6_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DIR PROWLER_DIR S3_DRAFT_DIR")
    root=Path.home()/".local/share/project1-security"
    s=native.preflight(sys.argv[1:5],root)
    p,r,sha=draft.load_evidence(s,Path(sys.argv[5]),root)
    selected=draft.classify(s,p,r)
    draft_sha=check_saved_draft(Path(sys.argv[6]),root,selected,sha)
    drift=scope.checked_folder(Path(sys.argv[3]),root,"final-drift-")
    archived=scope.digest_entry(drift,"bootstrap-before.tfstate","state-checksums.txt")
    base=Path(__file__).resolve().parents[1]/"terraform"
    boot=base/"bootstrap"/"terraform.tfstate"
    backend=base/"workload"/".terraform"/"terraform.tfstate"
    require(all(f.is_file() and not f.is_symlink() for f in (boot,backend)),"Current bootstrap or workload backend metadata missing")
    local=local_state_guard(archived,json.loads(boot.read_text()),json.loads(backend.read_text()),selected["state"])
    print("Original S3 scan and real schema validation checksums verified; exact current local bootstrap and workload backend match.",flush=True)
    print("Three scoped AWS reads only: caller identity, state bucket default encryption, exact Terraform state object HEAD metadata. No object contents, Project 2, writes, plans or new keys.",flush=True)
    require(input("Type READ-PROJECT1-STATE-METADATA to approve: ").strip()=="READ-PROJECT1-STATE-METADATA","Owner consent not provided")
    reader=Reader(selected)
    result=review(reader,selected)
    require(reader.calls==3,"Unexpected read count")
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="stage6-s3-backend-readiness-",dir=root))
    report={**result,**local,"source_draft_sha256":draft_sha,"observed_at_utc":datetime.now(timezone.utc).isoformat()}
    (out/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    (out/"checksums.txt").write_text(hashlib.sha256((out/"results.json").read_bytes()).hexdigest()+"  results.json\n")
    print("Private evidence directory:",out)
    print("Caller type:",result["caller_type"],"; current state bucket and state object: SSE-S3; version metadata present.")
    print("Workload backend explicit KMS key: NOT_CONFIGURED. Bootstrap: eight existing managed resources, exact lineage and identities.")
    print("STATE MIGRATION BASELINE VERIFIED. No AWS changes, no state object content read; no KMS permission/delivery proof yet.")
    print("Next: exact owner-approved key and policy, saved plan, then test key via a disposable project-only object before changing backend; cost decision remains separate.")

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print("BLOCKED:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; keep evidence private. No AWS mutations.",file=sys.stderr)
        sys.exit(1)
