"""Reconcile exact five S3 findings and validate a disposable remediation candidate.
No live AWS reads, state migration, plan, apply, policy/key changes or new resources.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

projection=load("stage6-prowler-storage-network-iam")
monitor=load("stage7-monitoring-draft")
native,require=projection.native,projection.require
PREFIX="stage6-prowler-storage-network-iam-"
STATE_KEY="project1_state_kms_key_arn"
DAYS="project1_s3_audit_retention_days"
SINK="aws_s3_bucket.project1_s3_audit"
REGION="us-east-1"
PROJECT="secure-container-infrastructure"

def load_evidence(s,folder,root):
    folder=native.gate.scope.checked_folder(folder,root,PREFIX)
    hashes=native.complete_manifest(folder)
    require(set(hashes)=={"project-fields.json","results.json"},"Unexpected scan evidence inventory")
    project=json.loads((folder/"project-fields.json").read_text())
    report=json.loads((folder/"results.json").read_text())
    require(set(report)=={"actual","negative_counts","source_files_matched","mode","version","image","api_reads",
                         "aws_mutations","full_cli_scan","formal_acceptance"} and
            report["mode"]=="selected_native_check_logic_on_projected_live_API_metadata" and
            report["version"]==projection.VERSION and report["image"]==projection.PIN and report["api_reads"]==29 and
            all(report[k] is False for k in ("aws_mutations","full_cli_scan","formal_acceptance")),"Scan provenance differs")
    selected=projection.scope(s)
    require(project["account"]==selected["account"] and
            {b["name"] for b in project["s3"]}==set(selected["buckets"]) and len(project["s3"])==2 and
            all(b["arn"]=="arn:aws:s3:::"+b["name"] and b["region"]==REGION for b in project["s3"]) and
            project["vpc"]["id"]==selected["vpc"] and
            {r["id"] for r in project["vpc"]["subnets"]}==set(selected["subnets"]) and
            {(r["label"],r["arn"]) for r in project["iam"]}=={(r["label"],r["arn"]) for r in selected["roles"]},
            "Archived Prowler scope differs")
    projection.result_guard({k:report[k] for k in ("actual","negative_counts","source_files_matched")},project)
    return project,report,hashes["results.json"]

def classify(s,project,report):
    account=s["account"]
    state=s["bootstrap"]["aws_s3_bucket"]["bucket"]
    logs=s["values"]["aws_s3_bucket.access_logs"]["bucket"]
    buckets={b["name"]:b for b in project["s3"]}
    require(set(buckets)=={state,logs} and len(project["s3"])==2,"Bucket identity differs")
    st,lb=buckets[state],buckets[logs]
    require(all(b["encryption"]=="AES256" and b["logging"] is False and
                b["versioning"] is True and b["versioning_retrieved"] is True and
                set(b["public_access_block"])==set(projection.BLOCK_FIELDS.values()) and
                all(b["public_access_block"].values()) for b in (st,lb)),"Bucket control metadata differs")
    require(native.policy_equal(st["policy"],s["bootstrap"]["aws_s3_bucket_policy"]["policy"])
            and native.policy_equal(lb["policy"],s["values"]["aws_s3_bucket_policy.access_logs"]["policy"]),
            "Policy differs from archived baseline; no compatibility conclusion")
    def deny(arn,service_exception):
        conditions={"aws:SecureTransport":"false"}
        if service_exception:conditions["aws:PrincipalIsAWSService"]="false"
        return {"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":[arn,arn+"/*"],
                "Condition":{"Bool":conditions}}
    def statements(b):
        require(b["policy"].get("Version")=="2012-10-17" and isinstance(b["policy"].get("Statement"),list),
                "Policy version or statement inventory differs")
        return [{k:v for k,v in x.items() if k!="Sid"} for x in b["policy"]["Statement"]]
    wanted_allow={"Effect":"Allow","Principal":{"Service":"logdelivery.elasticloadbalancing.amazonaws.com"},
                  "Action":"s3:PutObject","Resource":lb["arn"]+"/web/AWSLogs/"+account+"/*"}
    require(native.canonical(statements(st))==native.canonical([deny(st["arn"],False)])
            and native.canonical(statements(lb))==native.canonical([wanted_allow,deny(lb["arn"],True)]),
            "Unexpected TLS or delivery policy; review actual policy privately")
    # The reviewed no-op workload plan must reference the exact access-log destination.
    attrs=s["values"]["aws_lb.app"]["access_logs"]
    require(isinstance(attrs,list) and len(attrs)==1 and attrs[0].get("enabled") is True
            and attrs[0].get("bucket")==logs and attrs[0].get("prefix")=="web",
            "Exact archived ALB log delivery configuration not established")
    findings={(k,a) for k,rows in report["actual"].items() for a,v in rows.items() if v=="FAIL"}
    expected={("s3_bucket_kms_encryption",x["arn"]) for x in (st,lb)}
    expected|={("s3_bucket_server_access_logging_enabled",x["arn"]) for x in (st,lb)}
    expected.add(("s3_bucket_secure_transport_policy",lb["arn"]))
    require(findings==expected,"Actual five findings differ")
    return {"account":account,"state":state,"logs":logs,
            "decisions":{"state_kms":"REMEDIATION_CANDIDATE",
                         "alb_log_kms":"AWS_COMPATIBILITY_EXCEPTION_PROPOSED",
                         "alb_log_tls":"AWS_SERVICE_CONDITION_EXCEPTION_PROPOSED",
                         "state_server_logging":"REMEDIATION_CANDIDATE",
                         "alb_log_server_logging":"REMEDIATION_CANDIDATE"}}

def ref(expr):return "${"+expr+"}"

def configuration(selected):
    a,state,logs=(selected[k] for k in ("account","state","logs"))
    require(re.fullmatch(r"[0-9]{12}",a) and state!=logs and
            all(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",b) for b in (state,logs)),
            "Invalid project bucket input")
    tags={"Project":PROJECT,"ManagedBy":"Terraform"}
    bucket,arn=ref(SINK+".id"),ref(SINK+".arn")
    variables={DAYS:{"type":"number","nullable":False,
                    "validation":{"condition":ref(f"var.{DAYS} >= 30 && var.{DAYS} <= 365 && floor(var.{DAYS}) == var.{DAYS}"),
                                  "error_message":"Approve a whole-number retention of 30 through 365 days."}},
               STATE_KEY:{"type":"string","nullable":False,
                    "validation":{"condition":ref(f'can(regex("^arn:aws:kms:{REGION}:{a}:key/([0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}|mrk-[0-9a-f]{{32}})$", var.{STATE_KEY}))'),
                                  "error_message":"Approve an exact regional key ARN after KMS policy and state access review."}}}
    statements=[]
    for source,prefix in ((state,"state/"),(logs,"alb-logs/")):
        statements.append({"Effect":"Allow","Principal":{"Service":"logging.s3.amazonaws.com"},"Action":"s3:PutObject",
                           "Resource":arn+"/"+prefix+"*","Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:s3:::"+source},
                                                                      "StringEquals":{"aws:SourceAccount":a}}})
    statements.append({"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":[arn,arn+"/*"],
                       "Condition":{"Bool":{"aws:SecureTransport":"false","aws:PrincipalIsAWSService":"false"}}})
    name="project1_s3_audit"
    r={
        "aws_s3_bucket":{name:{"bucket_prefix":"project1-s3-access-audit-","force_destroy":False,"tags":tags,
                              "lifecycle":{"prevent_destroy":True}}},
        "aws_s3_bucket_public_access_block":{name:{"bucket":bucket,"block_public_acls":True,"ignore_public_acls":True,
                                                  "block_public_policy":True,"restrict_public_buckets":True}},
        "aws_s3_bucket_ownership_controls":{name:{"bucket":bucket,"rule":{"object_ownership":"BucketOwnerEnforced"}}},
        "aws_s3_bucket_versioning":{name:{"bucket":bucket,"versioning_configuration":{"status":"Enabled"}}},
        "aws_s3_bucket_server_side_encryption_configuration":{
            name:{"bucket":bucket,"rule":{"apply_server_side_encryption_by_default":{"sse_algorithm":"AES256"}}},
            # Existing state encryption configuration, not an authorization to create a duplicate.
            "state_candidate":{"bucket":state,"rule":{"bucket_key_enabled":True,"apply_server_side_encryption_by_default":{
                "sse_algorithm":"aws:kms","kms_master_key_id":ref("var."+STATE_KEY)}}}},
        "aws_s3_bucket_policy":{name:{"bucket":bucket,"policy":json.dumps({"Version":"2012-10-17","Statement":statements}),
                                     "depends_on":["aws_s3_bucket_public_access_block."+name,"aws_s3_bucket_ownership_controls."+name]}},
        "aws_s3_bucket_lifecycle_configuration":{name:{"bucket":bucket,
              "depends_on":["aws_s3_bucket_versioning."+name],
              "rule":{"id":"expire-audit-logs","status":"Enabled","filter":{},
                      "expiration":{"days":ref("var."+DAYS)},
                      "noncurrent_version_expiration":{"noncurrent_days":ref("var."+DAYS)},
                      "abort_incomplete_multipart_upload":{"days_after_initiation":7}}}},
        "aws_s3_bucket_logging":{
            "state_candidate":{"bucket":state,"target_bucket":bucket,"target_prefix":"state/",
                               "depends_on":["aws_s3_bucket_policy."+name,"aws_s3_bucket_server_side_encryption_configuration."+name]},
            "alb_logs_candidate":{"bucket":logs,"target_bucket":bucket,"target_prefix":"alb-logs/",
                                  "depends_on":["aws_s3_bucket_policy."+name,"aws_s3_bucket_server_side_encryption_configuration."+name]}}}
    return {"terraform":{"required_version":">= 1.17.2, < 1.18.0","required_providers":{
                           "aws":{"source":"hashicorp/aws","version":"= 6.75.0"}}},
            "provider":{"aws":{"region":REGION,"allowed_account_ids":[a]}},"variable":variables,"resource":r}

def check_shape(c,s):
    require(c==configuration(s) and "backend" not in c["terraform"] and
            sum(len(v) for v in c["resource"].values())==10 and
            set(c["variable"])=={STATE_KEY,DAYS} and all("default" not in v for v in c["variable"].values()),
            "Unexpected state/remediation scope")
    r=c["resource"]
    require({x["bucket"] for x in r["aws_s3_bucket_logging"].values()}=={s["state"],s["logs"]}
            and all(v["target_bucket"]==ref(SINK+".id") for v in r["aws_s3_bucket_logging"].values())
            and set(r["aws_s3_bucket_server_side_encryption_configuration"])=={"project1_s3_audit","state_candidate"},
            "Logging loop or ALB encryption change detected")

def main():
    require(len(sys.argv)==6,"Usage: STAGE6_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DIR PROWLER_DIR")
    root=Path.home()/".local/share/project1-security"
    s=native.preflight(sys.argv[1:5],root)
    p,report,sha=load_evidence(s,Path(sys.argv[5]),root)
    selected=classify(s,p,report)
    print("Checksummed exact Prowler archive: 28 PASS, 5 FAIL; original results preserved.",flush=True)
    print("STATE bucket: SSE-S3 -> candidate SSE-KMS, no key or backend change yet.")
    print("ALB log bucket: retain SSE-S3 and AWS service-safe TLS denial; two proposed compatibility dispositions, not accepted waivers.")
    print("Both buckets: propose exact separate SSE-S3 server-access-log sink with source ARN/account conditions, no self-logging.")
    print("Three remediation targets; new sink itself must not self-log. Additional costs, state KMS permissions, approved retention and delivery testing pending.")
    print("Ten isolated candidate addresses (nine proposed creates + one existing state encryption update); this is NOT a plan or deployment.")
    workload=Path(__file__).resolve().parents[1]/"terraform"/"workload"
    backend=workload/".terraform"/"terraform.tfstate"
    require(backend.is_file() and not backend.is_symlink(),"Local workload backend metadata missing")
    native.gate.scope.backend_identity(json.loads(backend.read_text()),selected["state"])
    config=configuration(selected)
    result=monitor.local_validate(config,workload,root,shape_check=lambda c:check_shape(c,selected),
                evidence_prefix="stage6-s3-finding-remediation-draft-",
                report_fields={"candidate_resources":10,"proposed_creates":9,"proposed_existing_updates":1,
                               "source_scan_sha256":sha,"decisions":selected["decisions"],
                               "new_log_sink_self_logging":False,"exceptions_approved":False,
                               "aws_reads":0,"active_config_modified":False})
    require(result["warning_count"]==0,"Schema validation warnings require review")
    print("Real isolated pinned Terraform schema validation: PASS; warnings: 0.")
    print("No AWS calls, active Terraform changes, key usage, plan or apply. All five original findings remain recorded.")
    print("Next: cost/retention choice, state KMS and split-root migration plan; Stage 7 CloudTrail object auditing remains separate.")

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("BLOCKED:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; keep evidence private.",file=sys.stderr)
        sys.exit(1)
