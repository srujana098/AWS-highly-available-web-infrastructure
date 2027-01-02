"""Recheck the already-completed Stage 7 regression evidence without AWS calls.

This is an offline historical evidence check, NOT a new live check or formal
acceptance. The original strict pre-apply/source guards are not replayed against
the later whitespace-formatted bootstrap file.
"""
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent

def module(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE/file)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

r = module("regression", "stage7-final-regression.py")
base = module("stage6_archive", "stage7-archive-preflight.py")
require = r.require
REGRESSION = "stage7-final-regression-6czofpvx"
REGRESSION_COMMIT = "739b5d7a622bc7ee939bc446964ba5ed39e066c3"
BOOT = "automation/terraform/bootstrap/project1-s3-audit.tf"
OLD = "74113dfd5ff7ac1fa0942ea2cfe60adf9c7c4e06"
FORMATTED = "6f5d96d36dc683df22fef422c0e64ee848e794ca"
STAGE6 = "stage6-final-audit-tqsmdv5u"
FINAL = "stage7-cloudtrail-enable-final-review-kk7wcfuk"
DELIVERY = "stage7-cloudtrail-delivery-review-1j2irrgj"
CHAIN = {
    "stage7-budget-final-review-z1s2a53f",
    "stage7-monitoring-enable-final-review-0f5p2125",
    "stage7-monitoring-cloudwatch-delivery-test-oovo_dta",
    "stage7-monitoring-cloudwatch-delivery-receipt-vtingwd5",
    "stage7-monitoring-cloudwatch-restoration-review-ss5xznto",
    "stage7-event-pattern-native-96_9x2m5",
    "stage7-s3-audit-content-review-ca811lwz",
    "stage7-eventbridge-plan-1w098f1s",
    "stage7-eventbridge-plan-bcapt3ot",
    "stage7-eventbridge-plan-d2c72xif",
    "stage7-eventbridge-apply-oawh9xer",
    "stage7-eventbridge-live-review-cutf43d7",
    "stage7-eventbridge-live-retry-6_u2euso",
    "stage7-eventbridge-delivery-test-q23tftli",
    "stage7-eventbridge-enable-plan-ct3dm9m2",
    "stage7-eventbridge-enable-apply-7t3xcog2",
    "stage7-eventbridge-enable-recovery-28lt9e5l",
    "stage7-eventbridge-enable-final-review-6boi069y",
    "stage7-cloudtrail-discovery-acawf42h",
    "stage7-cloudtrail-plan-bq0fnxut",
    "stage7-cloudtrail-apply-ss9cgslp",
    "stage7-cloudtrail-live-review-gwywvrhf",
    "stage7-cloudtrail-live-recovery-z5vsoerv",
    "stage7-cloudtrail-enable-plan-_30o7494",
    "stage7-cloudtrail-enable-apply-k6b899y5",
    FINAL, DELIVERY,
}

def check_regression(j, delivery_j, now):
    require(j["source_commit"]==REGRESSION_COMMIT and j["scope"]==r.SCOPE
            and j["owner_approved"] is True and j["regression_verified"] is True
            and j["state_unchanged_verified"] is True and j["aws_mutations"] is False
            and j["formal_acceptance"] is False and j["aws_reads"]==12
            and j["website_requests"]==2 and j["archived_managed_noops"]==90
            and j["delivery_proof"]=={"files":3,"events":9,"both_buckets":True},
            "Exact completed regression summary differs")
    approved,stamp=r.ep.utc(j["approved_at_utc"]),r.ep.utc(j["observed_at_utc"])
    require(r.ep.utc(delivery_j["observed_at_utc"])<=approved<=stamp<=now, "Regression chronology differs")
    r.time_gate(approved,approved);r.time_gate(stamp,approved)
    require(set(j["archives"])==CHAIN and all(r.sha(z) for z in j["archives"].values()),
            "Regression historical archive inventory differs")
    c=j["checks"]
    require(set(c)=={"workload","scaling","alarms","waf_association","reject_flow_log","http_redirect","https_content"}
            and c["workload"]=={"running":2,"healthy":2,"availability_zones":2,"approved_image":True}
            and all(c[k] is True for k in ("scaling","waf_association","reject_flow_log"))
            and c["alarms"]=={k:"OK" for k in ("project1-healthy-targets-low","project1-memory-high","project1-target-5xx")}
            and c["http_redirect"]=={"status":301,"redirect_verified":True},
            "Archived exact workload/alarms/scaling/WAF/flow/redirect differs")
    h=c["https_content"]
    require(set(h)=={"status","body_sha256","body_bytes","content_verified"}
            and h["status"]==200 and h["content_verified"] is True and r.sha(h["body_sha256"])
            and type(h["body_bytes"]) is int and 0<h["body_bytes"]<=1024*1024,
            "Archived HTTPS result differs")

def verify_chain(root,folder,now):
    folder=r.p.m.scope.checked_folder(folder,root,"stage7-final-regression-")
    marker=root/r.MARKER
    require(folder.name==REGRESSION and marker.is_file() and not marker.is_symlink()
            and marker.read_text().strip()==REGRESSION
            and set(r.p.m.native.complete_manifest(folder))=={"results.json"},
            "Exact regression marker or archive differs")
    j=json.loads((folder/"results.json").read_text())
    require(set(j["archives"])==CHAIN,"Unexpected regression chain")
    count=0
    for name,sha in j["archives"].items():
        require(re.fullmatch(r"stage7-[A-Za-z0-9_-]+",name) and r.sha(sha),"Invalid archive name/hash")
        z=r.p.m.scope.checked_folder(root/name,root,"stage7-")
        manifest=r.p.m.native.complete_manifest(z)
        require(r.p.digest((z/"checksums.txt").read_bytes())==sha,"Historical manifest changed")
        count+=len(manifest)
    d=json.loads((root/DELIVERY/"results.json").read_text())
    f=json.loads((root/FINAL/"results.json").read_text())
    require(d["final_evidence"]==FINAL and d["final_manifest_sha256"]==j["archives"][FINAL]
            and d["archives"]=={k:v for k,v in j["archives"].items() if k!=DELIVERY},
            "CloudTrail delivery chain mismatch")
    r.check_delivery(d,f,now)
    check_regression(j,d,now)
    plan,summary,n=base.read_archive(root/STAGE6,root)
    require(n==71,"Expected exact Stage 6 baseline manifest size")
    base.inspect(plan,summary)
    return count+n

def verify_source(repo, *, retention_reconciled=False, accept_reconciled=False, multiregion_reconciled=False, cloudwatch_reconciled=False, audit_notification_reconciled=False):
    def git(*args):
        result=subprocess.run(["git",*args],cwd=repo,capture_output=True,timeout=30)
        require(result.returncode==0,"Git source check failed")
        return result.stdout
    require(git("branch","--show-current").strip()==b"feature/terraform-docker-automation"
            and not git("status","--porcelain").strip(),"Branch/working tree differs")
    retention="automation/terraform/workload/project1-deployment-events.tf.json"
    flow="automation/terraform/workload/flow-logs-accept.tf"
    key="automation/terraform/workload/log-encryption.tf"
    require(not accept_reconciled or retention_reconciled,"ACCEPT reconciliation requires prior retention reconciliation")
    trail="automation/terraform/workload/project1-cloudtrail-object-audit.tf.json"
    require(not multiregion_reconciled or accept_reconciled,"Multi-region requires all prior reconciliations")
    require(not cloudwatch_reconciled or multiregion_reconciled,"CloudWatch reconciliation requires prior multi-region reconciliation")
    require(not audit_notification_reconciled or cloudwatch_reconciled,"Audit notifications require prior CloudWatch reconciliation")
    if multiregion_reconciled:
        require(r.p.digest(git("show",REGRESSION_COMMIT+":"+trail))=="5f065bbca3bd4b2d95ed343b7eeb93b11c4a17197198c4cc5c59bb5fc3751d29"
            and r.p.digest((repo/trail).read_bytes())==("3f1a7bf897b3a14ebea76acf3c27d952528aab4126fd407d9ab57abd657509bf" if audit_notification_reconciled else "bce795fc6b61522c116929d78b77c369cc22bb8859118193b217e27395f72528" if cloudwatch_reconciled else "5add12b9e7c92030ac2c09ec013df078c4a7ccfb6b1cade9fc0b166ab8627270"),
            "Exact applied multi-region CloudTrail source required")
    expected=sorted([BOOT]+([retention] if retention_reconciled else [])+([flow,key] if accept_reconciled else [])+([trail] if multiregion_reconciled else []))
    require(git("diff","--name-only",REGRESSION_COMMIT,"HEAD","--","automation/terraform").decode().splitlines()==expected,
            "Only exact explicitly reconciled source changes permitted")
    if accept_reconciled:
        old_key=git("show",REGRESSION_COMMIT+":"+key)
        line=b'              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-rejected",\n'
        accepted=old_key.replace(line,line+line.replace(b"project1-rejected",b"project1-accepted"))
        accept_line=line.replace(b"project1-rejected",b"project1-accepted")
        expected_key=accepted.replace(accept_line,accept_line+accept_line.replace(b"/vpc/project1-accepted",b"/aws/cloudtrail/project1-object-audit")) if cloudwatch_reconciled else accepted
        require(old_key.count(line)==1 and (repo/key).read_bytes()==expected_key
            and (not cloudwatch_reconciled or r.p.digest(expected_key)=="57d3c2164baddbfc6b5206c0e0a36cd022ef8ca107364f7ec4868d0231e54b68")
            and r.p.digest((repo/flow).read_bytes())=="9150fe2adf4bd27b5bae730fe0ddb09e9c3158e30a6400c03f115b457bd6d819",
            "Exact verified ACCEPT flow and narrow KMS context source required")
    if retention_reconciled:
        previous=git("show",REGRESSION_COMMIT+":"+retention)
        require(previous.count(b'"retention_in_days": 7,')==1
                and (repo/retention).read_bytes()==previous.replace(b'"retention_in_days": 7,',b'"retention_in_days": 365,'),
                "Only exact verified 7-to-365-day retention reconciliation permitted")
    old=git("show",REGRESSION_COMMIT+":"+BOOT)
    new=(repo/BOOT).read_bytes()
    require(r.p.m.blob_sha(old)==OLD and r.p.m.blob_sha(new)==FORMATTED,
            "Reviewed original/formatted bootstrap source differs")
    # The sole fmt changes are indentation of six consecutive policy lines.
    start=b"      }], [{\n      Effect"
    require(old.count(start)==1,"Original formatting block differs")
    a=old.index(start)
    lines=old[a:].splitlines(keepends=True)
    require(len(lines)>=6 and lines[5].lstrip().startswith(b"Condition ="),"Original six-line fmt block differs")
    block=b"".join(lines[:6]);formatted=b"".join(b"  "+v for v in lines[:6])
    require(old[:a]+formatted+old[a+len(block):]==new,"Formatting is not exact reviewed indentation")

def main():
    require(len(sys.argv)==2,"Pass the exact private Stage 7 regression folder")
    root=Path.home()/".local/share/project1-security"
    repo=HERE.parents[1]
    verify_source(repo)
    count=verify_chain(root,Path(sys.argv[1]),datetime.now(timezone.utc))
    print("STAGE 7 OFFLINE EVIDENCE PASS:",len(CHAIN),"Stage 7 archive manifests and 71 Stage 6 baseline checksums;",count,"total checksummed files.")
    print("90 managed no-ops, both-bucket real CloudTrail event delivery, 2 healthy tasks across 2 AZs, 3 enabled OK alarms, WAF, REJECT flow log, scaling and HTTPS: archived PASS.")
    print("Exact six-line bootstrap formatting only; workload Terraform unchanged since live regression.")
    print("No AWS, Terraform, state download or new deployment; no changed evidence.")
    print("This does not verify current billing, new live conditions, CI exception approval or formal acceptance.")

if __name__=="__main__":
    try:
        main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; preserve private evidence.",file=sys.stderr)
        sys.exit(1)
