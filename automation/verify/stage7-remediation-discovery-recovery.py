"""One separately approved read-only diagnosis after the exact interrupted discovery."""
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("discovery",HERE/"stage7-remediation-discovery.py")
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
c,r,p,require=d.c,d.r,d.p,d.require
ORIGINAL="stage7-remediation-discovery-shw5nei2"
COMMIT="07ed36e9a723350ddcbef2995e0de901507794aa"
MARKER="stage7-remediation-recovery-attempt.txt"
APPROVAL="CHECK-PROJECT1-GUARDDUTY-AND-BILL"
OPS={("sts","get-caller-identity"),("s3api","head-object"),("guardduty","list-detectors"),
     ("guardduty","get-detector"),("ce","get-cost-and-usage")}

def error_kind(raw):
    """Only a fixed category may leave the process; never publish error text."""
    s=raw.decode("utf-8","replace").lower()
    if any(t in s for t in ("accessdenied","access denied","not authorized","unauthorizedoperation","forbiddenexception","forbidden")):
        return "PERMISSION_DENIED"
    if any(t in s for t in ("expiredtoken","invalidclienttokenid","unrecognizedclient","unable to locate credentials","invalidsignature","invalid security token")):
        return "CREDENTIAL_ERROR"
    if any(t in s for t in ("invalid choice","unknown options","usage: aws","invalid argument","not recognized")):
        return "CLI_ARGUMENT_ERROR"
    if any(t in s for t in ("could not connect","connection","timed out","timeout","ssl validation failed","endpoint")):
        return "NETWORK_OR_ENDPOINT_ERROR"
    if any(t in s for t in ("throttl","toomanyrequests","serviceunavailable","internalserver","internal failure")):
        return "AWS_TRANSIENT_ERROR"
    if "dataunavailable" in s or "data unavailable" in s:
        return "COST_DATA_UNAVAILABLE"
    return "OTHER_AWS_READ_ERROR"

def verify_partial(j, expected_manifest, files, now):
    require(j.get("source_commit")==COMMIT and j.get("offline_files")==files==862
            and j.get("regression_manifest_sha256")==expected_manifest
            and (j.get("aws_reads"),j.get("discovery_verified"),j.get("state_unchanged_verified"),
                 j.get("aws_mutations"),j.get("formal_acceptance"),j.get("budget_email_delivery_verified"))
                ==(10,False,False,False,False,False),
            "Original interrupted discovery journal differs")
    approved=r.ep.utc(j["approved_at_utc"]);stamp=r.ep.utc(j["observed_at_utc"])
    d.time_gate(approved,approved);d.time_gate(stamp,approved)
    require(approved<=stamp<=now,"Original journal dates differ")
    checks=j["checks"]
    require(set(checks)=={"budget","cluster"},"Unexpected completed read inventory")
    b=checks["budget"]
    require(set(b)=={"configured","subscriber_count","threshold_type_omitted_count","notification_states","actual_usd","forecast_usd"}
            and b["configured"] is True and b["subscriber_count"]==4
            and type(b["threshold_type_omitted_count"]) is int and 0<=b["threshold_type_omitted_count"]<=4
            and {k.replace(".0","") for k in b["notification_states"]}=={"ACTUAL_50","ACTUAL_80","ACTUAL_100","FORECASTED_100"}
            and len(b["notification_states"])==4 and all(x in (None,"OK","ALARM") for x in b["notification_states"].values()),
            "Original budget check differs")
    for k in ("actual_usd","forecast_usd"):
        require(b[k] is None or isinstance(b[k],str) and Decimal(b[k]).is_finite(),"Original budget amount differs")
    cluster=checks["cluster"]
    require(set(cluster)=={"active","guardduty_managed_tag"} and cluster["active"] is True
            and cluster["guardduty_managed_tag"] in ("true","false","absent","other"),"Original ECS cluster check differs")
    return checks

def main():
    require(len(sys.argv)==2,"Pass the exact interrupted discovery directory")
    root=Path.home()/".local/share/project1-security";repo=HERE.parents[1]
    now=lambda:datetime.now(timezone.utc)
    d.time_gate(now())
    def no_attempt():
        path=root/MARKER
        require(not path.exists() and not path.is_symlink() and not list(root.glob("stage7-remediation-recovery-*")),
                "Previous or uncertain recovery; preserve evidence")
    no_attempt()
    c.verify_source(repo)
    count=c.verify_chain(root,root/c.REGRESSION,now())
    folder=p.m.scope.checked_folder(Path(sys.argv[1]),root,"stage7-remediation-discovery-")
    marker=root/d.MARKER
    require(folder.name==ORIGINAL and marker.is_file() and not marker.is_symlink()
            and marker.read_text().strip()==ORIGINAL and set(p.m.native.complete_manifest(folder))=={"results.json"},
            "Original exact attempt marker/manifest differs")
    manifest=p.digest((root/c.REGRESSION/"checksums.txt").read_bytes())
    original_hash=p.digest((folder/"checksums.txt").read_bytes())
    partial=verify_partial(json.loads((folder/"results.json").read_text()),manifest,count,now())
    final=root/c.FINAL
    load=lambda f:json.loads((final/f).read_text())
    inputs=load("approved-workload.tfvars.json");owner=load("identity.stdout");account=owner["Account"]
    require(re.fullmatch(r"[0-9]{12}",account) and inputs["expected_account_id"]==account,"Archived account differs")
    bucket=inputs["stage7_cloudtrail_state_bucket"]
    require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",bucket),"Invalid archived bucket")
    head=load("state-head-after.stdout");key=head["SSEKMSKeyId"]
    require(key.startswith("arn:aws:kms:"+p.REGION+":"+account+":key/"),"Archive key differs")
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1",AWS_PAGER="",
               AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
    def git(*args):
        x=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(x.returncode==0,"Git read failed");return x.stdout.decode().strip()
    commit=git("rev-parse","HEAD")
    def guard():
        c.verify_source(repo)
        require(git("rev-parse","HEAD")==commit and set(p.m.native.complete_manifest(folder))=={"results.json"}
                and p.digest((folder/"checksums.txt").read_bytes())==original_hash,
                "Source or original evidence changed")
    require(sys.stdin.isatty(),"Use interactive terminal")
    print("Old proof verified: 862 files. Budget configuration and ECS cluster were already checked.")
    print("Previous security lookup stopped; the exact error was not retained. One fresh read-only diagnosis.")
    print("At most 6 reads: identity, two state metadata checks, GuardDuty status, and one Cost Explorer query (USD 0.01 listed).")
    print("No new resources, permissions, Terraform, deployments or changes to either project.")
    print("Same INR 4000 estimate, not a cap. Billing and budget email may still be unverified.")
    require(input("Type "+APPROVAL+" to approve: ").strip()==APPROVAL,"Owner declined")
    approved=now();d.time_gate(approved,approved);guard();no_attempt()
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="stage7-remediation-recovery-",dir=root))
    print("Private recovery evidence directory:",out,flush=True)
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),"original_evidence":folder.name,
            "original_manifest_sha256":original_hash,"regression_manifest_sha256":manifest,"offline_files":count,
            "archived_checks":partial,"checks":{},"state_unchanged_verified":False,
            "discovery_verified":False,"aws_mutations":False,"formal_acceptance":False,
            "budget_email_delivery_verified":False}
    reads=0;seen=set()
    def aws(service,op,*args,optional=False):
        nonlocal reads
        d.time_gate(now(),approved);reads+=1
        pair=(service,op)
        require(reads<=6 and pair in OPS and (pair==("s3api","head-object") or pair not in seen),"Unexpected/repeated read")
        seen.add(pair)
        try:
            x=subprocess.run(["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager",
                 "--no-paginate","--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],
                 cwd=repo,env=env,capture_output=True,timeout=60)
            if x.returncode!=0:
                error=error_kind(x.stderr)
            else:
                try:return json.loads(x.stdout),None
                except (ValueError,TypeError):error="INVALID_RESPONSE"
        except subprocess.TimeoutExpired:
            error="NETWORK_OR_ENDPOINT_ERROR"
        if optional:return None,error
        raise ValueError("Required read failed: "+op+" ("+error+")")
    def state_head():
        return aws("s3api","head-object","--bucket",bucket,"--key",p.STATE_PATH,"--expected-bucket-owner",account)[0]
    try:
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
        identity,_=aws("sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==owner["Arn"],"Operator differs")
        p.verify_head(head,state_head(),key)
        detectors,error=aws("guardduty","list-detectors",optional=True)
        gd={"verified":False}
        if error is not None:gd["read_error"]=error
        else:
            ids=detectors["DetectorIds"]
            require(not detectors.get("NextToken") and isinstance(ids,list) and len(ids)<=1,"Unexpected regional detector inventory")
            if ids:
                require(re.fullmatch(r"[0-9a-fA-F]{32}",ids[0]),"Invalid detector identifier")
                details,error=aws("guardduty","get-detector","--detector-id",ids[0],optional=True)
                if error is None:gd={"verified":True,**d.detector_summary(details)}
                else:gd={"verified":False,"exists":True,"read_error":error}
            else:gd={"verified":True,"exists":False}
        report["checks"]["guardduty"]=gd
        cost,error=aws("ce","get-cost-and-usage","--time-period","Start=2027-01-01,End=2027-01-02",
            "--granularity","DAILY","--metrics","UnblendedCost","--group-by","Type=TAG,Key=Project",
            "--filter",json.dumps({"Not":{"Dimensions":{"Key":"RECORD_TYPE","Values":["Credit","Refund"]}}}),optional=True)
        report["checks"]["cost"]={"available":False,"read_error":error} if error else d.cost_summary(cost)
        p.verify_head(head,state_head(),key);guard();d.time_gate(now(),approved)
        require(reads in (5,6),"Unexpected read count")
        report["state_unchanged_verified"]=True
        report["discovery_verified"]=gd["verified"] and report["checks"]["cost"]["available"]
        print("PROTECTED STATE UNCHANGED. No AWS writes.")
        print(json.dumps({"old_budget":partial["budget"],"old_cluster":partial["cluster"],**report["checks"]},indent=2))
        print("Discovery complete:",report["discovery_verified"],"; no formal acceptance. Any unavailable check stays OPEN.")
    finally:
        report.update(aws_reads=reads,observed_at_utc=now().isoformat());r.d.seal(out,report)

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,InvalidOperation,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; keep private evidence.",file=sys.stderr);sys.exit(1)
