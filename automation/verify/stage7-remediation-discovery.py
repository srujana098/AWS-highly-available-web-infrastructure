"""Fresh bounded read-only Stage 7 remediation discovery, not acceptance."""
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import importlib.util

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("closeout", HERE/"stage7-closeout-evidence.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
r, p, require = c.r, c.r.p, c.require
budget = c.module("budget_recover_discovery", "stage7-budget-recover.py")
APPROVAL = "READ-PROJECT1-STAGE7-REMEDIATION"
MARKER = "stage7-remediation-discovery-attempt.txt"
START = datetime(2027, 1, 1, 18, 30, tzinfo=timezone.utc)
END = datetime(2027, 1, 2, 18, 30, tzinfo=timezone.utc)
OPS = {("sts","get-caller-identity"), ("s3api","head-object"),
       ("budgets","describe-budget"), ("budgets","describe-notifications-for-budget"),
       ("budgets","describe-subscribers-for-notification"), ("ecs","describe-clusters"),
       ("guardduty","list-detectors"), ("guardduty","get-detector"),
       ("ce","get-cost-and-usage")}
MAX_READS = 13

def time_gate(now, approved=None):
    require(START <= now < END, "Jan 2 IST discovery approval window expired")
    if approved is not None:
        require(approved <= now and (now-approved).total_seconds() <= 3600,
                "Discovery approval expired")

def amount(row):
    require(isinstance(row,dict) and row.get("Unit") == "USD", "Unexpected cost currency")
    value = Decimal(str(row["Amount"]))
    require(value.is_finite(), "Invalid cost amount")
    return value

def cost_summary(response):
    require(not response.get("NextPageToken"), "Cost page incomplete; no pagination or retry")
    periods = response["ResultsByTime"]
    require(isinstance(periods,list) and len(periods) <= 1, "Unexpected cost period count")
    if not periods:
        return {"available":False}
    row = periods[0]
    require(row["TimePeriod"] == {"Start":"2027-01-01","End":"2027-01-02"}
            and type(row.get("Estimated")) is bool, "Unexpected cost period/estimate flag")
    groups = row["Groups"]
    if not groups:
        return {"available":False,"estimated":row["Estimated"]}
    require(response.get("GroupDefinitions") == [{"Type":"TAG","Key":"Project"}],
            "Unexpected cost grouping")
    values = {}
    for group in groups:
        keys = group["Keys"]
        require(len(keys)==1 and isinstance(keys[0],str) and keys[0].startswith("Project$")
                and keys[0] not in values, "Unexpected or duplicate cost group")
        values[keys[0]] = amount(group["Metrics"]["UnblendedCost"])
    return {"available":True,"estimated":row["Estimated"],
            "account_before_credit_refund_usd":str(sum(values.values())),
            "project1_tagged_usd":str(values.get("Project$"+p.PROJECT,Decimal(0))),
            "untagged_usd":str(values.get("Project$",Decimal(0))),
            "project1_tag_returned":"Project$"+p.PROJECT in values,
            "complete_final_invoice":False}

def detector_summary(response):
    require(response.get("Status") in ("ENABLED","DISABLED"), "Unexpected detector status")
    features = response.get("Features",[])
    require(isinstance(features,list) and all(isinstance(z,dict) and isinstance(z.get("Name"),str)
            and z.get("Status") in ("ENABLED","DISABLED") for z in features)
            and len({z["Name"] for z in features}) == len(features), "Invalid detector features")
    relevant = {"RUNTIME_MONITORING","EKS_RUNTIME_MONITORING","S3_DATA_EVENTS"}
    result = {"exists":True,"status":response["Status"],"runtime_features":{}}
    for z in features:
        if z["Name"] in relevant:
            extra = z.get("AdditionalConfiguration",[])
            require(isinstance(extra,list) and all(isinstance(x,dict) and isinstance(x.get("Name"),str)
                    and x.get("Status") in ("ENABLED","DISABLED") for x in extra), "Invalid runtime configuration")
            selected = {x["Name"]:x["Status"] for x in extra if x["Name"]=="ECS_FARGATE_AGENT_MANAGEMENT"}
            result["runtime_features"][z["Name"]] = {"status":z["Status"],"ecs_fargate_agent":selected}
    return result

def main():
    require(len(sys.argv)==2,"Pass the exact private Stage 7 regression evidence folder")
    root = Path.home()/".local/share/project1-security"
    repo = HERE.parents[1]
    now = lambda: datetime.now(timezone.utc)
    time_gate(now())
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob("stage7-remediation-discovery-*")),
                "Prior or uncertain discovery; preserve evidence")
    no_attempt()
    c.verify_source(repo)
    count=c.verify_chain(root,Path(sys.argv[1]),now())
    final=root/c.FINAL
    load=lambda filename:json.loads((final/filename).read_text())
    inputs=load("approved-workload.tfvars.json")
    owner=load("identity.stdout"); account=owner["Account"]
    require(re.fullmatch(r"[0-9]{12}",account) and inputs.get("expected_account_id")==account,
            "Archived account differs")
    bucket=inputs["stage7_cloudtrail_state_bucket"]
    require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",bucket), "Invalid archived state bucket")
    head=load("state-head-after.stdout"); key=head["SSEKMSKeyId"]
    require(key.startswith("arn:aws:kms:"+p.REGION+":"+account+":key/"), "Archived state encryption key differs")
    rows=r.ca.canonical_values(load("canonical-enabled.stdout"))
    require(len(rows)==90, "Expected 90 archived workload resource identities")
    cluster=rows["aws_ecs_cluster.app"]["arn"]
    require(cluster.startswith("arn:aws:ecs:"+p.REGION+":"+account+":cluster/"), "Archived cluster scope differs")
    email=inputs["stage7_budget_email"]
    require(isinstance(email,str) and "@" in email,"Approved private budget subscriber missing")
    env={k:v for k,v in os.environ.items() if not k.startswith(("TF_","TERRAFORM_","CHECKPOINT_","AWS_ENDPOINT_URL"))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS="1", AWS_PAGER="",
               AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
    def git(*args):
        result=subprocess.run(["git",*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(result.returncode==0,"Git read failed")
        return result.stdout.decode().strip()
    commit=git("rev-parse","HEAD")
    require(sys.stdin.isatty(),"Use interactive terminal")
    print("OFFLINE EVIDENCE PASS:",count,"checksummed files; historical 90 managed no-ops.")
    print("Read ONLY: same Project 1 state metadata, exact budget + four subscribers, exact ECS cluster;")
    print("regional account GuardDuty detector/features metadata only; one Jan 1 UTC cost group query.")
    print("At most 13 direct reads, including one Cost Explorer API request (USD 0.01 at listed rate).")
    print("No raw cost groups, subscriber emails, account identifiers or state contents retained.")
    print("Same INR 4000 estimate, NOT a cap. No new recurring costs/services, Terraform, deployment, or Project 2 changes.")
    print("Jan 1 data may be incomplete/estimated; this does not prove invoice or budget email receipt.")
    require(input("Type "+APPROVAL+" to approve: ").strip()==APPROVAL,"Owner declined")
    approved=now();time_gate(approved,approved);no_attempt();c.verify_source(repo)
    require(git("rev-parse","HEAD")==commit,"Source changed")
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="stage7-remediation-discovery-",dir=root))
    print("Private remediation discovery evidence directory:",out,flush=True)
    report={"source_commit":commit,"approved_at_utc":approved.isoformat(),
            "regression_manifest_sha256":p.digest((root/c.REGRESSION/"checksums.txt").read_bytes()),
            "offline_files":count,"discovery_verified":False,"state_unchanged_verified":False,
            "aws_mutations":False,"formal_acceptance":False,"budget_email_delivery_verified":False,
            "checks":{}}
    reads=0
    def aws(service,op,*args):
        nonlocal reads
        time_gate(now(),approved)
        reads+=1
        require(reads<=MAX_READS and (service,op) in OPS,"Unexpected read scope")
        result=subprocess.run(["aws",service,op,*args,"--region",p.REGION,"--output","json","--no-cli-pager",
              "--no-paginate","--color","off","--cli-connect-timeout","10","--cli-read-timeout","20"],
              cwd=repo,env=env,capture_output=True,timeout=60)
        require(result.returncode==0,"Scoped AWS read failed: "+op+"; no retry")
        return json.loads(result.stdout)
    def state_head():
        return aws("s3api","head-object","--bucket",bucket,"--key",p.STATE_PATH,"--expected-bucket-owner",account)
    def bud(op,*args):
        return aws("budgets",op,"--account-id",account,"--budget-name",p.NAME,*args)
    try:
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:
            f.write(out.name+"\n");f.flush();os.fsync(f.fileno())
        identity=aws("sts","get-caller-identity")
        require(identity["Account"]==account and identity["Arn"]==owner["Arn"],"Operator differs")
        p.verify_head(head,state_head(),key)
        v=bud("describe-budget");budget.a.verify_live_budget(v)
        notifications=bud("describe-notifications-for-budget")
        _,missing=budget.optional_notification_type(notifications)
        statuses={}
        for row in notifications["Notifications"]:
            req={k:row[k] for k in ("NotificationType","ComparisonOperator","Threshold")}
            req["ThresholdType"]="PERCENTAGE"
            budget.a.verify_subscribers(bud("describe-subscribers-for-notification","--notification",json.dumps(req)),email)
            status=row.get("NotificationState")
            require(status in (None,"OK","ALARM"),"Unknown budget notification state")
            statuses[row["NotificationType"]+"_"+str(row["Threshold"])]=status
        spend=v["Budget"].get("CalculatedSpend",{})
        report["checks"]["budget"]={"configured":True,"subscriber_count":4,"threshold_type_omitted_count":missing,
            "notification_states":statuses,"actual_usd":str(amount(spend["ActualSpend"])) if "ActualSpend" in spend else None,
            "forecast_usd":str(amount(spend["ForecastedSpend"])) if "ForecastedSpend" in spend else None}
        ecs=aws("ecs","describe-clusters","--clusters",cluster,"--include","TAGS")
        require(not ecs.get("failures") and len(ecs["clusters"])==1 and ecs["clusters"][0]["clusterArn"]==cluster
                and ecs["clusters"][0]["status"]=="ACTIVE","Exact ECS cluster differs")
        tags={z["key"]:z["value"] for z in ecs["clusters"][0].get("tags",[])}
        guard=tags.get("GuardDutyManaged")
        report["checks"]["cluster"]={"active":True,"guardduty_managed_tag":guard if guard in ("true","false") else ("absent" if guard is None else "other")}
        detectors=aws("guardduty","list-detectors")
        ids=detectors["DetectorIds"]
        require(not detectors.get("NextToken") and len(ids)<=1,"Unexpected regional detector inventory")
        if ids:
            require(re.fullmatch(r"[0-9a-fA-F]{32}",ids[0]), "Unexpected detector ID")
            report["checks"]["guardduty"]=detector_summary(aws("guardduty","get-detector","--detector-id",ids[0]))
        else:
            report["checks"]["guardduty"]={"exists":False}
        cost=aws("ce","get-cost-and-usage","--time-period","Start=2027-01-01,End=2027-01-02",
                 "--granularity","DAILY","--metrics","UnblendedCost","--group-by","Type=TAG,Key=Project",
                 "--filter",json.dumps({"Not":{"Dimensions":{"Key":"RECORD_TYPE","Values":["Credit","Refund"]}}}))
        report["checks"]["cost"]=cost_summary(cost)
        p.verify_head(head,state_head(),key)
        c.verify_source(repo);require(git("rev-parse","HEAD")==commit,"Source changed")
        require(reads in (12,13),"Unexpected final read count")
        time_gate(now(),approved)
        report.update(discovery_verified=True,state_unchanged_verified=True)
        print("STAGE 7 REMEDIATION DISCOVERY PASS: historical evidence and protected state unchanged.")
        print(json.dumps(report["checks"],indent=2))
        print("Budget email receipt and final bill remain unverified. No AWS mutations or acceptance.")
    finally:
        report.update(aws_reads=reads,observed_at_utc=now().isoformat())
        r.d.seal(out,report)

if __name__=="__main__":
    try:
        main()
    except (ValueError,KeyError,TypeError,IndexError,InvalidOperation,OSError,subprocess.SubprocessError) as exc:
        print("STOP:",str(exc) if type(exc) is ValueError else type(exc).__name__,
              "; preserve private evidence; no repeat or apply.",file=sys.stderr)
        sys.exit(1)
