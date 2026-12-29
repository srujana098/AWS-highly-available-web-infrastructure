"""Strict project-only KMS, CloudWatch Logs, WAFv2 and ELBv2 Prowler check evaluation.
No Prowler discovery client or AWS credentials in Docker. Ten bounded host reads.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("ecs", Path(__file__).with_name("stage6-prowler-ecs-projection.py"))
ecs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ecs)
native, require, PIN, VERSION = ecs.native, ecs.require, ecs.PIN, ecs.VERSION
REGION = "us-east-1"
SERVICE_SHA = {
    "kms": "b1c3ba388bb8d0cbecf5a8d1b5e6214acfff4c11",
    "cloudwatch": "fa2783cb143aa3e72cc840a7b348dff4449bb5a7",
    "elbv2": "e2d9bd36821122adf78936b8ca5846be44588f2e",
    "wafv2": "092280d5298b6d0b195b43af64c640600dc75bf5",
}
CHECKS = {
    "kms_cmk_rotation_enabled": ("kms", "2e5b05e60f2a0dd177955a237e25167ab962fb48"),
    "kms_cmk_are_used": ("kms", "5241ce133181284edbcea06823b0243691552daf"),
    "kms_key_not_publicly_accessible": ("kms", "011760ac030a3f89c0551cb93f36e1d9bc7c79b4"),
    "cloudwatch_log_group_kms_encryption_enabled": ("cloudwatch", "1ca9fdf212871b4f5978cf3a3ed2f5ee21461c04"),
    "cloudwatch_log_group_retention_policy_specific_days_enabled": ("cloudwatch", "2eb6d5bffc8c86a8c851ad6e1567b9e438d40c5e"),
    "elbv2_deletion_protection": ("elbv2", "c2c55149bca4ba9ab1fc4e9c0c46265da1298a0f"),
    "elbv2_is_in_multiple_az": ("elbv2", "ea4a311ef9ae490af7ea6e167ce5d5a560403a4a"),
    "elbv2_insecure_ssl_ciphers": ("elbv2", "55e98b1427932750fb3bd210911bd2a70e902f15"),
    "elbv2_logging_enabled": ("elbv2", "a22d645b14206c0d8d1fcce5958eee35edb27c0d"),
    "elbv2_desync_mitigation_mode": ("elbv2", "a80b20d524b9162599c7a9a861b193da988f2894"),
    "elbv2_waf_acl_attached": ("elbv2", "a89c88bb6c9a9f0fd13efb80cd2c6063a04f2c8d"),
    "wafv2_webacl_logging_enabled": ("wafv2", "83807664c336d8a76b32724510f83d6a2b57e15f"),
    "wafv2_webacl_with_rules": ("wafv2", "ce94b9fa74ff4753b6060a20e38f721df3064670"),
    "wafv2_webacl_rule_logging_enabled": ("wafv2", "b2d0022a979a8aa425ba5cc03ac5c60717712b84"),
}
POLICY_SHA = "302923889d541353bee77109354b4365094c7fda"


def scope(s):
    a, values = s["account"], s["values"]
    key = values["aws_kms_key.logs"]["arn"]
    lb = s["lb"]
    waf = s["acl"]["ARN"]
    groups = sorted(s["groups"])
    require(re.fullmatch(r"[0-9]{12}", a)
            and re.fullmatch(f"arn:aws:kms:{REGION}:{a}:key/[0-9a-f-]+", key)
            and re.fullmatch(f"arn:aws:elasticloadbalancing:{REGION}:{a}:loadbalancer/app/project1-container-web/[0-9a-f]+", lb)
            and re.fullmatch(f"arn:aws:wafv2:{REGION}:{a}:regional/webacl/[^/]+/[0-9a-f-]+", waf)
            and set(groups) == {"/ecs/project1-secure-apache", "/vpc/project1-rejected", "aws-waf-logs-project1"},
            "Reviewed project scope differs")
    return a, key, lb, waf, groups


def kms_projection(data, rotation, policy, arn):
    require(data["Arn"] == arn and data["KeyId"] == arn.rsplit("/",1)[1]
            and data["KeyManager"] == "CUSTOMER" and data["KeySpec"] == "SYMMETRIC_DEFAULT"
            and data["KeyUsage"] == "ENCRYPT_DECRYPT" and isinstance(data["KeyState"], str)
            and type(rotation["KeyRotationEnabled"]) is bool and type(data["MultiRegion"]) is bool,
            "Exact customer-managed symmetric key metadata differs")
    decoded = json.loads(policy["Policy"])
    require(isinstance(decoded, dict) and "Statement" in decoded, "KMS policy missing")
    return {"id":data["KeyId"], "arn":arn, "region":REGION, "state":data["KeyState"],
            "manager":data["KeyManager"], "spec":data["KeySpec"], "origin":data["Origin"],
            "rotation_enabled":rotation["KeyRotationEnabled"], "policy":decoded, "multi_region":data["MultiRegion"]}


def logs_projection(data, names, account):
    rows = native.exact_rows(data, "logGroups", "logGroupName", names)
    result = []
    for name in names:
        row = rows[name]
        arn = f"arn:aws:logs:{REGION}:{account}:log-group:{name}:*"
        require(row["arn"] == arn, "Log group identity differs")
        days = row.get("retentionInDays")
        require(days is None or type(days) is int and days > 0, "Retention metadata invalid")
        kms = row.get("kmsKeyId")
        require(kms is None or isinstance(kms,str) and kms.startswith(f"arn:aws:kms:{REGION}:{account}:key/"),
                "Unexpected encryption key scope")
        result.append(dict(arn=arn, name=name, region=REGION, retention_days=days or 0,
                           never_expire=days is None, kms_id=kms))
    return result


def lb_projection(data, listeners, attributes, arn):
    require(data["LoadBalancerArn"] == arn and data["LoadBalancerName"] == "project1-container-web"
            and data["Type"] == "application", "Exact project load balancer differs")
    attrs = {x["Key"]:x["Value"] for x in attributes}
    require(len(attrs)==len(attributes), "Duplicate load balancer attributes")
    for k in ("access_logs.s3.enabled","deletion_protection.enabled","routing.http.drop_invalid_header_fields.enabled"):
        require(attrs[k] in ("true","false"), "Load balancer boolean attribute missing")
    require(attrs["routing.http.desync_mitigation_mode"] in ("monitor","defensive","strictest"),
            "Desync protection mode missing")
    require(len(listeners)==2 and {x["Port"] for x in listeners}=={80,443}
            and all(x["LoadBalancerArn"]==arn and x["Protocol"] in ("HTTP","HTTPS") for x in listeners),
            "Expected exact two project listeners")
    require(any(x["Protocol"]=="HTTPS" for x in listeners), "No HTTPS listener; separate failure review required")
    ls = {}
    for x in listeners:
        require(isinstance(x.get("SslPolicy",""),str), "TLS policy metadata invalid")
        ls[x["ListenerArn"]] = dict(region=REGION,port=x["Port"],protocol=x["Protocol"],
                                     ssl_policy=x.get("SslPolicy",""))
    azs = {z["ZoneName"]:z["SubnetId"] for z in data["AvailabilityZones"]}
    require(len(azs)==len(data["AvailabilityZones"]) and len(azs)>0, "AZ data missing")
    return dict(arn=arn,name=data["LoadBalancerName"],region=REGION,type=data["Type"],scheme=data["Scheme"],
                access_logs=attrs["access_logs.s3.enabled"],deletion_protection=attrs["deletion_protection.enabled"],
                drop_invalid_header_fields=attrs["routing.http.drop_invalid_header_fields.enabled"],
                desync_mitigation_mode=attrs["routing.http.desync_mitigation_mode"],cross_zone_load_balancing=None,
                dns=None,availability_zones=azs,listeners=ls)


def waf_projection(data, logging, arn, lb):
    require(data["ARN"]==arn and data["Id"]==arn.rsplit("/",1)[1]
            and data["Name"]==arn.split("/")[-2] and logging["ResourceArn"]==arn,
            "Exact associated WAF metadata differs")
    rules, groups = [], []
    for row in data["Rules"]:
        metrics = row["VisibilityConfig"]["CloudWatchMetricsEnabled"]
        require(type(metrics) is bool and isinstance(row["Name"],str), "WAF rule metadata missing")
        item = dict(name=row["Name"],cloudwatch_metrics_enabled=metrics)
        (groups if row["Statement"].get("RuleGroupReferenceStatement",{}).get("ARN") else rules).append(item)
    for k in ("PreProcessFirewallManagerRuleGroups","PostProcessFirewallManagerRuleGroups"):
        require(not data.get(k), "Unexpected Firewall Manager group; explicit scope review needed")
    require(isinstance(logging["LogDestinationConfigs"],list), "WAF logging response differs")
    return dict(arn=arn,name=data["Name"],id=data["Id"],region=REGION,albs=[lb],user_pools=[],
                scope="REGIONAL",logging_enabled=bool(logging["LogDestinationConfigs"]),tags=[],
                rules=rules,rule_groups=groups)


def read_projection(read, selected):
    account,key,lb,waf,names=selected
    require(read("sts","get-caller-identity").get("Account")==account, "Account mismatch")
    keys=kms_projection(read("kms","describe-key","--key-id",key)["KeyMetadata"],
                         read("kms","get-key-rotation-status","--key-id",key),
                         read("kms","get-key-policy","--key-id",key,"--policy-name","default"),key)
    logs=logs_projection(read("logs","describe-log-groups","--log-group-identifiers",*names),names,account)
    data=ecs.only(read("elbv2","describe-load-balancers","--load-balancer-arns",lb),
                  "LoadBalancers","LoadBalancerArn",lb)
    balancer=lb_projection(data,read("elbv2","describe-listeners","--load-balancer-arn",lb)["Listeners"],
                          read("elbv2","describe-load-balancer-attributes","--load-balancer-arn",lb)["Attributes"],lb)
    acl=read("wafv2","get-web-acl-for-resource","--resource-arn",lb)["WebACL"]
    require(acl["ARN"]==waf, "Unreviewed WAF association; stop before logging read")
    web=waf_projection(acl,read("wafv2","get-logging-configuration","--resource-arn",waf)["LoggingConfiguration"],waf,lb)
    return dict(account=account,kms=[keys],cloudwatch=logs,elbv2=[balancer],wafv2=[web])


RUNNER=r"""
import copy, hashlib, importlib, importlib.util, json, sys, types
from pathlib import Path
p=json.load(sys.stdin)
prefix="prowler.providers.aws.services."
def source(name,expected):
    spec=importlib.util.find_spec(name)
    assert spec and spec.origin
    raw=Path(spec.origin).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==expected,"Source mismatch"
for service,h in p["service_sha"].items():
    source(prefix+service+"."+service+"_service",h)
source("prowler.lib.check.models",p["models_sha"])
source(prefix+"iam.lib.policy",p["policy_sha"])
for check,(svc,h) in p["checks"].items():
    source(prefix+svc+"."+check+"."+check,h)
from prowler.providers.aws.services.kms.kms_service import Key
from prowler.providers.aws.services.cloudwatch.cloudwatch_service import LogGroup
from prowler.providers.aws.services.elbv2.elbv2_service import LoadBalancerv2
from prowler.providers.aws.services.wafv2.wafv2_service import WebAclv2
models={"kms":Key,"cloudwatch":LogGroup,"elbv2":LoadBalancerv2,"wafv2":WebAclv2}
clients={}
for service,client_name in [("kms","kms_client"),("cloudwatch","logs_client"),("elbv2","elbv2_client"),("wafv2","wafv2_client"),("waf","wafregional_client")]:
    name=prefix+service+"."+client_name
    assert name not in sys.modules
    module=types.ModuleType(name)
    obj=types.SimpleNamespace(audit_config={})
    setattr(module,client_name,obj)
    sys.modules[name]=module
    clients[service]=obj
def load(data):
    for s,m in models.items():
        rows=[m(**x) for x in data[s]]
        val={r.arn:r for r in rows}
        client=clients[s]
        client.audited_account=data["account"]
        setattr(client,{"kms":"keys","cloudwatch":"log_groups","elbv2":"loadbalancersv2","wafv2":"web_acls"}[s],rows if s=="kms" else val)
    # Legacy WAFv1 discovery intentionally excluded; the actual WAFv2 association was read exactly.
    clients["waf"].web_acls={}
def check(k,data):
    svc=p["checks"][k][0]
    load(data)
    impl=importlib.import_module(prefix+svc+"."+k+"."+k)
    rows=getattr(impl,k)().execute()
    expected={x["arn"] for x in data[svc]}
    assert len(rows)==len(expected) and {r.resource_arn for r in rows}==expected
    assert all(r.check_metadata.CheckID==k and r.region=="us-east-1" and not r.muted and r.status in ("PASS","FAIL") for r in rows)
    return {r.resource_arn:r.status for r in rows}
def negative(k):
    # Use a distinct synthetic dummy account; no synthetic findings combined into actual results.
    data=copy.deepcopy(p["project"])
    old=data["account"]
    data=json.loads(json.dumps(data).replace(old,"000000000000"))
    key=data["kms"][0];lb=data["elbv2"][0];wa=data["wafv2"][0]
    key.update(manager="CUSTOMER",state="Enabled",spec="SYMMETRIC_DEFAULT")
    if k=="kms_cmk_rotation_enabled":key["rotation_enabled"]=False
    elif k=="kms_cmk_are_used":key["state"]="Disabled"
    elif k=="kms_key_not_publicly_accessible":key["policy"]={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}]}
    elif k=="cloudwatch_log_group_kms_encryption_enabled":
        for row in data["cloudwatch"]:row["kms_id"]=None
    elif k=="cloudwatch_log_group_retention_policy_specific_days_enabled":
        for row in data["cloudwatch"]:row.update(retention_days=1,never_expire=False)
    elif k=="elbv2_deletion_protection":lb["deletion_protection"]="false"
    elif k=="elbv2_is_in_multiple_az":lb["availability_zones"]={"us-east-1a":"subnet-dummy"}
    elif k=="elbv2_insecure_ssl_ciphers":
        for row in lb["listeners"].values():row.update(protocol="HTTPS",ssl_policy="ELBSecurityPolicy-2016-08")
    elif k=="elbv2_logging_enabled":lb["access_logs"]="false"
    elif k=="elbv2_desync_mitigation_mode":lb.update(desync_mitigation_mode="monitor",drop_invalid_header_fields="false")
    elif k=="elbv2_waf_acl_attached":wa["albs"]=[]
    elif k=="wafv2_webacl_logging_enabled":wa["logging_enabled"]=False
    elif k=="wafv2_webacl_with_rules":wa.update(rules=[],rule_groups=[])
    elif k=="wafv2_webacl_rule_logging_enabled":wa.update(rules=[{"name":"synthetic","cloudwatch_metrics_enabled":False}],rule_groups=[])
    else:raise AssertionError("Unknown check")
    return check(k,data)
neg={k:negative(k) for k in p["checks"]}
assert all(set(v.values())=={"FAIL"} for v in neg.values())
actual={k:check(k,p["project"]) for k in p["checks"]}
print(json.dumps({"actual":actual,"negative_counts":{k:len(v) for k,v in neg.items()},"source_files_matched":len(p["checks"])+len(p["service_sha"])+2}))
"""


def result_guard(result, project):
    require(set(result)=={"actual","negative_counts","source_files_matched"}
            and result["source_files_matched"]==len(CHECKS)+len(SERVICE_SHA)+2
            and set(result["actual"])==set(CHECKS) and set(result["negative_counts"])==set(CHECKS),
            "Unexpected Prowler output inventory")
    for check,(svc,_) in CHECKS.items():
        expected={x["arn"] for x in project[svc]}
        rows=result["actual"][check]
        require(set(rows)==expected and set(rows.values())<={"PASS","FAIL"}
                and result["negative_counts"][check]==len(expected), "Actual/negative result scope differs")
    return result


def run(docker, project):
    payload=dict(project=project,checks=CHECKS,service_sha=SERVICE_SHA,models_sha=ecs.MODELS_SHA,policy_sha=POLICY_SHA)
    name="project1-prowler-batch-"+secrets.token_hex(8)
    try:
        proc=subprocess.run([docker,"run","--rm","-i","--pull=never","--network=none","--cap-drop=ALL",
              "--security-opt=no-new-privileges","--name",name,"--entrypoint","/home/prowler/.venv/bin/python",
              PIN,"-E","-c",RUNNER],input=json.dumps(payload).encode(),capture_output=True,timeout=180)
        require(proc.returncode==0,"Pinned offline Prowler batch execution failed")
        return result_guard(json.loads(proc.stdout.decode().strip().splitlines()[-1]),project)
    finally:
        subprocess.run([docker,"rm","-f",name],capture_output=True,timeout=30)


def main():
    require(len(sys.argv)==5,"Usage: STAGE6_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DIR")
    root=Path.home()/".local/share/project1-security"
    selected=scope(native.preflight(sys.argv[1:],root))
    docker=shutil.which("docker")
    require(docker is not None,"Local Docker unavailable")
    pin=subprocess.run([docker,"image","inspect",PIN,"--format","{{json .RepoDigests}}"],capture_output=True,timeout=30)
    require(pin.returncode==0 and any(v in (PIN,"docker.io/"+PIN) for v in json.loads(pin.stdout)), "Exact cached Prowler image unavailable")
    print("Ten single-attempt read-only calls: identity, exact KMS key, 3 exact log group names in one read, load balancer, listeners, attributes, associated WAF/logging.")
    print("14 original pinned Prowler checks across four service areas; 18 resource-level outcomes. No broad discovery or AWS write.")
    print("Exact selected key policy and projected project metadata go only to network-disabled Docker stdin; no credential transfer or mounts. API reads may be metered.")
    require(input("Type READ-PROJECT1-PROWLER-BATCH to approve: ").strip()=="READ-PROJECT1-PROWLER-BATCH","Owner consent not provided")
    read=native.Reader()
    project=read_projection(read,selected)
    require(read.calls==10,"Read count differs")
    result=run(docker,project)
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="stage6-prowler-security-projection-",dir=root))
    report=dict(result,mode="native_check_logic_on_projected_live_API_metadata",version=VERSION,image=PIN,
                api_reads=read.calls,aws_mutations=False,full_cli_scan=False,formal_acceptance=False)
    for n,obj in (("project-fields.json",project),("results.json",report)):
        (out/n).write_text(json.dumps(obj,indent=2)+"\n")
    (out/"checksums.txt").write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+f.name+"\n" for f in sorted(out.iterdir())))
    print("Private evidence directory:",out)
    total=passed=0
    for k,rows in result["actual"].items():
        n=sum(v=="PASS" for v in rows.values())
        passed+=n;total+=len(rows)
        print(f"{k}: {n}/{len(rows)} PASS" if n==len(rows) else f"{k}: {n}/{len(rows)} PASS; {len(rows)-n} FAIL")
    print(f"Native Prowler selected checks: {passed}/{total} PASS; {total-passed} FAIL; {len(CHECKS)} check IDs.")
    print(f"Source hashes: {result['source_files_matched']}; synthetic failure controls: {sum(result['negative_counts'].values())}/{total} detected")
    print("AWS reads: 10; AWS changes: none. Not full account, effective IAM, all logs, runtime or formal acceptance.")


if __name__=="__main__":
    try:
        main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("BLOCKED:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; keep evidence private. No AWS mutations.",file=sys.stderr)
        sys.exit(1)
