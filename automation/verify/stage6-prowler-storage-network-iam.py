"""Selected original Prowler S3/VPC/IAM checks on exact Project 1 metadata.
No unfiltered discovery, credentials in Docker, or mutation.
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

spec = importlib.util.spec_from_file_location("batch", Path(__file__).with_name("stage6-prowler-security-projection.py"))
batch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch)
native, require, PIN, VERSION = batch.native, batch.require, batch.PIN, batch.VERSION
REGION = batch.REGION
SERVICE_SHA = {
    "s3": "32c1f67c65350d98b4769e3a78cc52a6a12b3614",
    "vpc": "447870f95d9a46ebae5e800d17384a62bb3be7b6",
    "iam": "718917f766d5841c348d71a72fbe13ac3e951be5",
}
CHECKS = {
    "s3_bucket_default_encryption": ("s3", "00caec593ce494351341b5467b36b8bca82c7cf1"),
    "s3_bucket_kms_encryption": ("s3", "78c2a88a577f37bdcb522fe34ae326b7f45d702a"),
    "s3_bucket_level_public_access_block": ("s3", "d335c4ff8004f1c54c71520d94d143ed36c8d68a"),
    "s3_bucket_public_access": ("s3", "77b83f03cd81d34b3edd150d5763dade4d53ab57"),
    "s3_bucket_policy_public_write_access": ("s3", "5ab17358dc27f5c424a6e84f4a5654206356f5c2"),
    "s3_bucket_secure_transport_policy": ("s3", "c5ff1195a0f8dc9f662f1a7d01f8b9491857f5de"),
    "s3_bucket_server_access_logging_enabled": ("s3", "a500432d62a3cd9ebabcfda8a860a7abc784849f"),
    "s3_bucket_object_versioning": ("s3", "9652d8fa84f809909a5ea23981f3a42812256b5e"),
    "vpc_flow_logs_enabled": ("vpc", "216c9b50e1f75ef0ddf689df3218f87e04e1d1bc"),
    "vpc_subnet_no_public_ip_by_default": ("vpc", "464cce4943b35abe417f357c305986894ddaede3"),
    "iam_role_administratoraccess_policy": ("iam", "2a17b223ebebf8fdeec39cc0aec524bbf8419b7c"),
    "iam_role_cross_service_confused_deputy_prevention": ("iam", "9bde18b53a9d5903f1b48892ec6da0789dd4bd4b"),
    "iam_inline_policy_no_administrative_privileges": ("iam", "83643b709aa71ada3e5204c70841aac9b173b466"),
    "iam_inline_policy_no_full_access_to_kms": ("iam", "b30e71849abaa49a48d0133bd280e036a8e53f13"),
    "iam_inline_policy_no_full_access_to_cloudtrail": ("iam", "125b18d8959ba66fb58575a7169d27d2ab1081b5"),
}
MAX_READS = 29
BLOCK_FIELDS = {"BlockPublicAcls":"block_public_acls", "IgnorePublicAcls":"ignore_public_acls",
                "BlockPublicPolicy":"block_public_policy","RestrictPublicBuckets":"restrict_public_buckets"}
ROLES = ("execution","flow","github_release")

def scope(s):
    a,v=s["account"],s["values"]
    buckets=[s["bootstrap"]["aws_s3_bucket"]["bucket"],v["aws_s3_bucket.access_logs"]["bucket"]]
    require(re.fullmatch(r"[0-9]{12}",a) and len(set(buckets))==2
            and all(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",b) for b in buckets),"Bucket scope differs")
    vpc=v["aws_vpc.app"]["id"]
    subnets=sorted(x["id"] for k,x in v.items() if k.startswith("aws_subnet."))
    tables=sorted(x["id"] for k,x in v.items() if k.startswith("aws_route_table."))
    flow=v["aws_flow_log.app"]["id"]
    require(re.fullmatch(r"vpc-[0-9a-f]+",vpc) and len(set(subnets))==4 and len(set(tables))==3
            and all(re.fullmatch(r"subnet-[0-9a-f]+",i) for i in subnets)
            and all(re.fullmatch(r"rtb-[0-9a-f]+",i) for i in tables)
            and re.fullmatch(r"fl-[0-9a-f]+",flow),"VPC scope differs")
    roles=[]
    for label in ROLES:
        role=v["aws_iam_role."+label]
        policy=v["aws_iam_role_policy."+label]
        require(role["arn"]==f"arn:aws:iam::{a}:role/{role['name']}"
                and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,64}",role["name"])
                and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,128}",policy["name"]),"IAM scope differs")
        roles.append(dict(label=label,name=role["name"],arn=role["arn"],policy=policy["name"]))
    require(len({r["arn"] for r in roles})==3,"IAM inventory differs")
    return dict(account=a,buckets=buckets,vpc=vpc,subnets=subnets,tables=tables,flow=flow,roles=roles)

def policy(value):
    obj=json.loads(value) if isinstance(value,str) else value
    require(isinstance(obj,dict) and (not obj or isinstance(obj.get("Statement"),list)),"Invalid or unexpected policy document")
    return obj

def bucket_projection(name,block,acl,document,encryption,logging,versioning):
    require(set(block)==set(BLOCK_FIELDS) and all(type(v) is bool for v in block.values()),"Incomplete bucket public block")
    rules=encryption["ServerSideEncryptionConfiguration"]["Rules"]
    require(len(rules)==1,"Unexpected encryption configuration")
    algorithm=rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
    require(algorithm in ("AES256","aws:kms","aws:kms:dsse"),"Unknown encryption algorithm")
    grants=[]
    require(isinstance(acl["Grants"],list),"Missing bucket ACL grants")
    for item in acl["Grants"]:
        g=item["Grantee"]
        require(g["Type"] in ("Group","CanonicalUser","AmazonCustomerByEmail")
                and (g["Type"]!="Group" or isinstance(g.get("URI"),str)),"Unknown bucket grant")
        grants.append(dict(type=g["Type"],URI=g.get("URI"),ID=None,display_name=None,permission=item["Permission"]))
    status=versioning.get("Status")
    require(status in (None,"Enabled","Suspended"),"Unexpected versioning status")
    target=logging.get("LoggingEnabled")
    require(target is None or isinstance(target,dict) and bool(target.get("TargetBucket")),"Invalid bucket logging")
    return dict(arn="arn:aws:s3:::"+name,name=name,region=REGION,owner_id=None,owner=None,
                public_access_block={v:block[k] for k,v in BLOCK_FIELDS.items()},acl_grantees=grants,
                policy=policy(document),encryption=algorithm,logging=target is not None,
                logging_target_bucket=None,ownership=None,versioning=status=="Enabled",versioning_retrieved=True)

def vpc_projection(s,data,subnets,tables,flows):
    a,vpc=s["account"],s["vpc"]
    row=native.exact_rows(data,"Vpcs","VpcId",[vpc])[vpc]
    require(row["OwnerId"]==a and type(row["IsDefault"]) is bool,"VPC owner differs")
    subs=native.exact_rows(subnets,"Subnets","SubnetId",s["subnets"])
    routes=native.exact_rows(tables,"RouteTables","RouteTableId",s["tables"])
    flow=native.exact_rows(flows,"FlowLogs","FlowLogId",[s["flow"]])[s["flow"]]
    require(flow["ResourceId"]==vpc and all(t["VpcId"]==vpc and t["OwnerId"]==a for t in routes.values()),
            "VPC flow/route scope differs")
    proj=[]
    for i,x in subs.items():
        arn=f"arn:aws:ec2:{REGION}:{a}:subnet/{i}"
        require(x["VpcId"]==vpc and x["OwnerId"]==a and x["SubnetArn"]==arn
                and type(x["MapPublicIpOnLaunch"]) is bool and type(x["DefaultForAz"]) is bool,"Subnet scope differs")
        matched=[t for t in routes.values() if any(q.get("SubnetId")==i for q in t["Associations"])]
        require(len(matched)==1,"Exact explicit route table association differs")
        rs=matched[0]["Routes"]
        def igw(r): return r.get("GatewayId","").startswith("igw-")
        proj.append(dict(arn=arn,id=i,name="",default=x["DefaultForAz"],vpc_id=vpc,
                         cidr_block=x["CidrBlock"],availability_zone=x["AvailabilityZone"],region=REGION,
                         public=any(igw(r) and r.get("DestinationCidrBlock")=="0.0.0.0/0" for r in rs),
                         public_ipv6=any(igw(r) and r.get("DestinationIpv6CidrBlock")=="::/0" for r in rs),
                         nat_gateway=any("NatGatewayId" in r for r in rs),mapPublicIpOnLaunch=x["MapPublicIpOnLaunch"]))
    require(isinstance(flow["FlowLogStatus"],str),"Missing flow status")
    return dict(arn=f"arn:aws:ec2:{REGION}:{a}:vpc/{vpc}",id=vpc,name="",default=row["IsDefault"],
                cidr_block=row["CidrBlock"],region=REGION,subnets=proj,
                flow_log=flow["FlowLogStatus"]=="ACTIVE")

def role_projection(expected,role,attached,inline,doc):
    require(role["Arn"]==expected["arn"] and role["RoleName"]==expected["name"],"Role identity differs")
    require(isinstance(attached,list) and all(isinstance(x.get("PolicyName"),str) and isinstance(x.get("PolicyArn"),str) for x in attached),
            "Incomplete attached-policy metadata")
    require(inline==[expected["policy"]],"Inline policy inventory differs; do not query unreviewed policy")
    require(doc["RoleName"]==expected["name"] and doc["PolicyName"]==expected["policy"],"Inline policy identity differs")
    return dict(label=expected["label"],arn=role["Arn"],name=role["RoleName"],
                assume_role_policy=policy(role["AssumeRolePolicyDocument"]),attached_policies=attached,
                inline_policies=inline,policy=policy(doc["PolicyDocument"]))

def read_projection(read,s):
    a=s["account"]
    require(read("sts","get-caller-identity").get("Account")==a,"Account mismatch")
    bs=[]
    for b in s["buckets"]:
        def get(op): return read("s3api",op,"--bucket",b,"--expected-bucket-owner",a)
        bs.append(bucket_projection(b,get("get-public-access-block")["PublicAccessBlockConfiguration"],
            get("get-bucket-acl"),get("get-bucket-policy")["Policy"],get("get-bucket-encryption"),
            get("get-bucket-logging"),get("get-bucket-versioning")))
    v=vpc_projection(s,read("ec2","describe-vpcs","--vpc-ids",s["vpc"]),
        read("ec2","describe-subnets","--subnet-ids",*s["subnets"]),
        read("ec2","describe-route-tables","--route-table-ids",*s["tables"]),
        read("ec2","describe-flow-logs","--flow-log-ids",s["flow"]))
    roles=[]
    for r in s["roles"]:
        def get(op,*extra): return read("iam",op,"--role-name",r["name"],*extra)
        role=get("get-role")["Role"]
        require(role["Arn"]==r["arn"] and role["RoleName"]==r["name"],"Role identity differs")
        attached=get("list-attached-role-policies")["AttachedPolicies"]
        inline=get("list-role-policies")["PolicyNames"]
        require(inline==[r["policy"]],"Inline policy inventory differs; stop before reading")
        roles.append(role_projection(r,role,attached,inline,get("get-role-policy","--policy-name",r["policy"])))
    return dict(account=a,s3=bs,vpc=v,iam=roles)

def commands(s):
    a=s["account"]
    out=[("sts","get-caller-identity")]
    for b in s["buckets"]:
        out.extend(("s3api",op,"--bucket",b,"--expected-bucket-owner",a) for op in
                   ("get-public-access-block","get-bucket-acl","get-bucket-policy","get-bucket-encryption","get-bucket-logging","get-bucket-versioning"))
    out.extend([("ec2","describe-vpcs","--vpc-ids",s["vpc"]),
                ("ec2","describe-subnets","--subnet-ids",*s["subnets"]),
                ("ec2","describe-route-tables","--route-table-ids",*s["tables"]),
                ("ec2","describe-flow-logs","--flow-log-ids",s["flow"])])
    for r in s["roles"]:
        out.extend(("iam",op,"--role-name",r["name"]) for op in
                   ("get-role","list-attached-role-policies","list-role-policies"))
        out.append(("iam","get-role-policy","--role-name",r["name"],"--policy-name",r["policy"]))
    require(len(out)==MAX_READS,"Read inventory differs")
    return out

class Reader(native.Reader):
    def __init__(self,s):
        super().__init__()
        self.commands=commands(s)

    def __call__(self,service,op,*args):
        require(self.calls<MAX_READS and (service,op,*args)==self.commands[self.calls],
                "Exact ordered project request or call limit")
        self.calls+=1
        proc=subprocess.run(["aws",service,op,*args,"--region",REGION,"--output","json",
                         "--no-cli-pager","--no-paginate","--cli-connect-timeout","10",
                         "--cli-read-timeout","20"],env=self.env,capture_output=True,timeout=45)
        if proc.returncode:
            if service=="s3api" and op=="get-bucket-policy" and b"(NoSuchBucketPolicy) when calling the GetBucketPolicy operation" in proc.stderr:
                return {"Policy":{}}
            if service=="s3api" and op=="get-public-access-block" and b"(NoSuchPublicAccessBlockConfiguration) when calling the GetPublicAccessBlock operation" in proc.stderr:
                return {"PublicAccessBlockConfiguration":{k:False for k in BLOCK_FIELDS}}
            raise native.ReadError("AWS read failed: "+service+" "+op)
        if service=="s3api" and op in ("get-bucket-logging","get-bucket-versioning") and not proc.stdout.strip():
            return {}
        try:obj=json.loads(proc.stdout)
        except (ValueError,UnicodeError):raise native.ReadError("Invalid JSON: "+service+" "+op) from None
        if not isinstance(obj,dict) or any(obj.get(k) for k in
                ("NextToken","nextToken","Marker","NextMarker","IsTruncated","nextMarker")):
            raise native.ReadError("Incomplete response: "+service+" "+op)
        return obj

def expected(k,p):
    if k.startswith("s3_"): return {x["arn"] for x in p["s3"]}
    if k=="vpc_flow_logs_enabled":return {p["vpc"]["arn"]}
    if k=="vpc_subnet_no_public_ip_by_default":return {x["arn"] for x in p["vpc"]["subnets"]}
    if k=="iam_role_administratoraccess_policy":return {x["arn"] for x in p["iam"] if x["label"]=="github_release"}
    if k=="iam_role_cross_service_confused_deputy_prevention":return {x["arn"] for x in p["iam"] if x["label"]!="github_release"}
    return {x["arn"] for x in p["iam"]}

RUNNER=r"""
import copy, hashlib, importlib, importlib.util, json, sys, types
from pathlib import Path
p=json.load(sys.stdin)
prefix="prowler.providers.aws.services."
def source(name,h):
    spec=importlib.util.find_spec(name)
    assert spec and spec.origin
    raw=Path(spec.origin).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==h
for svc,h in p["service_sha"].items():source(prefix+svc+"."+svc+"_service",h)
source("prowler.lib.check.models",p["models_sha"])
source(prefix+"iam.lib.policy",p["policy_sha"])
for k,(svc,h) in p["checks"].items():source(prefix+svc+"."+k+"."+k,h)
from prowler.providers.aws.services.s3.s3_service import Bucket
from prowler.providers.aws.services.vpc.vpc_service import VPCs
from prowler.providers.aws.services.iam.iam_service import Role,Policy,is_service_role
clients={}
for svc,client in (("s3","s3_client"),("s3","s3control_client"),("vpc","vpc_client"),("iam","iam_client")):
    name=prefix+svc+"."+client
    assert name not in sys.modules
    module=types.ModuleType(name)
    obj=types.SimpleNamespace(audit_config={},region="us-east-1")
    setattr(module,client,obj);sys.modules[name]=module;clients[client]=obj
def load(data):
    a=data["account"]
    bs=clients["s3_client"];bs.audited_account=a
    bs.buckets={x["arn"]:Bucket(**x) for x in data["s3"]}
    # Account guard intentionally not queried; use original bucket fallback branches.
    clients["s3control_client"].account_public_access_block=None
    vc=clients["vpc_client"];vc.provider=types.SimpleNamespace(scan_unused_services=True)
    vc.vpcs={data["vpc"]["id"]:VPCs(**data["vpc"])}
    ic=clients["iam_client"];ic.audited_account=a;ic.roles=[];ic.policies={}
    for x in data["iam"]:
        service=is_service_role({"AssumeRolePolicyDocument":x["assume_role_policy"]})
        assert service==(x["label"]!="github_release"),"Role classification changed"
        r=Role(name=x["name"],arn=x["arn"],assume_role_policy=x["assume_role_policy"],
               is_service_role=service,attached_policies=x["attached_policies"],inline_policies=x["inline_policies"],tags=[])
        ic.roles.append(r)
        name=x["inline_policies"][0]
        ic.policies[r.arn+":policy/"+name]=Policy(name=name,arn=r.arn,entity=r.name,type="Inline",
                attached=True,version_id="v1",document=x["policy"],tags=[])
def check(k,data,expected):
    load(data)
    svc=p["checks"][k][0]
    impl=importlib.import_module(prefix+svc+"."+k+"."+k)
    rows=getattr(impl,k)().execute()
    assert len(rows)==len(expected) and {r.resource_arn for r in rows}==set(expected),(k,"scope")
    assert all(r.check_metadata.CheckID==k and r.region=="us-east-1" and not r.muted and r.status in ("PASS","FAIL") for r in rows),(k,"status")
    return {r.resource_arn:r.status for r in rows}
def negative(k):
    data=copy.deepcopy(p["project"])
    old=data["account"];dummy="000000000000" if old!="000000000000" else "111111111111"
    data=json.loads(json.dumps(data).replace(old,dummy));data["account"]=dummy
    expected=[a.replace(old,dummy) for a in p["expected"][k]]
    for x in data["s3"]:
        if k=="s3_bucket_default_encryption":x["encryption"]=None
        elif k=="s3_bucket_kms_encryption":x["encryption"]="AES256"
        elif k in ("s3_bucket_level_public_access_block","s3_bucket_public_access","s3_bucket_policy_public_write_access"):
            x["public_access_block"]={a:False for a in x["public_access_block"]}
            x["policy"]={"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:PutObject","Resource":x["arn"]+"/*"}]}
        elif k=="s3_bucket_secure_transport_policy":x["policy"]={}
        elif k=="s3_bucket_server_access_logging_enabled":x["logging"]=False
        elif k=="s3_bucket_object_versioning":x["versioning"]=False
    if k=="vpc_flow_logs_enabled":data["vpc"]["flow_log"]=False
    elif k=="vpc_subnet_no_public_ip_by_default":
        for x in data["vpc"]["subnets"]:x["mapPublicIpOnLaunch"]=True
    elif k=="iam_role_administratoraccess_policy":
        for x in data["iam"]:
            if x["label"]=="github_release":x["attached_policies"]=[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]
    elif k=="iam_role_cross_service_confused_deputy_prevention":
        for x in data["iam"]:
            if x["label"]!="github_release":
                x["assume_role_policy"]={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]}
    elif k.startswith("iam_inline_policy_"):
        action={"iam_inline_policy_no_administrative_privileges":"*","iam_inline_policy_no_full_access_to_kms":"kms:*","iam_inline_policy_no_full_access_to_cloudtrail":"cloudtrail:*"}[k]
        for x in data["iam"]:x["policy"]={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":"*"}]}
    return check(k,data,expected)
neg={k:negative(k) for k in p["checks"]}
assert all(set(v.values())=={"FAIL"} for v in neg.values()),"Synthetic control failure"
actual={k:check(k,p["project"],p["expected"][k]) for k in p["checks"]}
print(json.dumps({"actual":actual,"negative_counts":{k:len(v) for k,v in neg.items()},"source_files_matched":len(p["checks"])+len(p["service_sha"])+2}))
"""

def result_guard(r,p):
    require(set(r)=={"actual","negative_counts","source_files_matched"}
            and r["source_files_matched"]==len(CHECKS)+len(SERVICE_SHA)+2
            and set(r["actual"])==set(r["negative_counts"])==set(CHECKS),"Prowler output inventory differs")
    for k in CHECKS:
        e=expected(k,p)
        require(bool(e) and set(r["actual"][k])==e and set(r["actual"][k].values())<={"PASS","FAIL"}
                and r["negative_counts"][k]==len(e),"Unexpected actual/negative result scope")
    require(sum(map(len,r["actual"].values()))==33,"Expected exactly 33 outcomes")
    return r

def run(docker,p):
    payload=dict(project=p,checks=CHECKS,service_sha=SERVICE_SHA,models_sha=batch.ecs.MODELS_SHA,
                 policy_sha=batch.POLICY_SHA,expected={k:sorted(expected(k,p)) for k in CHECKS})
    name="project1-prowler-storage-network-iam-"+secrets.token_hex(8)
    try:
        proc=subprocess.run([docker,"run","--rm","-i","--pull=never","--network=none","--cap-drop=ALL",
                    "--security-opt=no-new-privileges","--name",name,"--entrypoint","/home/prowler/.venv/bin/python",
                    PIN,"-E","-c",RUNNER],input=json.dumps(payload).encode(),capture_output=True,timeout=180)
        require(proc.returncode==0,"Pinned offline Prowler execution failed; keep local metadata private")
        return result_guard(json.loads(proc.stdout.decode().strip().splitlines()[-1]),p)
    finally:
        subprocess.run([docker,"rm","-f",name],capture_output=True,timeout=30)

def main():
    require(len(sys.argv)==5,"Usage: STAGE6_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DIR")
    root=Path.home()/".local/share/project1-security"
    s=scope(native.preflight(sys.argv[1:],root))
    docker=shutil.which("docker")
    require(docker is not None,"Local Docker unavailable")
    pin=subprocess.run([docker,"image","inspect",PIN,"--format","{{json .RepoDigests}}"],capture_output=True,timeout=30)
    require(pin.returncode==0 and any(v in (PIN,"docker.io/"+PIN) for v in json.loads(pin.stdout)),"Cached pinned image unavailable")
    print("29 single-attempt exact Project 1 AWS reads: identity, two S3 buckets, one VPC/four subnets/three route tables/one flow log, three IAM roles and exact inline policies.")
    print("15 original Prowler check IDs, 33 resource outcomes; account-level S3/IAM discovery, effective permissions, credentials and object contents excluded.")
    print("Network-disabled cached Docker; no mounts or AWS mutations. API reads may be metered.")
    require(input("Type READ-PROJECT1-PROWLER-STORAGE-NETWORK-IAM to approve: ").strip()=="READ-PROJECT1-PROWLER-STORAGE-NETWORK-IAM","Owner consent not provided")
    read=Reader(s)
    p=read_projection(read,s)
    require(read.calls==MAX_READS,"Read count differs")
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="stage6-prowler-storage-network-iam-",dir=root))
    (out/"project-fields.json").write_text(json.dumps(p,indent=2)+"\n")
    print("Private evidence directory:",out,flush=True)
    result=run(docker,p)
    report=dict(result,mode="selected_native_check_logic_on_projected_live_API_metadata",version=VERSION,image=PIN,
                api_reads=read.calls,aws_mutations=False,full_cli_scan=False,formal_acceptance=False)
    (out/"results.json").write_text(json.dumps(report,indent=2)+"\n")
    (out/"checksums.txt").write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+f.name+"\n" for f in sorted(out.iterdir())))
    total=passed=0
    for k,rows in result["actual"].items():
        n=sum(v=="PASS" for v in rows.values());passed+=n;total+=len(rows)
        print(f"{k}: {n}/{len(rows)} PASS; {len(rows)-n} FAIL")
    print(f"Native selected Prowler outcomes: {passed}/{total} PASS; {total-passed} FAIL; {len(CHECKS)} check IDs.")
    print(f"Source hashes: {result['source_files_matched']}; synthetic failure controls: {sum(result['negative_counts'].values())}/{total} detected")
    print("AWS reads: 29; AWS changes: none. REJECT flow logs only verified for exact flow; no account controls, effective IAM or full security acceptance.")

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError) as exc:
        print("BLOCKED:",str(exc) if type(exc) is ValueError else type(exc).__name__,"; keep evidence private. No AWS mutations.",file=sys.stderr)
        sys.exit(1)
