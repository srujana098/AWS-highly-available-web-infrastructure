import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
import json

spec=importlib.util.spec_from_file_location("projection",Path(__file__).resolve().parents[1]/"verify/stage6-prowler-storage-network-iam.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A="123456789012"
B="project1-state"
V="vpc-abcd"
S=["subnet-a","subnet-b","subnet-c","subnet-d"]
T=["rtb-a","rtb-b","rtb-c"]
P={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
BLOCK={k:True for k in m.BLOCK_FIELDS}

def inputs():
    scope=dict(account=A,buckets=[B,"project1-logs"],vpc=V,subnets=S,tables=T,flow="fl-abcd",
               roles=[dict(label=l,name="project1-"+l,arn=f"arn:aws:iam::{A}:role/project1-{l}",policy="reviewed") for l in m.ROLES])
    vpc={"Vpcs":[dict(VpcId=V,OwnerId=A,IsDefault=False,CidrBlock="10.0.0.0/16")]}
    subs={"Subnets":[dict(SubnetId=i,SubnetArn=f"arn:aws:ec2:us-east-1:{A}:subnet/{i}",VpcId=V,OwnerId=A,
                         MapPublicIpOnLaunch=False,DefaultForAz=False,CidrBlock="10.0.1.0/24",AvailabilityZone="us-east-1a") for i in S]}
    tables={"RouteTables":[dict(RouteTableId=t,VpcId=V,OwnerId=A,Associations=[{"SubnetId":i} for i in ss],Routes=[])
                           for t,ss in zip(T,[S[:2],S[2:3],S[3:]])]}
    flow={"FlowLogs":[dict(FlowLogId=scope["flow"],ResourceId=V,FlowLogStatus="ACTIVE")]}
    return scope,vpc,subs,tables,flow

def fixture():
    s,v,sub,t,f=inputs()
    calls=[]
    def read(service,op,*args):
        calls.append((service,op,args))
        if service=="sts":return {"Account":A}
        if service=="s3api":
            assert args[0]=="--bucket" and args[1] in s["buckets"] and args[2:]==("--expected-bucket-owner",A)
            return {"get-public-access-block":{"PublicAccessBlockConfiguration":BLOCK},
                    "get-bucket-acl":{"Grants":[{"Grantee":{"Type":"CanonicalUser","ID":"private-id"},"Permission":"FULL_CONTROL"}]},
                    "get-bucket-policy":{"Policy":json.dumps(P)},
                    "get-bucket-encryption":{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}},
                    "get-bucket-logging":{},"get-bucket-versioning":{"Status":"Enabled"}}[op]
        if service=="ec2":
            return {"describe-vpcs":v,"describe-subnets":sub,"describe-route-tables":t,"describe-flow-logs":f}[op]
        if service=="iam":
            r=next(x for x in s["roles"] if x["name"]==args[1])
            trust={"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ecs-tasks.amazonaws.com"}}]}
            return {"get-role":{"Role":{"Arn":r["arn"],"RoleName":r["name"],"AssumeRolePolicyDocument":trust}},
                    "list-attached-role-policies":{"AttachedPolicies":[]},"list-role-policies":{"PolicyNames":["reviewed"]},
                    "get-role-policy":{"RoleName":r["name"],"PolicyName":"reviewed","PolicyDocument":P}}[op]
        raise AssertionError("unexpected call")
    return s,read,calls

class TestProjection(unittest.TestCase):
    def test_exact_read_inventory(self):
        s,read,calls=fixture()
        result=m.read_projection(read,s)
        self.assertEqual(len(calls),29)
        self.assertEqual(len(m.CHECKS),15)
        self.assertEqual(sum(len(m.expected(k,result)) for k in m.CHECKS),33)
        self.assertTrue(result["vpc"]["flow_log"])
        self.assertFalse(result["s3"][0]["logging"])
        self.assertEqual(result["s3"][0]["encryption"],"AES256")
        self.assertNotIn("private-id",json.dumps(result))
        self.assertEqual([(svc,op,*args) for svc,op,args in calls],m.commands(s))
        self.assertEqual(calls[13],("ec2","describe-vpcs",("--vpc-ids",V)))
        self.assertTrue(all(x[2][0]=="--role-name" for x in calls[17:]))
    def test_scope_mismatch_no_further_reads(self):
        s,_,_=fixture()
        calls=[]
        def wrong(*args):
            calls.append(args);return {"Account":"000000000000"}
        with self.assertRaises(ValueError):m.read_projection(wrong,s)
        self.assertEqual(len(calls),1)
    def test_unknown_inline_policy_stops_before_get(self):
        s,read,calls=fixture()
        def changed(service,op,*args):
            result=read(service,op,*args)
            return {"PolicyNames":["unexpected"]} if op=="list-role-policies" else result
        with self.assertRaises(ValueError):m.read_projection(changed,s)
        self.assertNotIn("get-role-policy",[x[1] for x in calls])
    def test_subnet_owner_mismatch(self):
        s,v,sub,t,f=inputs()
        sub["Subnets"][0]["OwnerId"]="000000000000"
        with self.assertRaises(ValueError):m.vpc_projection(s,v,sub,t,f)
    def test_flow_must_be_project(self):
        s,v,sub,t,f=inputs()
        f["FlowLogs"][0]["ResourceId"]="vpc-dead"
        with self.assertRaises(ValueError):m.vpc_projection(s,v,sub,t,f)
    def test_real_fail_not_suppressed(self):
        s,read,_=fixture();p=m.read_projection(read,s)
        r={"source_files_matched":20,"actual":{k:{a:"FAIL" for a in m.expected(k,p)} for k in m.CHECKS},
           "negative_counts":{k:len(m.expected(k,p)) for k in m.CHECKS}}
        self.assertIs(m.result_guard(r,p),r)
        r["actual"]["vpc_flow_logs_enabled"]={"unrelated":"PASS"}
        with self.assertRaises(ValueError):m.result_guard(r,p)
    def test_reader_rejects_mutation_and_discovery(self):
        r=m.Reader(inputs()[0])
        for pair in [("s3api","list-buckets"),("ec2","delete-vpc"),("iam","list-roles"),("s3api","get-object")]:
            with self.assertRaises(ValueError):r(*pair)
        self.assertEqual(r.calls,0)
    def test_success_empty_logging_and_no_policy(self):
        from subprocess import CompletedProcess
        r=m.Reader(inputs()[0])
        r.calls=5
        with patch.object(m.subprocess,"run",return_value=CompletedProcess([],0,b"",b"")):
            self.assertEqual(r(*r.commands[5]),{})
        r.calls=3
        with patch.object(m.subprocess,"run",return_value=CompletedProcess([],255,b"",b"(NoSuchBucketPolicy) when calling the GetBucketPolicy operation")):
            self.assertEqual(r(*r.commands[3]),{"Policy":{}})
    def test_runner_compiles(self):
        compile(m.RUNNER,"runner","exec")
        self.assertIn("is_service_role",m.RUNNER)
        self.assertIn("account_public_access_block=None",m.RUNNER)

if __name__=="__main__":unittest.main()
