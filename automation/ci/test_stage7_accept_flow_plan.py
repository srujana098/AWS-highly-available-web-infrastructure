from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location("accept_flow",Path(__file__).resolve().parents[1]/"verify/stage7-accept-flow-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ACCOUNT="123456789012"

def fixture():
    prefix="arn:aws:logs:us-east-1:"+ACCOUNT+":log-group:"
    policy={"Version":"2012-10-17","Statement":[{"Sid":"CloudWatchLogs","Effect":"Allow","Condition":{"ArnEquals":{
        "kms:EncryptionContext:aws:logs:arn":[prefix+"/ecs/project1-secure-apache",prefix+"/vpc/project1-rejected",prefix+"aws-waf-logs-project1"]}}}]}
    trust={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"vpc-flow-logs.amazonaws.com"},
        "Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":ACCOUNT},
        "ArnLike":{"aws:SourceArn":"arn:aws:ec2:us-east-1:"+ACCOUNT+":vpc-flow-log/*"}}}]}
    vals={m.KEY:{"arn":"key-arn","policy":json.dumps(policy)},"aws_flow_log.app":{"vpc_id":"vpc-x","log_format":"default"},
          "aws_iam_role.flow":{"assume_role_policy":json.dumps(trust)}}
    vals.update({"fake.r"+str(i):{"id":str(i)} for i in range(87)})
    def resource(addr,v):return {"mode":"managed","address":addr,"values":deepcopy(v)}
    def change(addr,b,a,act,u=None):return {"mode":"managed","address":addr,"change":{"actions":act,"before":deepcopy(b),"after":deepcopy(a),"after_unknown":u or {}}}
    roots={"root_module":{"resources":[resource(k,v) for k,v in vals.items()]}}
    old={"complete":True,"errored":False,"variables":{},"resource_changes":[change(k,v,v,["no-op"]) for k,v in vals.items()],
         "prior_state":{"values":deepcopy(roots)},"planned_values":deepcopy(roots)}
    new=deepcopy(old);new["applyable"]=True
    key_after={**vals[m.KEY],"policy":json.dumps(m.expected_policy(vals[m.KEY]["policy"],ACCOUNT))}
    next(z for z in new["planned_values"]["root_module"]["resources"] if z["address"]==m.KEY)["values"]=deepcopy(key_after)
    next(z for z in new["resource_changes"] if z["address"]==m.KEY)["change"].update(actions=["update"],after=deepcopy(key_after))
    configured={
        m.LOG:{"name":m.GROUP,"retention_in_days":365,"kms_key_id":"key-arn","tags_all":m.TAGS},
        m.IAM:{"name":m.ROLE,"path":"/","assume_role_policy":json.dumps(trust),"tags_all":m.TAGS},
        m.INLINE:{"name":m.POLICY,"role":m.ROLE,"policy":json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["logs:CreateLogStream","logs:PutLogEvents","logs:DescribeLogStreams"],"Resource":prefix+m.GROUP+":*"},
            {"Effect":"Allow","Action":["logs:DescribeLogGroups"],"Resource":"*"}]})},
        m.FLOW:{"vpc_id":"vpc-x","traffic_type":"ACCEPT","log_destination_type":"cloud-watch-logs","max_aggregation_interval":600,
            "iam_role_arn":None,"log_destination":None,"log_format":None,"tags_all":m.TAGS}}
    for addr,v in configured.items():
        unk={k:True for k in ("iam_role_arn","log_destination","log_format")} if addr==m.FLOW else {}
        new["resource_changes"].append(change(addr,None,v,["create"],unk))
        new["planned_values"]["root_module"]["resources"].append(resource(addr,{k:x for k,x in v.items() if k not in unk}))
    return old,new
class TestAcceptFlow(unittest.TestCase):
    def test_exact_key_source(self):
        tf=m.HERE.parent/"terraform/workload";current=(tf/m.KEYFILE).read_bytes()
        cwline=b'              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/aws/cloudtrail/project1-object-audit",\n'
        self.assertEqual(current.count(cwline),1);reconciled=current.replace(cwline,b"")
        line=b'              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-accepted",\n'
        self.assertEqual(reconciled.count(line),1)
        original=reconciled.replace(line,b"");candidate=m.candidate_key(original)
        self.assertEqual(candidate,reconciled);self.assertEqual((tf/m.FILE).read_bytes(),m.CANDIDATE)
        with self.assertRaises(ValueError):m.candidate_key(candidate)
    def test_plan(self):
        old,new=fixture();self.assertEqual(m.verify_plan(new,old,ACCOUNT)["create_count"],4)
        for problem in ("reject","key","other","role","unknown","traffic","unrelated"):
            bad=deepcopy(new);rows=m.rows(bad,94)
            if problem=="reject":rows["aws_flow_log.app"]["change"]["actions"]=["delete","create"]
            if problem=="key":rows[m.KEY]["change"]["after"]["policy"]="{}"
            if problem=="other":rows["fake.r0"]["change"]["actions"]=["update"]
            if problem=="role":rows[m.INLINE]["change"]["after"]["role"]="other"
            if problem=="unknown":rows[m.FLOW]["change"]["after_unknown"]["iam_role_arn"]=False
            if problem=="traffic":rows[m.FLOW]["change"]["after"]["traffic_type"]="ALL"
            if problem=="unrelated":bad["resource_drift"]=[{"address":"other"}]
            with self.assertRaises(ValueError,msg=problem):m.verify_plan(bad,old,ACCOUNT)
if __name__=="__main__":unittest.main()
