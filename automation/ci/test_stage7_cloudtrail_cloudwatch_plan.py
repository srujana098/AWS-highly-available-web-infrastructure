from copy import deepcopy
import runpy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_cloudtrail_multiregion_final_review import fixture as multi_fixture
from test_stage7_cloudtrail_multiregion_plan import historical_source
from test_stage7_accept_flow_final_review import ACCOUNT
spec=importlib.util.spec_from_file_location("trail_logs",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-cloudwatch-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def fixture():
    old,_=multi_fixture()
    prefix="arn:aws:logs:us-east-1:"+ACCOUNT+":log-group:"
    policy={"Version":"2012-10-17","Statement":[{"Sid":"CloudWatchLogs","Effect":"Allow","Principal":{"Service":"logs.us-east-1.amazonaws.com"},
        "Action":["kms:Encrypt","kms:Decrypt"],"Resource":"*","Condition":{"ArnEquals":{"kms:EncryptionContext:aws:logs:arn":
        [prefix+x for x in ("/ecs/project1-secure-apache","/vpc/project1-rejected","/vpc/project1-accepted","aws-waf-logs-project1")]}}}]}
    key={"arn":"arn:aws:kms:us-east-1:"+ACCOUNT+":key/example","policy":json.dumps(policy)}
    row=m.g.rows(old,94)[m.KEY]
    row["change"]["before"]=deepcopy(key);row["change"]["after"]=deepcopy(key)
    for root in (old["prior_state"]["values"],old["planned_values"]):
        resource=next(x for x in root["root_module"]["resources"] if x["address"]==m.KEY)
        resource.update(address=m.KEY,values=deepcopy(key))
    new=deepcopy(old);new["applyable"]=True
    logarn,rolearn,_=m.arns(ACCOUNT)
    for addr in (m.KEY,m.TRAIL):
        ch=m.g.rows(new,94)[addr]["change"];ch["actions"]=["update"]
        if addr==m.KEY:ch["after"]["policy"]=json.dumps(m.expected_policy(key["policy"],ACCOUNT))
        else:ch["after"].update(cloud_watch_logs_group_arn=logarn+":*",cloud_watch_logs_role_arn=rolearn)
        m.g.values(new["planned_values"],94)[addr].update(ch["after"])
    vals={m.LOG:{"name":m.GROUP,"retention_in_days":365,"kms_key_id":key["arn"],"log_group_class":"STANDARD","tags_all":m.TAGS},
        m.IAM:{"name":m.ROLE,"path":"/","max_session_duration":3600,"assume_role_policy":json.dumps(m.trust(ACCOUNT)),"tags_all":m.TAGS},
        m.INLINE:{"name":m.POLICY,"role":m.ROLE,"policy":json.dumps(m.permissions(ACCOUNT))}}
    for addr,v in vals.items():
        new["resource_changes"].append({"address":addr,"mode":"managed","change":{"actions":["create"],"before":None,
            "after":deepcopy(v),"after_unknown":{}}})
        new["planned_values"]["root_module"]["resources"].append({"address":addr,"mode":"managed","values":deepcopy(v)})
    return old,new

class TrailCloudWatch(unittest.TestCase):
    def test_source_exact_edit(self):
        tf=m.HERE.parent/"terraform/workload";raw=m.ac.q.candidate_source(historical_source());old=json.loads(raw);new=json.loads(m.candidate_source(raw))
        self.assertEqual((tf/m.FILE).read_bytes(),runpy.run_path(str(m.HERE/"stage7-audit-notification-plan.py"))["candidate_source"](m.candidate_source(raw)))
        added=set(new["resource"])-set(old["resource"])
        self.assertEqual(added,{"aws_cloudwatch_log_group","aws_iam_role","aws_iam_role_policy"})
        for k in added:new["resource"].pop(k)
        trail=new["resource"]["aws_cloudtrail"]["stage7_object_audit"]
        self.assertEqual(trail.pop("cloud_watch_logs_group_arn"),m.arns(m.ACCOUNT_VAR)[0]+":*")
        self.assertEqual(trail.pop("cloud_watch_logs_role_arn"),m.arns(m.ACCOUNT_VAR)[1])
        self.assertEqual(trail["depends_on"][-2:],[m.LOG,m.INLINE]);trail["depends_on"]=trail["depends_on"][:-2]
        self.assertEqual(old,new)
        current=(tf/m.KEYFILE).read_bytes();line=b'              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/aws/cloudtrail/project1-object-audit",\n'
        self.assertEqual(current.count(line),1);kraw=current.replace(line,b"");changed=m.candidate_key(kraw)
        self.assertEqual(current,changed)
        self.assertEqual(changed.count(m.GROUP.encode()),1)
        self.assertIn(m.GROUP.encode(),changed)
        with self.assertRaises(ValueError):m.candidate_key(changed)
    def test_exact_plan(self):
        old,new=fixture()
        self.assertEqual(m.verify_plan(new,old,ACCOUNT),{"create_count":3,"update_count":2,"existing_noops":92,"delete_count":0,"replacement_count":0})
    def test_reject_scope_changes(self):
        for kind in ("selector","key","retention","role","permission","other","replace","drift","unknown","wrong_log_arn","wrong_role_arn"):
            old,new=fixture();rows=m.g.rows(new,97)
            addr=m.TRAIL;field=None;value=None
            if kind=="selector":field="advanced_event_selector";value=[]
            if kind=="key":addr=m.KEY;field="policy";value="{}"
            if kind=="retention":addr=m.LOG;field="retention_in_days";value=7
            if kind=="role":addr=m.IAM;field="assume_role_policy";value="{}"
            if kind=="permission":addr=m.INLINE;field="policy";value="{}"
            if kind=="wrong_log_arn":field="cloud_watch_logs_group_arn";value="other"
            if kind=="wrong_role_arn":field="cloud_watch_logs_role_arn";value="other"
            if field:
                rows[addr]["change"]["after"][field]=value;m.g.values(new["planned_values"],97)[addr][field]=value
            if kind=="other":rows["fake.r3"]["change"]["actions"]=["update"]
            if kind=="replace":rows[m.TRAIL]["change"]["actions"]=["delete","create"]
            if kind=="drift":new["resource_drift"]=[{"address":"other"}]
            if kind=="unknown":rows[m.TRAIL]["change"]["after_unknown"]={"cloud_watch_logs_role_arn":True}
            with self.assertRaises(ValueError,msg=kind):m.verify_plan(new,old,ACCOUNT)

if __name__=="__main__":unittest.main()
