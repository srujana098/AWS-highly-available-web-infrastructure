from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from test_stage7_accept_flow_plan import fixture,ACCOUNT
spec=importlib.util.spec_from_file_location("apply_accept",Path(__file__).resolve().parents[1]/"verify/stage7-accept-flow-apply.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
g=m.g

def result():
    old,show=fixture();canonical={"values":deepcopy(old["planned_values"])};after={"values":deepcopy(show["planned_values"])}
    vals={z["address"]:z["values"] for z in after["values"]["root_module"]["resources"]}
    logarn="arn:aws:logs:us-east-1:"+ACCOUNT+":log-group:"+g.GROUP;rolearn="arn:aws:iam::"+ACCOUNT+":role/"+g.ROLE
    vals[g.LOG].update(arn=logarn,id=g.GROUP);vals[g.IAM].update(arn=rolearn,id=g.ROLE)
    vals[g.INLINE]["id"]="role:policy"
    vals[g.FLOW].update(id="fl-123abc",arn="arn:aws:ec2:us-east-1:"+ACCOUNT+":vpc-flow-log/fl-123abc",
        log_destination=logarn,iam_role_arn=rolearn,log_format="default")
    return show,canonical,after
class TestApplyAccept(unittest.TestCase):
    def test_exact_applied_state(self):
        plan,before,after=result()
        self.assertEqual(len(m.verify_post({"lineage":"x","serial":1},{"lineage":"x","serial":2},plan,before,after,ACCOUNT)),94)
        for addr,k,v in ((g.LOG,"retention_in_days",7),(g.FLOW,"traffic_type","ALL"),(g.IAM,"arn","wrong"),
            ("fake.r0","id","wrong"),(g.FLOW,"log_destination","other")):
            bad=deepcopy(after)
            next(z for z in bad["values"]["root_module"]["resources"] if z["address"]==addr)["values"][k]=v
            with self.assertRaises(ValueError):m.verify_post({"lineage":"x","serial":1},{"lineage":"x","serial":2},plan,before,bad,ACCOUNT)
    def test_new_log_live(self):
        plan,b,a=result();actual=g.values(a["values"],94);expected=actual[g.LOG]
        response={"logGroups":[{"logGroupName":g.GROUP,"arn":expected["arn"]+":*","retentionInDays":365,
            "kmsKeyId":expected["kms_key_id"],"storedBytes":0}]}
        self.assertEqual(m.verify_log(response,expected),0)
        response["logGroups"][0]["kmsKeyId"]="different"
        with self.assertRaises(ValueError):m.verify_log(response,expected)
    def test_freshness(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td);saved=folder/"accept-flow.tfplan";saved.write_bytes(b"plan")
            t=datetime(2027,1,2,8,tzinfo=timezone.utc);os.utime(saved,(t.timestamp(),t.timestamp()))
            j={"observed_at_utc":t.isoformat()};show={"timestamp":t.isoformat()}
            m.fresh(folder,j,show,t+timedelta(minutes=25),start=True)
            with self.assertRaises(ValueError):m.fresh(folder,j,show,t+timedelta(minutes=55),start=True)
    def test_permission_inventory(self):
        plan,b,a=result();actual=g.values(a["values"],94)
        role={"Role":{"RoleName":g.ROLE,"Arn":actual[g.IAM]["arn"],"Path":"/",
            "AssumeRolePolicyDocument":json.loads(actual[g.IAM]["assume_role_policy"])}}
        inline={"RoleName":g.ROLE,"PolicyName":g.POLICY,"PolicyDocument":json.loads(actual[g.INLINE]["policy"])}
        m.verify_role(role,inline,{"PolicyNames":[g.POLICY]},{"AttachedPolicies":[]},actual)
        with self.assertRaises(ValueError):m.verify_role(role,inline,{"PolicyNames":[g.POLICY,"extra"]},{"AttachedPolicies":[]},actual)
if __name__=="__main__":unittest.main()
