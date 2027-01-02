from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("retention",Path(__file__).resolve().parents[1]/"verify/stage7-deployment-retention-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def fixture():
    resources=[];changes=[]
    for i in range(90):
        addr=m.ADDR if i==0 else "fake_resource.r"+str(i)
        vals={"name":m.GROUP,"retention_in_days":7,"arn":"private","kms_key_id":"private"} if i==0 else {"id":str(i)}
        resources.append({"address":addr,"mode":"managed","values":vals})
        changes.append({"address":addr,"mode":"managed","change":{"actions":["no-op"],"before":deepcopy(vals),"after":deepcopy(vals),"after_unknown":{}}})
    old={"complete":True,"errored":False,"variables":{},"resource_changes":changes,
         "prior_state":{"values":{"root_module":{"resources":deepcopy(resources)}}},
         "planned_values":{"root_module":{"resources":deepcopy(resources)}}}
    new=deepcopy(old);new["applyable"]=True;new["resource_changes"][0]["change"]["actions"]=["update"]
    new["resource_changes"][0]["change"]["after"]["retention_in_days"]=365
    new["planned_values"]["root_module"]["resources"][0]["values"]["retention_in_days"]=365
    return old,new

class TestRetention(unittest.TestCase):
    def test_source(self):
        current=(m.HERE.parent/"terraform/workload"/m.FILE).read_bytes()
        self.assertEqual(current.count(b'"retention_in_days": 365,'),1)
        raw=current.replace(b'"retention_in_days": 365,',b'"retention_in_days": 7,')
        self.assertEqual(m.candidate_source(raw),current)
        with self.assertRaises(ValueError):m.candidate_source(m.candidate_source(raw))
    def test_exact_plan(self):
        old,new=fixture()
        self.assertEqual(m.verify_plan(new,old),{"updates":1,"noops":89,"creates":0,"deletes":0,"replacements":0})
        for change in ("create","retention","other","unknown","drift","inputs","output"):
            bad=deepcopy(new)
            if change=="create":bad["resource_changes"][1]["change"]["actions"]=["create"]
            if change=="retention":bad["resource_changes"][0]["change"]["after"]["retention_in_days"]=90
            if change=="other":bad["planned_values"]["root_module"]["resources"][1]["values"]["id"]="changed"
            if change=="unknown":bad["resource_changes"][0]["change"]["after_unknown"]={"kms_key_id":True}
            if change=="drift":bad["resource_drift"]=[{"address":m.ADDR}]
            if change=="inputs":bad["variables"]={"unapproved":{"value":"x"}}
            if change=="output":bad["output_changes"]={"x":{"actions":["create"]}}
            with self.assertRaises(ValueError,msg=change):m.verify_plan(bad,old)
    def test_live_log(self):
        old,_=fixture();expected=old["resource_changes"][0]["change"]["before"]
        response={"logGroups":[{"logGroupName":m.GROUP,"arn":"private:*","kmsKeyId":"private","retentionInDays":7,"storedBytes":35}]}
        self.assertEqual(m.verify_live_log(response,expected),35)
        response["logGroups"][0]["retentionPolicyName"]="account-wide"
        with self.assertRaises(ValueError):m.verify_live_log(response,expected)
if __name__=="__main__":unittest.main()
