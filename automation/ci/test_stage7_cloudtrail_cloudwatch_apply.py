from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_cloudtrail_cloudwatch_plan import fixture,ACCOUNT
spec=importlib.util.spec_from_file_location("cw_apply",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-cloudwatch-apply.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def scenario():
    old,show=fixture();oldc={"values":deepcopy(old["planned_values"])}
    after={"values":deepcopy(show["planned_values"])}
    actual=m.g.values(after["values"],97);logarn,rolearn,_=m.q.arns(ACCOUNT)
    actual[m.q.LOG].update(id=m.q.GROUP,arn=logarn)
    actual[m.q.IAM].update(id=m.q.ROLE,arn=rolearn)
    actual[m.q.INLINE]["id"]=m.q.ROLE+":"+m.q.POLICY
    return {"lineage":"x","serial":1},{"lineage":"x","serial":2},show,oldc,after

class CloudWatchApply(unittest.TestCase):
    def test_exact_applied_inventory(self):
        self.assertEqual(len(m.verify_post(*scenario(),ACCOUNT)),97)
    def test_reviewed_optional_fields_and_inline_mirror(self):
        before,after,show,oldc,newc=scenario()
        rows=m.g.rows(show,97);actual=m.g.values(newc["values"],97)
        for field in ("description","permissions_boundary"):
            rows[m.q.IAM]["change"]["after"][field]=None;actual[m.q.IAM][field]=""
        for addr in (m.q.IAM,m.q.LOG):
            rows[addr]["change"]["after"]["tags"]=None;actual[addr]["tags"]={}
        rows[m.q.IAM]["change"]["after"]["inline_policy"]=[]
        actual[m.q.IAM]["inline_policy"]=[{"name":m.q.POLICY,"policy":actual[m.q.INLINE]["policy"]}]
        self.assertEqual(len(m.verify_post(before,after,show,oldc,newc,ACCOUNT)),97)
        actual[m.q.IAM]["inline_policy"][0]["name"]="unexpected"
        with self.assertRaises(ValueError):m.verify_post(before,after,show,oldc,newc,ACCOUNT)
    def test_reject_changes(self):
        for addr,field,value in ((m.q.TRAIL,"enable_logging",False),(m.q.TRAIL,"cloud_watch_logs_role_arn","other"),
            (m.q.KEY,"policy","{}"),(m.q.LOG,"retention_in_days",7),
            (m.q.LOG,"kms_key_id","other"),(m.q.IAM,"assume_role_policy","{}"),
            (m.q.IAM,"id","wrong"),(m.q.INLINE,"policy","{}"),(m.q.INLINE,"id","wrong"),("fake.r3","id","other")):
            before,after,show,oldc,newc=scenario()
            m.g.values(newc["values"],97)[addr][field]=value
            with self.assertRaises(ValueError,msg=addr+"."+field):m.verify_post(before,after,show,oldc,newc,ACCOUNT)
    def test_live_log_and_role(self):
        actual=m.verify_post(*scenario(),ACCOUNT);log=actual[m.q.LOG];role=actual[m.q.IAM];inline=actual[m.q.INLINE]
        response={"logGroups":[{"logGroupName":m.q.GROUP,"arn":log["arn"]+":*","kmsKeyId":log["kms_key_id"],
            "retentionInDays":365,"storedBytes":0}]}
        self.assertEqual(m.verify_log(response,log),0)
        response["logGroups"][0]["retentionInDays"]=7
        with self.assertRaises(ValueError):m.verify_log(response,log)
        rv={"Role":{"Arn":role["arn"],"RoleName":m.q.ROLE,"Path":"/","AssumeRolePolicyDocument":json.loads(role["assume_role_policy"])}}
        ip={"RoleName":m.q.ROLE,"PolicyName":m.q.POLICY,"PolicyDocument":json.loads(inline["policy"])}
        m.verify_role(rv,ip,{"PolicyNames":[m.q.POLICY]},{"AttachedPolicies":[]},actual)
        with self.assertRaises(ValueError):m.verify_role(rv,ip,{"PolicyNames":[m.q.POLICY]},{"AttachedPolicies":[{"PolicyArn":"another"}]},actual)

if __name__=="__main__":unittest.main()
