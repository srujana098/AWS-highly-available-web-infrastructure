from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_accept_flow_final_review import final_fixture,ACCOUNT
spec=importlib.util.spec_from_file_location("multi",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-multiregion-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def historical_source():
    return (json.dumps(m.r.ca.cp.candidate(),indent=2)+'\n').encode().replace(b'"enable_logging": false',b'"enable_logging": true')

def fixture():
    old,_=final_fixture()
    arn="arn:aws:cloudtrail:us-east-1:"+ACCOUNT+":trail/project1-object-audit"
    raw=json.loads(historical_source())
    policy=raw["resource"]["aws_kms_key"]["stage7_cloudtrail"]["policy"].replace("${var.expected_account_id}",ACCOUNT)
    vals={m.TRAIL:{"arn":arn,"is_multi_region_trail":False,"enable_logging":True,"include_global_service_events":False,
              "is_organization_trail":False,"advanced_event_selector":[{"name":"exact"}]},
          m.KEY:{"arn":"existing-key","policy":policy}}
    for address,previous in ((m.TRAIL,"fake.r0"),(m.KEY,"fake.r1")):
        row=m.g.rows(old,94)[previous];row["address"]=address
        row["change"]["before"]=deepcopy(vals[address]);row["change"]["after"]=deepcopy(vals[address])
        for root in (old["prior_state"]["values"],old["planned_values"]):
            z=next(x for x in root["root_module"]["resources"] if x["address"]==previous)
            z.update(address=address,values=deepcopy(vals[address]))
    new=deepcopy(old);new["applyable"]=True
    for addr,v in vals.items():
        row=m.g.rows(new,94)[addr]["change"]
        row["actions"]=["update"]
        after=deepcopy(v)
        if addr==m.TRAIL:after["is_multi_region_trail"]=True
        else:after["policy"]=json.dumps(m.policy_candidate(v["policy"],arn))
        row["after"]=deepcopy(after);m.g.values(new["planned_values"],94)[addr].update(after)
    return old,new

class TestMulti(unittest.TestCase):
    def test_source_changes_only_exact_policy_and_flag(self):
        raw=historical_source()
        out=m.candidate_source(raw);old=json.loads(raw);new=json.loads(out)
        old["resource"]["aws_cloudtrail"]["stage7_object_audit"]["is_multi_region_trail"]=True
        key=old["resource"]["aws_kms_key"]["stage7_cloudtrail"]
        arn="arn:aws:cloudtrail:us-east-1:${var.expected_account_id}:trail/project1-object-audit"
        key["policy"]=json.dumps(m.policy_candidate(key["policy"],arn),separators=(",",":"))
        self.assertEqual(old,new)
        with self.assertRaises(ValueError):m.candidate_source(out)
    def test_exact_plan(self):
        old,new=fixture()
        self.assertEqual(m.verify_plan(new,old,ACCOUNT)["existing_noops"],92)
        for problem in ("selector","global","key_scope","other","replacement","drift"):
            bad=deepcopy(new);rows=m.g.rows(bad,94)
            trail=rows[m.TRAIL]["change"];key=rows[m.KEY]["change"]
            if problem=="selector":trail["after"]["advanced_event_selector"]=[]
            if problem=="global":trail["after"]["include_global_service_events"]=True
            if problem=="key_scope":key["after"]["policy"]="{}"
            if problem=="other":rows["fake.r2"]["change"]["actions"]=["update"]
            if problem=="replacement":trail["actions"]=["delete","create"]
            if problem=="drift":bad["resource_drift"]=[{"address":"other"}]
            with self.assertRaises(ValueError,msg=problem):m.verify_plan(bad,old,ACCOUNT)
    def test_policy_narrow(self):
        old,new=fixture()
        row=m.g.rows(new,94)[m.KEY]["change"]
        policy=json.loads(row["after"]["policy"])
        stmt=next(x for x in policy["Statement"] if x["Sid"]=="CloudTrailEncrypt")
        self.assertEqual(stmt["Condition"]["StringEquals"]["aws:SourceArn"],
            "arn:aws:cloudtrail:us-east-1:"+ACCOUNT+":trail/project1-object-audit")
        self.assertEqual(stmt["Condition"]["StringLike"][m.CONTEXT],
            "arn:aws:cloudtrail:*:"+ACCOUNT+":trail/project1-object-audit")

    def test_actual_live_selector_and_policy_verifier(self):
        old,_=fixture();base=m.g.values(old["planned_values"],94)
        bucket="project1-state-example";log="project1-access-example";arn=base[m.TRAIL]["arn"]
        ctx={"bucket":bucket,"applied_actual":{**base,"aws_s3_bucket.access_logs":{"bucket":log}}}
        trail={"Trail":{"TrailARN":arn,"Name":"project1-object-audit","HomeRegion":"us-east-1",
            "S3BucketName":m.r.ca.cp.names(bucket),"KmsKeyId":base[m.KEY]["arn"],"LogFileValidationEnabled":True,
            "IsMultiRegionTrail":False,"IncludeGlobalServiceEvents":False,"IsOrganizationTrail":False,
            "HasCustomEventSelectors":True,"HasInsightSelectors":False}}
        selectors={"TrailARN":arn,"AdvancedEventSelectors":[m.r.ca.p.m.scope.selector("arn:aws:s3:::"+bucket,"arn:aws:s3:::"+log)]}
        key={"Policy":base[m.KEY]["policy"]}
        m.verify_live(trail,{"IsLogging":True},selectors,key,ctx)
        bad=deepcopy(selectors);bad["AdvancedEventSelectors"][0]["FieldSelectors"][0]["Equals"]=["Management"]
        with self.assertRaises(ValueError):m.verify_live(trail,{"IsLogging":True},bad,key,ctx)
        with self.assertRaises(ValueError):m.verify_live(trail,{"IsLogging":True},selectors,{"Policy":"{}"},ctx)

if __name__=="__main__":unittest.main()
