from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from test_stage7_cloudtrail_multiregion_plan import fixture,ACCOUNT

spec=importlib.util.spec_from_file_location("multi_apply",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-multiregion-apply.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class TestMultiApply(unittest.TestCase):
    def test_exact_post_state(self):
        old,show=fixture();before={"values":deepcopy(old["planned_values"])};after={"values":deepcopy(show["planned_values"])}
        state0={"lineage":"x","serial":1};state1={"lineage":"x","serial":2}
        self.assertEqual(len(m.verify_post(state0,state1,show,before,after)),94)
        for addr,k,v in ((m.m.TRAIL,"is_multi_region_trail",False),(m.m.TRAIL,"include_global_service_events",True),
            (m.m.KEY,"policy","{}"),("fake.r2","id","wrong")):
            bad=deepcopy(after);m.g.values(bad["values"],94)[addr][k]=v
            with self.assertRaises(ValueError):m.verify_post(state0,state1,show,before,bad)
    def test_fresh_original_binary(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td);saved=folder/"multiregion.tfplan";saved.write_bytes(b"plan")
            stamp=datetime(2027,1,2,8,tzinfo=timezone.utc);os.utime(saved,(stamp.timestamp(),stamp.timestamp()))
            j={"observed_at_utc":stamp.isoformat()};show={"timestamp":stamp.isoformat()}
            m.fresh(folder,j,show,stamp+timedelta(minutes=20),start=True)
            with self.assertRaises(ValueError):m.fresh(folder,j,show,stamp+timedelta(minutes=55),start=True)
    def test_actual_live_after(self):
        _,plan=fixture();base=m.g.values(plan["planned_values"],94)
        bucket="project1-state-example";log="project1-access-example";arn=base[m.m.TRAIL]["arn"]
        ctx={"bucket":bucket};actual={**base,"aws_s3_bucket.access_logs":{"bucket":log}}
        trail={"Trail":{"TrailARN":arn,"Name":"project1-object-audit","HomeRegion":"us-east-1",
            "S3BucketName":m.r.ca.cp.names(bucket),"KmsKeyId":base[m.m.KEY]["arn"],"LogFileValidationEnabled":True,
            "IsMultiRegionTrail":True,"IncludeGlobalServiceEvents":False,"IsOrganizationTrail":False,
            "HasCustomEventSelectors":True,"HasInsightSelectors":False}}
        selectors={"TrailARN":arn,"AdvancedEventSelectors":[m.r.ca.p.m.scope.selector("arn:aws:s3:::"+bucket,"arn:aws:s3:::"+log)]}
        key={"Policy":base[m.m.KEY]["policy"]}
        m.verify_live_after(trail,{"IsLogging":True},selectors,key,ctx,actual)
        with self.assertRaises(ValueError):m.verify_live_after(trail,{"IsLogging":False},selectors,key,ctx,actual)
        bad=deepcopy(trail);bad["Trail"]["IsMultiRegionTrail"]=False
        with self.assertRaises(ValueError):m.verify_live_after(bad,{"IsLogging":True},selectors,key,ctx,actual)

if __name__=="__main__":unittest.main()
