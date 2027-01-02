from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from test_stage7_deployment_retention_plan import fixture
spec=importlib.util.spec_from_file_location("apply_retention",Path(__file__).resolve().parents[1]/"verify/stage7-deployment-retention-apply.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def result():
    old,plan=fixture()
    for i,addr in enumerate(sorted(m.r.f.cp.NEW),1):
        plan["resource_changes"][i]["address"]=addr
        for root in (plan["prior_state"]["values"],plan["planned_values"]):
            root["root_module"]["resources"][i]["address"]=addr
    canon={"values":deepcopy(plan["prior_state"]["values"])}
    after={"values":deepcopy(plan["planned_values"])}
    return plan,canon,after

class TestApply(unittest.TestCase):
    def test_exact_state(self):
        plan,canon,after=result()
        self.assertEqual(m.verify_post({"lineage":"x","serial":1},{"lineage":"x","serial":2},plan,canon,after)[m.e.ADDR]["retention_in_days"],365)
        for mutation in ("days","identity","another","serial"):
            bad=deepcopy(after);state={"lineage":"x","serial":2}
            if mutation=="days":bad["values"]["root_module"]["resources"][0]["values"]["retention_in_days"]=7
            if mutation=="identity":bad["values"]["root_module"]["resources"][0]["values"]["arn"]="changed"
            if mutation=="another":bad["values"]["root_module"]["resources"][1]["values"]["id"]="changed"
            if mutation=="serial":state["serial"]=1
            with self.assertRaises(ValueError):m.verify_post({"lineage":"x","serial":1},state,plan,canon,bad)
    def test_live_read(self):
        plan,_,_=result();expected=plan["resource_changes"][0]["change"]["after"]
        response={"logGroups":[{"logGroupName":m.e.GROUP,"arn":"private:*","retentionInDays":365,"kmsKeyId":"private","storedBytes":0}]}
        self.assertEqual(m.verify_live_after(response,expected),0)
        response["logGroups"][0]["retentionInDays"]=7
        with self.assertRaises(ValueError):m.verify_live_after(response,expected)
    def test_freshness(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);saved=folder/"deployment-retention.tfplan";saved.write_bytes(b"plan")
            t=datetime(2027,1,2,6,tzinfo=timezone.utc)
            os.utime(saved,(t.timestamp(),t.timestamp()))
            j={"observed_at_utc":t.isoformat()};show={"timestamp":t.isoformat()}
            m.fresh(folder,j,show,t+timedelta(minutes=20),start=True)
            with self.assertRaises(ValueError):m.fresh(folder,j,show,t+timedelta(minutes=55),start=True)
            with self.assertRaises(ValueError):m.fresh(folder,j,show,t+timedelta(minutes=61))
if __name__=="__main__":unittest.main()
