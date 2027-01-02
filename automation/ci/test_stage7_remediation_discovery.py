import importlib.util
from pathlib import Path
import unittest
from datetime import datetime,timezone

spec=importlib.util.spec_from_file_location("discovery_remediation",Path(__file__).resolve().parents[1]/"verify/stage7-remediation-discovery.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class TestDiscovery(unittest.TestCase):
    def sample(self):
        def group(name,amount):
            return {"Keys":["Project$"+name],"Metrics":{"UnblendedCost":{"Amount":amount,"Unit":"USD"}}}
        return {"GroupDefinitions":[{"Type":"TAG","Key":"Project"}],"ResultsByTime":[{
            "TimePeriod":{"Start":"2027-01-01","End":"2027-01-02"},"Estimated":True,
            "Groups":[group(m.p.PROJECT,"1.10"),group("","0.30"),group("other","0.2")]}]}
    def test_aggregate_only(self):
        row=m.cost_summary(self.sample())
        self.assertEqual(row["account_before_credit_refund_usd"],"1.60")
        self.assertEqual(row["project1_tagged_usd"],"1.10")
        self.assertEqual(row["untagged_usd"],"0.30")
        self.assertNotIn("other",str(row))
        self.assertFalse(row["complete_final_invoice"])
    def test_missing_and_bad_cost(self):
        self.assertEqual(m.cost_summary({"ResultsByTime":[]}),{"available":False})
        for change in ("page","currency","duplicate","period","nan"):
            j=self.sample()
            if change=="page": j["NextPageToken"]="next"
            if change=="currency":j["ResultsByTime"][0]["Groups"][0]["Metrics"]["UnblendedCost"]["Unit"]="EUR"
            if change=="duplicate":j["ResultsByTime"][0]["Groups"].append(j["ResultsByTime"][0]["Groups"][0])
            if change=="period":j["ResultsByTime"][0]["TimePeriod"]["Start"]="2026-12-31"
            if change=="nan":j["ResultsByTime"][0]["Groups"][0]["Metrics"]["UnblendedCost"]["Amount"]="NaN"
            with self.assertRaises(ValueError,msg=change):m.cost_summary(j)
    def test_detector_redaction(self):
        result=m.detector_summary({"Status":"ENABLED","ServiceRole":"private","Features":[
             {"Name":"RUNTIME_MONITORING","Status":"ENABLED","AdditionalConfiguration":[
               {"Name":"ECS_FARGATE_AGENT_MANAGEMENT","Status":"DISABLED"}]},
             {"Name":"OTHER","Status":"ENABLED"}]})
        self.assertNotIn("private",str(result));self.assertNotIn("OTHER",str(result))
        self.assertEqual(result["runtime_features"]["RUNTIME_MONITORING"]["ecs_fargate_agent"],{"ECS_FARGATE_AGENT_MANAGEMENT":"DISABLED"})
    def test_date_gate(self):
        m.time_gate(datetime(2027,1,2,8,tzinfo=timezone.utc))
        with self.assertRaises(ValueError):m.time_gate(m.END)
        with self.assertRaises(ValueError):m.time_gate(datetime(2027,1,2,8,tzinfo=timezone.utc),m.START)

if __name__=="__main__":unittest.main()
