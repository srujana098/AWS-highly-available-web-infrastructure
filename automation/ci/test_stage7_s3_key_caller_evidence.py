import copy
import unittest
from test_stage7_s3_state_key_plan import fixture,m,A,B,OWNER


def refreshed():
    s,p=fixture()
    row=p["planned_values"]["root_module"]["resources"].pop()
    p["prior_state"]={"values":{"root_module":{"resources":[row]}}}
    return s,p


class PlanCallerEvidenceTests(unittest.TestCase):
    def test_exact_refreshed_caller_only(self):
        s,p=refreshed()
        self.assertEqual(m.caller_identity_evidence(p,A,OWNER),"REFRESHED_PRIOR_STATE")
        self.assertTrue(m.verify_plan(p,s,A,B,OWNER))
    def test_both_locations_match(self):
        s,p=fixture();row=p["planned_values"]["root_module"]["resources"][0]
        p["prior_state"]={"values":{"root_module":{"resources":[copy.deepcopy(row)]}}}
        self.assertEqual(m.caller_identity_evidence(p,A,OWNER),"PLANNED_VALUES+REFRESHED_PRIOR_STATE")
    def test_missing_caller(self):
        s,p=refreshed();p["prior_state"]["values"]["root_module"]["resources"]=[]
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_conflicting_caller(self):
        s,p=refreshed();row=copy.deepcopy(p["prior_state"]["values"]["root_module"]["resources"][0])
        row["values"]["arn"]="arn:aws:iam::"+A+":user/other"
        p["planned_values"]["root_module"]["resources"].append(row)
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_wrong_prior_account(self):
        s,p=refreshed();p["prior_state"]["values"]["root_module"]["resources"][0]["values"]["account_id"]="111111111111"
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_wrong_prior_arn(self):
        s,p=refreshed();p["prior_state"]["values"]["root_module"]["resources"][0]["values"]["arn"]="other"
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_wrong_provider(self):
        s,p=refreshed();p["prior_state"]["values"]["root_module"]["resources"][0]["provider_name"]="other"
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_deferred_read(self):
        s,p=refreshed();p["resource_changes"].append({"mode":"data","address":m.IDENTITY,"change":{"actions":["read"]}})
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_failed_instance(self):
        s,p=refreshed();p["checks"][0]["instances"][0]["status"]="fail"
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_missing_precondition(self):
        s,p=refreshed();p.pop("checks")
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)

if __name__=="__main__":unittest.main()
