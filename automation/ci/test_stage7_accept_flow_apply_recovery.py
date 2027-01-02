from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from test_stage7_accept_flow_apply import result,ACCOUNT
spec=importlib.util.spec_from_file_location("recover_accept",Path(__file__).resolve().parents[1]/"verify/stage7-accept-flow-apply-recovery.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def fixture():
    plan,before,after=result()
    rows=m.g.rows(plan,94);actual=m.g.values(after["values"],94);planned=m.g.values(plan["planned_values"],94)
    for addr,fields in m.MIRRORS.items():
        for field in fields:
            rows[addr]["change"]["after"][field]=None
            planned[addr][field]=None
            actual[addr][field]=""
    return plan,before,after
class TestRecovery(unittest.TestCase):
    def test_exact_three_empty_fields(self):
        plan,before,after=fixture();unchanged=deepcopy(after)
        actual=m.verify_post({"lineage":"x","serial":1},{"lineage":"x","serial":2},plan,before,after,ACCOUNT)
        self.assertEqual(len(actual),94);self.assertEqual(after,unchanged)
        self.assertEqual(actual[m.g.IAM]["description"],"")
    def test_no_broader_exception(self):
        plan,before,after=fixture()
        for addr,field,value in ((m.g.IAM,"description","other"),(m.g.IAM,"permissions_boundary","other"),
            (m.g.FLOW,"deliver_cross_account_role","other"),(m.g.FLOW,"traffic_type","ALL"),(m.g.LOG,"retention_in_days",7)):
            bad=deepcopy(after);m.g.values(bad["values"],94)[addr][field]=value
            with self.assertRaises(ValueError):m.verify_post({"lineage":"x","serial":1},{"lineage":"x","serial":2},plan,before,bad,ACCOUNT)
        bad=deepcopy(plan);m.g.rows(bad,94)[m.g.IAM]["change"]["after_unknown"]["description"]=True
        with self.assertRaises(ValueError):m.normalize(bad,after)
if __name__=="__main__":unittest.main()
