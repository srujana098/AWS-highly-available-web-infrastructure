from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from test_stage7_audit_notification_apply import state_fixture,ACCOUNT,BUCKET

spec=importlib.util.spec_from_file_location("audit_notification_recovery",Path(__file__).resolve().parents[1]/"verify/stage7-audit-notification-apply-recovery.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
q=m.q

def fixture():
    before,after,show,old,canon=state_fixture()
    row=m.g.rows(show,100)[q.QUEUE]["change"]["after"]
    row.update(kms_data_key_reuse_period_seconds=0,kms_master_key_id=None)
    m.g.values(show["planned_values"],100)[q.QUEUE].update(row)
    state=m.g.values(canon["values"],100)
    state[q.QUEUE].update(kms_data_key_reuse_period_seconds=300,kms_master_key_id="")
    row=m.g.rows(show,100)[q.NOTIFY]["change"]["after"]["queue"][0]
    row["filter_suffix"]=None
    m.g.values(show["planned_values"],100)[q.NOTIFY]["queue"][0]["filter_suffix"]=None
    state[q.NOTIFY]["queue"][0]["filter_suffix"]=""
    return before,after,show,old,canon

class AuditRecovery(unittest.TestCase):
    def test_main_does_not_shadow_imported_module(self):
        self.assertIn("f",m.main.__code__.co_names)
        self.assertNotIn("f",m.main.__code__.co_varnames)
        self.assertNotIn("f",m.main.__code__.co_cellvars)

    def test_exact_normalization_preserves_original(self):
        x=fixture();old=deepcopy(x[-1])
        actual=m.verify_post(*x,ACCOUNT,BUCKET)
        self.assertEqual(actual[q.QUEUE]["kms_data_key_reuse_period_seconds"],300)
        self.assertEqual(x[-1],old)
    def test_reject_other_values(self):
        for key,value in (("kms_data_key_reuse_period_seconds",600),("kms_master_key_id","alias/aws/sqs"),
                          ("sqs_managed_sse_enabled",False),("message_retention_seconds",60)):
            x=fixture();m.g.values(x[-1]["values"],100)[q.QUEUE][key]=value
            with self.assertRaises(ValueError,msg=key):m.verify_post(*x,ACCOUNT,BUCKET)
    def test_reject_notification_scope(self):
        x=fixture();m.g.values(x[-1]["values"],100)[q.NOTIFY]["queue"][0]["filter_suffix"]=".gz"
        with self.assertRaises(ValueError):m.verify_post(*x,ACCOUNT,BUCKET)

if __name__=="__main__":unittest.main()
