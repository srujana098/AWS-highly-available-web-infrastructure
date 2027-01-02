from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_accept_flow_final_review import final_fixture

spec=importlib.util.spec_from_file_location("recover_final_accept",Path(__file__).resolve().parents[1]/"verify/stage7-accept-flow-final-recovery.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def fixture():
    show,ctx=final_fixture()
    actual=m.g.values(ctx["canonical"]["values"],94)
    for address,fields in m.FIELDS.items():
        actual[address]["tags"]=None
        row=m.g.rows(show,94)[address]["change"]
        objects=(row["before"],row["after"],m.g.values(show["prior_state"]["values"],94)[address],
                 m.g.values(show["planned_values"],94)[address])
        for v in objects:
            v["tags"]={}
            if address==m.g.IAM:
                actual[address]["inline_policy"]=[]
                v["inline_policy"]=[{"name":m.g.POLICY,"policy":actual[m.g.INLINE]["policy"]}]
    show["resource_drift"]=[{"address":addr,"mode":"managed","change":{"actions":["update"],
        "before":deepcopy(actual[addr]),"after":deepcopy(m.g.rows(show,94)[addr]["change"]["before"])}} for addr in m.FIELDS]
    return show,ctx

class TestRecovery(unittest.TestCase):
    def test_exact_four_fields(self):
        show,ctx=fixture();old=deepcopy((show,ctx))
        self.assertEqual(m.verify_reviewed_noop(show,ctx),{k:sorted(v) for k,v in m.FIELDS.items()})
        self.assertEqual((show,ctx),old)
    def test_no_unapproved_changes(self):
        for problem in ("tags","role_policy","policy_name","policy_count","new_field","action","drift","different_after"):
            show,ctx=fixture();rows=m.g.rows(show,94)
            if problem=="tags":rows[m.g.LOG]["change"]["before"]["tags"]={"unapproved":"x"}
            if problem=="role_policy":rows[m.g.IAM]["change"]["before"]["inline_policy"][0]["policy"]=json.dumps({"Statement":[]})
            if problem=="policy_name":rows[m.g.IAM]["change"]["before"]["inline_policy"][0]["name"]="other"
            if problem=="policy_count":rows[m.g.IAM]["change"]["before"]["inline_policy"].append({"name":"extra"})
            if problem=="new_field":rows[m.g.LOG]["change"]["before"]["other"]=True
            if problem=="action":rows[m.g.LOG]["change"]["actions"]=["update"]
            if problem=="drift":show["resource_drift"][0]["change"]["actions"]=["delete"]
            if problem=="different_after":rows[m.g.FLOW]["change"]["after"]["traffic_type"]="ALL"
            with self.assertRaises(ValueError,msg=problem):m.verify_reviewed_noop(show,ctx)

if __name__=="__main__":unittest.main()
