from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from test_stage7_cloudtrail_multiregion_corrected_plan import scenario

spec=importlib.util.spec_from_file_location("final_multi",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-multiregion-final-review.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def fixture():
    _,_,_,corrected=scenario()
    show=deepcopy(corrected)
    show["prior_state"]={"values":deepcopy(show["planned_values"])}
    actual=m.g.values(deepcopy(show["planned_values"]),94)
    for addr,row in m.g.rows(show,94).items():
        value=actual[addr]
        row["change"]={"actions":["no-op"],"before":deepcopy(value),"after":deepcopy(value),"after_unknown":{}}
    return show,{"corrected_show":corrected,"actual":actual}

class FinalReview(unittest.TestCase):
    def test_exact_final(self):
        self.assertEqual(m.verify_noop(*fixture()),[])
    def test_reject_differences(self):
        for kind in ("flag","selector","key","update","replacement","drift","unknown","identity","variables"):
            show,ctx=fixture();rows=m.g.rows(show,94)
            tr=rows[m.m.TRAIL]["change"];key=rows[m.m.KEY]["change"]
            if kind=="flag":tr["after"]["include_global_service_events"]=False
            if kind=="selector":tr["after"]["advanced_event_selector"]=[]
            if kind=="key":key["after"]["policy"]="{}"
            if kind=="update":tr["actions"]=["update"]
            if kind=="replacement":tr["replace_paths"]=[["arn"]]
            if kind=="drift":show["resource_drift"]=[{"address":"extra"}]
            if kind=="unknown":tr["after_unknown"]={"arn":True}
            if kind=="identity":tr["after"]["arn"]="other"
            if kind=="variables":show["variables"]={"extra":{"value":"wrong"}}
            with self.assertRaises(ValueError,msg=kind):m.verify_noop(show,ctx)
    def test_reject_consistent_but_unapproved_refresh(self):
        show,ctx=fixture();addr=m.m.TRAIL
        row=m.g.rows(show,94)[addr]["change"]
        for container in (row["before"],row["after"],m.g.values(show["prior_state"]["values"],94)[addr],
                          m.g.values(show["planned_values"],94)[addr]):
            container["include_global_service_events"]=False
        with self.assertRaises(ValueError):m.verify_noop(show,ctx)

if __name__=="__main__":unittest.main()
