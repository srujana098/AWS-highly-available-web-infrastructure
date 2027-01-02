from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from test_stage7_deployment_retention_apply import result
spec=importlib.util.spec_from_file_location("review",Path(__file__).resolve().parents[1]/"verify/stage7-deployment-retention-final-review.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def fixture():
    applied,_,canonical=result()
    show=deepcopy(applied)
    show["prior_state"]["values"]=deepcopy(show["planned_values"])
    for row in show["resource_changes"]:
        chg=row["change"];chg["actions"]=["no-op"];chg["before"]=deepcopy(chg["after"])
    show["applyable"]=False
    return show,{"show":applied,"canonical":canonical}

class TestFinalReview(unittest.TestCase):
    def test_exact_noop(self):
        show,ctx=fixture()
        self.assertEqual(m.verify_noop(show,ctx),[])
        for change in ("update","old_days","drift","other","unknown","output"):
            bad=deepcopy(show)
            if change=="update":bad["resource_changes"][0]["change"]["actions"]=["update"]
            if change=="old_days":bad["resource_changes"][0]["change"]["after"]["retention_in_days"]=7
            if change=="drift":bad["resource_drift"]=[{"address":m.e.ADDR}]
            if change=="other":bad["planned_values"]["root_module"]["resources"][1]["values"]["id"]="different"
            if change=="unknown":bad["resource_changes"][0]["change"]["after_unknown"]={"kms_key_id":True}
            if change=="output":bad["output_changes"]={"x":{"actions":["create"]}}
            with self.assertRaises(ValueError,msg=change):m.verify_noop(bad,ctx)
    def test_only_known_metadata_mirror(self):
        show,ctx=fixture()
        item=ctx["canonical"]["values"]["root_module"]["resources"][1]
        item["values"]["metadata"]="old"
        self.assertEqual(m.verify_noop(show,ctx),[item["address"]])
        show["resource_drift"]=[{"address":item["address"],"change":{"actions":["update"],
            "before":deepcopy(item["values"]),"after":deepcopy(show["resource_changes"][1]["change"]["after"])}}]
        self.assertEqual(m.verify_noop(show,ctx),[item["address"]])
        show["resource_drift"][0]["change"]["after"]["id"]="unexpected"
        with self.assertRaises(ValueError):m.verify_noop(show,ctx)
if __name__=="__main__":unittest.main()
