import runpy
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_cloudtrail_multiregion_plan import fixture, historical_source

spec=importlib.util.spec_from_file_location("corrected",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-multiregion-corrected-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def scenario():
    old,failed=fixture()
    original={"values":deepcopy(old["planned_values"])}
    partial={"values":deepcopy(old["planned_values"])}
    g=m.g;key=m.m.KEY;trail=m.m.TRAIL
    g.values(partial["values"],94)[key].update(deepcopy(g.rows(failed,94)[key]["change"]["after"]))
    ctx={"state":{"lineage":"x","serial":1},"canonical":original,"multiregion_show":failed}
    state={"lineage":"x","serial":2}
    corrected=deepcopy(failed);corrected["prior_state"]={"values":deepcopy(partial["values"])}
    corrected["planned_values"]=deepcopy(partial["values"])
    observed=g.values(partial["values"],94)
    for addr,row in g.rows(corrected,94).items():
        v=observed[addr];row["change"]={"actions":["no-op"],"before":deepcopy(v),"after":deepcopy(v),"after_unknown":{}}
    row=g.rows(corrected,94)[trail]["change"];row["actions"]=["update"];row["after"].update(is_multi_region_trail=True,include_global_service_events=True)
    g.values(corrected["planned_values"],94)[trail].update(row["after"])
    return ctx,state,partial,corrected

class TestRecovery(unittest.TestCase):
    def test_corrected_source(self):
        raw=historical_source()
        expected=json.loads(m.m.candidate_source(raw))
        expected["resource"]["aws_cloudtrail"]["stage7_object_audit"]["include_global_service_events"]=True
        self.assertEqual(json.loads(m.candidate_source(raw)),expected)
        self.assertEqual((m.HERE.parent/"terraform/workload"/m.m.FILE).read_bytes(),runpy.run_path(str(m.HERE/"stage7-audit-notification-plan.py"))["candidate_source"](runpy.run_path(str(m.HERE/"stage7-cloudtrail-cloudwatch-plan.py"))["candidate_source"](m.candidate_source(raw))))
    def test_partial_exact_key_only(self):
        ctx,state,partial,_=scenario()
        self.assertEqual(len(m.verify_partial(state,partial,ctx)),94)
        for addr,key,value in ((m.m.KEY,"policy","{}"),(m.m.TRAIL,"is_multi_region_trail",True),
            (m.m.TRAIL,"enable_logging",False),("fake.r2","id","other")):
            bad=deepcopy(partial);m.g.values(bad["values"],94)[addr][key]=value
            with self.assertRaises(ValueError):m.verify_partial(state,bad,ctx)
    def test_corrected_plan_exact_flags(self):
        ctx,state,partial,show=scenario()
        self.assertEqual(m.verify_corrected_plan(show,ctx,partial)["existing_noops"],93)
        for problem in ("selector","global","key","other","identity","drift"):
            bad=deepcopy(show);rows=m.g.rows(bad,94);trail=rows[m.m.TRAIL]["change"]
            if problem=="selector":trail["after"]["advanced_event_selector"]=[]
            if problem=="global":trail["after"]["include_global_service_events"]=False
            if problem=="key":rows[m.m.KEY]["change"]["actions"]=["update"]
            if problem=="other":rows["fake.r2"]["change"]["actions"]=["delete"]
            if problem=="identity":trail["before"]["arn"]="other"
            if problem=="drift":bad["resource_drift"]=[{"address":"unexpected"}]
            with self.assertRaises(ValueError,msg=problem):m.verify_corrected_plan(bad,ctx,partial)
    def test_reported_state_flag_only_with_exact_refresh(self):
        ctx,state,partial,show=scenario()
        addr=m.m.TRAIL
        value=m.g.values(partial["values"],94)[addr]
        value["is_multi_region_trail"]=True
        with self.assertRaises(ValueError):m.verify_partial(state,partial,ctx)
        self.assertEqual(len(m.verify_partial(state,partial,ctx,allow_reported_trail_flag=True)),94)
        row=m.g.rows(show,94)[addr]["change"]
        show["resource_drift"]=[{"mode":"managed","address":addr,"change":{"actions":["update"],
            "before":deepcopy(value),"after":deepcopy(row["before"])}}]
        self.assertEqual(m.verify_corrected_plan(show,ctx,partial)["reviewed_metadata_mirrors"],[addr])
        bad=deepcopy(partial);m.g.values(bad["values"],94)[addr]["enable_logging"]=False
        with self.assertRaises(ValueError):m.verify_partial(state,bad,ctx,allow_reported_trail_flag=True)
        bad=deepcopy(show);bad["resource_drift"][0]["change"]["after"]["include_global_service_events"]=True
        with self.assertRaises(ValueError):m.verify_corrected_plan(bad,ctx,partial)

if __name__=="__main__":unittest.main()
