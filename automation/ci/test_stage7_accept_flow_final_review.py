from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_accept_flow_apply_recovery import fixture, ACCOUNT

spec=importlib.util.spec_from_file_location("final_accept",Path(__file__).resolve().parents[1]/"verify/stage7-accept-flow-final-review.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def final_fixture():
    plan,_,after=fixture()
    show=deepcopy(plan)
    actual=m.g.values(after["values"],94)
    for row in show["resource_changes"]:
        value=actual[row["address"]]
        row["change"]={"actions":["no-op"],"before":deepcopy(value),"after":deepcopy(value),"after_unknown":{}}
    show["prior_state"]={"values":deepcopy(after["values"])}
    show["planned_values"]=deepcopy(after["values"])
    return show,{"accept_show":plan,"canonical":after}

class TestFinalAccept(unittest.TestCase):
    def test_exact_noops(self):
        show,ctx=final_fixture()
        self.assertEqual(m.verify_noop(show,ctx),[])
        for problem in ("action","value","extra_drift","unknown","variable"):
            bad=deepcopy(show)
            row=m.g.rows(bad,94)[m.g.FLOW]
            if problem=="action":row["change"]["actions"]=["update"]
            if problem=="value":row["change"]["after"]["traffic_type"]="ALL"
            if problem=="extra_drift":bad["resource_drift"]=[{"address":"unexpected","change":{}}]
            if problem=="unknown":row["change"]["after_unknown"]={"arn":True}
            if problem=="variable":bad["variables"]={"unexpected":{}}
            with self.assertRaises(ValueError,msg=problem):m.verify_noop(bad,ctx)

    def test_only_empty_metadata_mirror(self):
        show,ctx=final_fixture()
        address=m.g.IAM
        row=m.g.rows(show,94)[address]
        old=deepcopy(row["change"]["before"])
        for values in (row["change"]["before"],row["change"]["after"],
            m.g.values(show["prior_state"]["values"],94)[address],m.g.values(show["planned_values"],94)[address]):
            values["description"]=None
        show["resource_drift"]=[{"address":address,"change":{"actions":["update"],"before":old,"after":deepcopy(row["change"]["after"])}}]
        self.assertEqual(m.verify_noop(show,ctx),[address])
        for values in (row["change"]["before"],row["change"]["after"],
            m.g.values(show["prior_state"]["values"],94)[address],m.g.values(show["planned_values"],94)[address],
            show["resource_drift"][0]["change"]["after"]):
            values["description"]="unreviewed"
        with self.assertRaises(ValueError):m.verify_noop(show,ctx)

    def test_sanitized_unique_delivery(self):
        event={"timestamp":1001000,"ingestionTime":1001500,"eventId":"one",
               "message":"2 "+ACCOUNT+" eni-123abc 10.0.0.1 10.0.0.2 123 443 6 1 60 1000 1001 ACCEPT OK"}
        result=m.summarize_delivery({"events":[event,event],"nextToken":"private"},ACCOUNT,1000000,1002000)
        self.assertEqual(result,{"sampled_events":2,"matching_unique_accept_events":1,
            "additional_page_available":True,"actual_log_delivery_verified":True})
        self.assertNotIn(ACCOUNT,json.dumps(result))
        self.assertNotIn("10.0.0.1",json.dumps(result))
        self.assertFalse(m.summarize_delivery({"events":[]},ACCOUNT,1000000,1002000)["actual_log_delivery_verified"])
        bad=deepcopy(event);bad["message"]=bad["message"].replace("ACCEPT OK","REJECT OK")
        self.assertFalse(m.summarize_delivery({"events":[bad]},ACCOUNT,1000000,1002000)["actual_log_delivery_verified"])
        bad=deepcopy(event);bad["timestamp"]=0
        with self.assertRaises(ValueError):m.summarize_delivery({"events":[bad]},ACCOUNT,1000000,1002000)

if __name__=="__main__":unittest.main()
