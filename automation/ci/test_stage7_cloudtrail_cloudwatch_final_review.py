from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_cloudtrail_cloudwatch_apply import scenario,ACCOUNT
from test_stage7_cloudtrail_delivery_review import event_fixture

spec=importlib.util.spec_from_file_location("cw_final",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-cloudwatch-final-review.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def fixture():
    before,after,original,oldc,newc=scenario()
    actual=m.ac.verify_post(before,after,original,oldc,newc,ACCOUNT)
    show=deepcopy(original);show["planned_values"]=deepcopy(newc["values"]);show["prior_state"]={"values":deepcopy(newc["values"])}
    for addr,row in m.g.rows(show,97).items():
        v=actual[addr];row["change"]={"actions":["no-op"],"before":deepcopy(v),"after":deepcopy(v),"after_unknown":{}}
    return show,{"cw_show":original,"actual":actual}

class FinalCloudWatch(unittest.TestCase):
    def test_noop_exact(self):
        self.assertEqual(m.verify_noop(*fixture()),[])
    def test_known_inline_mirror(self):
        show,ctx=fixture();addr=m.q.IAM
        old=ctx["actual"][addr];old["inline_policy"]=[]
        actual={**old,"inline_policy":[{"name":m.q.POLICY,"policy":ctx["actual"][m.q.INLINE]["policy"]}]}
        ch=m.g.rows(show,97)[addr]["change"]
        ch["before"]=deepcopy(actual);ch["after"]=deepcopy(actual)
        for key in ("prior_state","planned_values"):
            root=show[key]["values"] if key=="prior_state" else show[key]
            m.g.values(root,97)[addr].update(actual)
        show["resource_drift"]=[{"address":addr,"mode":"managed","change":{"actions":["update"],"before":deepcopy(old),"after":deepcopy(actual)}}]
        self.assertEqual(m.verify_noop(show,ctx),[addr])
        ch["after"]["inline_policy"][0]["name"]="wrong"
        with self.assertRaises(ValueError):m.verify_noop(show,ctx)
    def test_reject_changes(self):
        for addr,field,value in ((m.q.TRAIL,"enable_logging",False),(m.q.TRAIL,"cloud_watch_logs_group_arn","other"),
            (m.q.LOG,"retention_in_days",7),(m.q.KEY,"policy","{}"),(m.q.IAM,"assume_role_policy","{}"),
            (m.q.INLINE,"policy","{}"),("fake.r3","id","other")):
            show,ctx=fixture();ch=m.g.rows(show,97)[addr]["change"]
            ch["before"][field]=value;ch["after"][field]=value
            m.g.values(show["prior_state"]["values"],97)[addr][field]=value
            m.g.values(show["planned_values"],97)[addr][field]=value
            with self.assertRaises(ValueError,msg=addr):m.verify_noop(show,ctx)
    def test_cloudwatch_sample_scope_and_privacy(self):
        scope={"account":ACCOUNT,"owner":{"Arn":"arn:aws:iam::"+ACCOUNT+":user/operator"},"bucket":"state-example","log":"access-example"}
        start=datetime(2027,1,2,10,tzinfo=timezone.utc);stamp=start+timedelta(minutes=2);end=start+timedelta(minutes=4)
        state=event_fixture(scope,stamp);log=event_fixture(scope,stamp,state=False);log["eventID"]="11234567-89ab-cdef-0123-456789abcdef"
        ts=int(stamp.timestamp()*1000)
        def row(rec):return {"logStreamName":ACCOUNT+"_CloudTrail_us-east-1","timestamp":ts,"ingestionTime":ts+1000,"eventId":"x","message":json.dumps(rec)}
        result=m.cloudwatch_sample({"events":[row(state),row(log),row(state)]},scope,start,end)
        self.assertEqual(len(result["matched_events"]),2)
        self.assertTrue(result["state_data_event_delivery"] and result["access_log_data_event_delivery"])
        self.assertNotIn(scope["bucket"],json.dumps(result));self.assertNotIn(scope["owner"]["Arn"],json.dumps(result))
        state["eventTime"]=(start-timedelta(seconds=1)).isoformat()
        self.assertFalse(m.cloudwatch_sample({"events":[row(state)]},scope,start,end)["actual_cloudwatch_delivery_verified"])
        bad=row(log);bad["logStreamName"]="another"
        with self.assertRaises(ValueError):m.cloudwatch_sample({"events":[bad]},scope,start,end)

if __name__=="__main__":unittest.main()
