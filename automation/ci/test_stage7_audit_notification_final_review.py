from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_audit_notification_apply_recovery import fixture,ACCOUNT,BUCKET
from test_stage7_audit_notification_apply import live_fixture

spec=importlib.util.spec_from_file_location("audit_final",Path(__file__).resolve().parents[1]/"verify/stage7-audit-notification-final-review.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
q=m.q

def noop_fixture():
    before,after,show,old,canon=fixture()
    actual=m.v.verify_post(before,after,show,old,canon,ACCOUNT,BUCKET)
    new=deepcopy(show);new["planned_values"]=deepcopy(canon["values"]);new["prior_state"]={"values":deepcopy(canon["values"])}
    for addr,row in m.g.rows(new,100).items():
        value=actual[addr];row["change"]={"actions":["no-op"],"before":deepcopy(value),"after":deepcopy(value),"after_unknown":{}}
    # Historical fixture uses placeholder addresses: supply exact sink state.
    oldaddr="fake.r3";addr="aws_s3_bucket.stage7_cloudtrail"
    if addr not in actual:
        actual[addr]=actual.pop(oldaddr);actual[addr]["bucket"]=BUCKET
        for key in ("planned_values","prior_state"):
            root=new[key]["values"] if key=="prior_state" else new[key]
            row=next(z for z in root["root_module"]["resources"] if z["address"]==oldaddr)
            row.update(address=addr,values=deepcopy(actual[addr]))
        row=m.g.rows(new,100)[oldaddr];row["address"]=addr
        row["change"]["before"]=deepcopy(actual[addr]);row["change"]["after"]=deepcopy(actual[addr])
        m.g.rows(show,100)[oldaddr]["address"]=addr
    return new,{"audit_show":show,"actual":actual,"owner":{"Account":ACCOUNT}}

class AuditFinal(unittest.TestCase):
    def test_capitalized_prefix(self):
        x=live_fixture();rule=x[-1]["QueueConfigurations"][0]["Filter"]["Key"]["FilterRules"][0]
        rule["Name"]="Prefix"
        self.assertEqual(m.verify_live(*x,ACCOUNT,BUCKET),2)
        self.assertEqual(rule["Name"],"Prefix")
        for bad in ("Suffix","PREFIX","other"):
            rule["Name"]=bad
            with self.assertRaises(ValueError):m.verify_live(*x,ACCOUNT,BUCKET)
        rule["Name"]="Prefix";rule["Value"]="other"
        with self.assertRaises(ValueError):m.verify_live(*x,ACCOUNT,BUCKET)
    def test_noop(self):
        show,ctx=noop_fixture()
        self.assertEqual(m.verify_noop(show,ctx),[])
        addr=q.QUEUE;row=m.g.rows(show,100)[addr];old=deepcopy(ctx["actual"][addr])
        new={**old,"policy":json.dumps(q.policy(ACCOUNT,BUCKET))}
        old["policy"]="";ctx["actual"][addr]=old
        row["change"]["before"]=deepcopy(new);row["change"]["after"]=deepcopy(new)
        for key in ("planned_values","prior_state"):
            root=show[key]["values"] if key=="prior_state" else show[key]
            row=next(z for z in root["root_module"]["resources"] if z["address"]==addr)
            row["values"]=deepcopy(new)
        show["resource_drift"]=[{"address":addr,"mode":"managed","change":{"actions":["update"],"before":old,"after":new}}]
        self.assertEqual(m.verify_noop(show,ctx),[addr])
        row=m.g.rows(show,100)[addr];row["change"]["actions"]=["update"]
        with self.assertRaises(ValueError):m.verify_noop(show,ctx)
    def test_receipt_separates_builtin_test_and_object(self):
        start=datetime(2027,1,2,12,tzinfo=timezone.utc);now=start+timedelta(minutes=10)
        stamp=(start+timedelta(minutes=1)).isoformat()
        test={"Service":"Amazon S3","Event":"s3:TestEvent","Bucket":BUCKET,"Time":stamp}
        event={"eventSource":"aws:s3","awsRegion":"us-east-1","eventName":"ObjectCreated:Put","eventTime":stamp,
            "s3":{"configurationId":q.ID,"bucket":{"name":BUCKET,"arn":"arn:aws:s3:::"+BUCKET},
                  "object":{"key":q.prefix(ACCOUNT)+"CloudTrail/example.gz","sequencer":"1"}}}
        def row(val):return {"Body":json.dumps(val),"ReceiptHandle":"PRIVATE"}
        result=m.receipt_sample({"Messages":[row(test)]},ACCOUNT,BUCKET,start,now)
        self.assertTrue(result["destination_test_verified"]);self.assertFalse(result["actual_notification_delivery_verified"])
        result=m.receipt_sample({"Messages":[row(test),row({"Records":[event,event]})]},ACCOUNT,BUCKET,start,now)
        self.assertTrue(result["actual_notification_delivery_verified"]);self.assertEqual(result["matching_object_events"],1)
        self.assertNotIn(BUCKET,json.dumps(result));self.assertNotIn("PRIVATE",json.dumps(result))
        event["s3"]["object"]["key"]="outside/prefix"
        self.assertFalse(m.receipt_sample({"Messages":[row({"Records":[event]})]},ACCOUNT,BUCKET,start,now)["actual_notification_delivery_verified"])
    def test_main_alias_not_shadowed(self):
        for name in ("f","v","a","q"):
            self.assertNotIn(name,m.main.__code__.co_varnames)
            self.assertNotIn(name,m.main.__code__.co_cellvars)

if __name__=="__main__":unittest.main()
