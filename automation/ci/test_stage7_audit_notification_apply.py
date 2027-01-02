from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import tempfile
from pathlib import Path
import unittest
from test_stage7_audit_notification_plan import scenario,ACCOUNT,BUCKET

spec=importlib.util.spec_from_file_location("audit_notification_apply",Path(__file__).resolve().parents[1]/"verify/stage7-audit-notification-apply.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
q=m.q

def state_fixture():
    old,show=scenario()
    canon_old={"values":deepcopy(old["prior_state"]["values"])}
    canon_new={"values":deepcopy(show["planned_values"])}
    actual=m.g.values(canon_new["values"],100);url=q.queue_url(ACCOUNT)
    actual[q.QUEUE].update(id=url,url=url,arn=q.queue_arn(ACCOUNT))
    actual[q.POLICY]["id"]=url
    actual[q.NOTIFY]["id"]=BUCKET
    before={"lineage":"example","serial":10};after={"lineage":"example","serial":13}
    return before,after,show,canon_old,canon_new

def live_fixture():
    return (
        {"QueueUrl":q.queue_url(ACCOUNT)},
        {"Attributes":{"QueueArn":q.queue_arn(ACCOUNT),"SqsManagedSseEnabled":"true","MessageRetentionPeriod":"345600",
            "VisibilityTimeout":"30","ReceiveMessageWaitTimeSeconds":"0","Policy":json.dumps(q.policy(ACCOUNT,BUCKET)),
            "ApproximateNumberOfMessages":"2"}},
        {"Tags":q.TAGS},
        {"QueueConfigurations":[{"Id":q.ID,"QueueArn":q.queue_arn(ACCOUNT),"Events":["s3:ObjectCreated:*"],
            "Filter":{"Key":{"FilterRules":[{"Name":"prefix","Value":q.prefix(ACCOUNT)}]}}}]})

class AuditApply(unittest.TestCase):
    def test_exact_state(self):
        actual=m.verify_post(*state_fixture(),ACCOUNT,BUCKET)
        self.assertEqual(len(actual),100)
    def test_state_reject(self):
        for addr,field,value in ((q.QUEUE,"sqs_managed_sse_enabled",False),(q.QUEUE,"arn","wrong"),
            (q.POLICY,"policy","{}"),(q.NOTIFY,"bucket","wrong"),(q.NOTIFY,"queue",[]),
            ("fake.r3","id","wrong")):
            fixture=state_fixture()
            m.g.values(fixture[-1]["values"],100)[addr][field]=value
            with self.assertRaises(ValueError,msg=addr+field):m.verify_post(*fixture,ACCOUNT,BUCKET)
    def test_queue_mirror(self):
        fixture=state_fixture();state=m.g.values(fixture[-1]["values"],100)[q.QUEUE]
        state["policy"]=json.dumps(q.policy(ACCOUNT,BUCKET))
        self.assertEqual(len(m.verify_post(*fixture,ACCOUNT,BUCKET)),100)
        state["policy"]="{}"
        with self.assertRaises(ValueError):m.verify_post(*fixture,ACCOUNT,BUCKET)
    def test_live(self):
        self.assertEqual(m.verify_live(*live_fixture(),ACCOUNT,BUCKET),2)
        for key,value in (("SqsManagedSseEnabled","false"),("MessageRetentionPeriod","60"),("Policy","{}"),("KmsMasterKeyId","other")):
            fixture=live_fixture();fixture[1]["Attributes"][key]=value
            with self.assertRaises(ValueError,msg=key):m.verify_live(*fixture,ACCOUNT,BUCKET)
        fixture=live_fixture();fixture[-1]["TopicConfigurations"]=[{}]
        with self.assertRaises(ValueError):m.verify_live(*fixture,ACCOUNT,BUCKET)
    def test_fresh_saved_plan(self):
        now=datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);(folder/"audit-notifications.tfplan").write_text("fixture")
            stamp=now+timedelta(seconds=2)
            j={"observed_at_utc":now.isoformat()};show={"timestamp":now.isoformat()}
            m.fresh(folder,j,show,stamp,start=True)
            with self.assertRaises(ValueError):m.fresh(folder,j,show,stamp+timedelta(hours=1),start=True)

if __name__=="__main__":unittest.main()
