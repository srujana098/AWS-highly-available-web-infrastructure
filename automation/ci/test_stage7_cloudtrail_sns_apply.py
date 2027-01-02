from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from test_stage7_cloudtrail_sns_plan import scenario,ACCOUNT,BUCKET
from test_stage7_audit_notification_apply import live_fixture

spec=importlib.util.spec_from_file_location("sns_apply",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-sns-apply.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
s=m.s
ARN=s.topic_arn(ACCOUNT)
SUB=ARN+":12345678-1234-1234-1234-123456789abc"

def applied():
    old,show=scenario();before={"serial":10,"lineage":"fixture"};after={**before,"serial":16}
    original={"values":deepcopy(old["prior_state"]["values"])}
    canon={"values":deepcopy(show["planned_values"])}
    actual=m.g.values(canon["values"],103)
    actual[s.TRAIL]["sns_topic_arn"]=ARN
    actual[s.TOPIC].update(id=ARN,arn=ARN,policy=json.dumps(s.topic_policy(ACCOUNT)))
    actual[s.POLICY]["id"]=ARN
    actual[s.SUB].update(id=SUB,arn=SUB,pending_confirmation=False)
    actual[m.q.QUEUE]["policy"]=json.dumps(s.queue_policy(ACCOUNT,BUCKET))
    return before,after,show,original,canon

def live(actual):
    attrs={"Attributes":{"TopicArn":ARN,"Owner":ACCOUNT,"KmsMasterKeyId":actual[s.KEY]["arn"],
        "SubscriptionsConfirmed":"1","SubscriptionsPending":"0","SubscriptionsDeleted":"0","FifoTopic":"false",
        "Policy":json.dumps(s.topic_policy(ACCOUNT))}}
    tags={"Tags":[{"Key":k,"Value":val} for k,val in m.q.TAGS.items()]}
    sub={"SubscriptionArn":SUB,"TopicArn":ARN,"Owner":ACCOUNT,"Endpoint":m.q.queue_arn(ACCOUNT),"Protocol":"sqs"}
    return attrs,tags,{"Subscriptions":[sub]},{"Attributes":{**sub,"RawMessageDelivery":"false","PendingConfirmation":"false"}}

class SNSApply(unittest.TestCase):
    def test_post_exact_state(self):
        args=applied();actual=m.verify_post(*args,ACCOUNT,BUCKET)
        self.assertEqual(len(actual),103)
        self.assertEqual(actual[s.SUB]["arn"],SUB)
    def test_reject_post_changes(self):
        for addr,field,val in ((s.TRAIL,"sns_topic_arn","other"),(s.TRAIL,"enable_logging",False),
                (s.KEY,"policy","{}"),(m.q.POLICY,"policy","{}"),(m.q.QUEUE,"policy","{}"),
                (s.TOPIC,"kms_master_key_id","alias/aws/sns"),(s.SUB,"protocol","email"),(s.SUB,"pending_confirmation",True),
                (s.POLICY,"policy","{}")):
            args=applied();m.g.values(args[-1]["values"],103)[addr][field]=val
            with self.assertRaises(ValueError,msg=addr+field):m.verify_post(*args,ACCOUNT,BUCKET)
    def test_live_topic(self):
        args=applied();actual=m.verify_post(*args,ACCOUNT,BUCKET)
        m.verify_topic(*live(actual),actual,ACCOUNT)
        for idx,field,val in ((0,"KmsMasterKeyId","other"),(0,"SubscriptionsConfirmed","2"),(0,"Policy","{}"),
                (3,"PendingConfirmation","true"),(3,"RawMessageDelivery","true"),(3,"FilterPolicy",'{"foo":["bar"]}'),
                (3,"Endpoint","other")):
            rows=live(actual);rows[idx]["Attributes"][field]=val
            with self.assertRaises(ValueError,msg=field):m.verify_topic(*rows,actual,ACCOUNT)
        rows=live(actual);rows[2]["Subscriptions"].append(deepcopy(rows[2]["Subscriptions"][0]))
        with self.assertRaises(ValueError):m.verify_topic(*rows,actual,ACCOUNT)
    def test_live_queue_preserves_s3(self):
        values=live_fixture()
        values[1]["Attributes"]["Policy"]=json.dumps(s.queue_policy(ACCOUNT,BUCKET))
        self.assertEqual(m.verify_queue_after(*values,ACCOUNT,BUCKET),2)
        values[1]["Attributes"]["Policy"]=json.dumps(m.q.policy(ACCOUNT,BUCKET))
        with self.assertRaises(ValueError):m.verify_queue_after(*values,ACCOUNT,BUCKET)
    def test_freshness(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);saved=folder/"cloudtrail-sns.tfplan";saved.write_bytes(b"fixture")
            now=datetime(2027,1,2,13,tzinfo=timezone.utc);stamp=now-timedelta(minutes=5)
            os.utime(saved,(stamp.timestamp(),stamp.timestamp()))
            m.fresh(folder,{"observed_at_utc":stamp.isoformat()},{"timestamp":stamp.isoformat()},now,start=True)
            with self.assertRaises(ValueError):m.fresh(folder,{"observed_at_utc":stamp.isoformat()},{"timestamp":stamp.isoformat()},now+timedelta(hours=1))
    def test_absence_exact(self):
        m.absence_topic(b"",b"An error occurred (NotFound) when calling the GetTopicAttributes operation: Topic not found")
        for err in (b"AccessDenied", b"An error occurred (AccessDenied) when calling the GetTopicAttributes operation: Denied"):
            with self.assertRaises(ValueError):m.absence_topic(b"",err)
    def test_main_aliases(self):
        for name in ("s","F","v","a","q","f","g","e","c","d","r","p"):
            self.assertNotIn(name,m.main.__code__.co_varnames)
            self.assertNotIn(name,m.main.__code__.co_cellvars)

if __name__=="__main__":unittest.main()
