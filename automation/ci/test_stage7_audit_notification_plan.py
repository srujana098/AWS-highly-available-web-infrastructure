from copy import deepcopy
import importlib.util
import json
import runpy
from pathlib import Path
import unittest
from test_stage7_cloudtrail_cloudwatch_final_review import fixture,ACCOUNT
from test_stage7_cloudtrail_multiregion_plan import historical_source

spec=importlib.util.spec_from_file_location("audit_notification",Path(__file__).resolve().parents[1]/"verify/stage7-audit-notification-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BUCKET="project1-cloudtrail-example"

def scenario():
    old,_=fixture();old["applyable"]=False
    new=deepcopy(old);new["applyable"]=True
    vals={
        m.QUEUE:{"name":m.NAME,"sqs_managed_sse_enabled":True,"fifo_queue":False,"message_retention_seconds":345600,
                 "visibility_timeout_seconds":30,"receive_wait_time_seconds":0,"tags_all":m.TAGS},
        m.POLICY:{"queue_url":m.queue_url(ACCOUNT),"policy":json.dumps(m.policy(ACCOUNT,BUCKET))},
        m.NOTIFY:{"bucket":BUCKET,"eventbridge":False,"queue":[{"id":m.ID,"queue_arn":m.queue_arn(ACCOUNT),
                   "events":["s3:ObjectCreated:*"],"filter_prefix":m.prefix(ACCOUNT),"filter_suffix":""}]}}
    for addr,v in vals.items():
        new["resource_changes"].append({"address":addr,"mode":"managed","change":{"actions":["create"],"before":None,
            "after":deepcopy(v),"after_unknown":{}}})
        new["planned_values"]["root_module"]["resources"].append({"address":addr,"mode":"managed","values":deepcopy(v)})
    return old,new

class AuditNotification(unittest.TestCase):
    def test_exact_candidate(self):
        raw=m.f.q.candidate_source(runpy.run_path(str(m.HERE/"stage7-cloudtrail-multiregion-corrected-plan.py"))["candidate_source"](historical_source()))
        self.assertEqual((m.HERE.parent/"terraform/workload"/m.FILE).read_bytes(),m.candidate_source(raw))
        old=json.loads(raw);new=json.loads(m.candidate_source(raw))
        added=set(new["resource"])-set(old["resource"])
        self.assertEqual(added,{"aws_sqs_queue","aws_sqs_queue_policy","aws_s3_bucket_notification"})
        for k in added:new["resource"].pop(k)
        self.assertEqual(old,new)
        with self.assertRaises(ValueError):m.candidate_source(m.candidate_source(raw))
    def test_exact_plan(self):
        old,new=scenario()
        self.assertEqual(m.verify_plan(new,old,ACCOUNT,BUCKET),{"create_count":3,"update_count":0,"existing_noops":97,"delete_count":0,"replacement_count":0})
    def test_reject_unapproved(self):
        for addr,field,val in ((m.QUEUE,"sqs_managed_sse_enabled",False),(m.QUEUE,"message_retention_seconds",60),
            (m.POLICY,"policy","{}"),(m.POLICY,"queue_url","other"),(m.NOTIFY,"bucket","other"),
            (m.NOTIFY,"eventbridge",True),(m.NOTIFY,"queue",[]),(m.q.TRAIL,"enable_logging",False)):
            old,new=scenario();row=m.g.rows(new,100)[addr]
            row["change"]["after"][field]=val;m.g.values(new["planned_values"],100)[addr][field]=val
            with self.assertRaises(ValueError,msg=addr+field):m.verify_plan(new,old,ACCOUNT,BUCKET)
        old,new=scenario();m.g.rows(new,100)["fake.r3"]["change"]["actions"]=["update"]
        with self.assertRaises(ValueError):m.verify_plan(new,old,ACCOUNT,BUCKET)
    def test_empty_notification_response(self):
        for raw in (b"",b"\n",b"{}",b"  {}\n"):
            self.assertEqual(m.notification_absence(raw),{})
        for raw in (b"null",b"[]",b'{"QueueConfigurations":[{"Id":"existing"}]}',
                    b'{"EventBridgeConfiguration":{}}',b"not-json",b'{"Error":"denied"}'):
            with self.assertRaises(ValueError,msg=repr(raw)):m.notification_absence(raw)
    def test_policy_scope(self):
        pol=m.policy(ACCOUNT,BUCKET)["Statement"][0]
        self.assertEqual(pol["Principal"],{"Service":"s3.amazonaws.com"})
        self.assertEqual(pol["Condition"]["ArnEquals"],{"aws:SourceArn":"arn:aws:s3:::"+BUCKET})
        self.assertEqual(pol["Condition"]["StringEquals"],{"aws:SourceAccount":ACCOUNT})

if __name__=="__main__":unittest.main()
