from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_audit_notification_final_review import noop_fixture,ACCOUNT,BUCKET

spec=importlib.util.spec_from_file_location("sns_plan",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-sns-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def scenario():
    baseline,ctx=noop_fixture()
    # Historical fixture has synthetic placeholder managed addresses.
    actual=m.g.values(baseline["prior_state"]["values"],100)
    for addr,fields in ((m.TRAIL,{"arn":m.trail_arn(ACCOUNT),"enable_logging":True,"is_multi_region_trail":True,
                                  "sns_topic_name":"","sns_topic_arn":""}),
                        (m.KEY,{"arn":"arn:aws:kms:us-east-1:"+ACCOUNT+":key/test","policy":json.dumps({"Version":"2012-10-17","Statement":[
                            {"Sid":"EnableAccountIAM","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::"+ACCOUNT+":root"},"Action":"kms:*","Resource":"*"}]})})):
        if addr not in actual:
            old=next(x for x in actual if x.startswith("fake.") and x not in (m.TRAIL,m.KEY))
            for key in ("planned_values","prior_state"):
                section=baseline[key]["values"] if key=="prior_state" else baseline[key]
                row=next(z for z in section["root_module"]["resources"] if z["address"]==old);row.update(address=addr,values=deepcopy(fields))
            row=m.g.rows(baseline,100)[old];row["address"]=addr;actual.pop(old)
        else:
            row=m.g.rows(baseline,100)[addr]
            for key in ("planned_values","prior_state"):
                section=baseline[key]["values"] if key=="prior_state" else baseline[key]
                next(z for z in section["root_module"]["resources"] if z["address"]==addr)["values"]=deepcopy(fields)
        row["change"]={"actions":["no-op"],"before":deepcopy(fields),"after":deepcopy(fields),"after_unknown":{}}
        actual[addr]=fields
    new=deepcopy(baseline);new["applyable"]=True
    for addr,change in ((m.TRAIL,{"sns_topic_name":m.NAME,"sns_topic_arn":None}),
                        (m.KEY,{"policy":json.dumps(m.key_policy(json.loads(actual[m.KEY]["policy"]),ACCOUNT))}),
                        (m.q.POLICY,{"policy":json.dumps(m.queue_policy(ACCOUNT,BUCKET))})):
        ch=m.g.rows(new,100)[addr]["change"];ch["actions"]=["update"];ch["after"].update(change)
        if addr==m.TRAIL:ch["after_unknown"]={"sns_topic_arn":True}
        row=next(z for z in new["planned_values"]["root_module"]["resources"] if z["address"]==addr)
        row["values"]=deepcopy(ch["after"])
    vals={m.TOPIC:{"name":m.NAME,"fifo_topic":False,"kms_master_key_id":actual[m.KEY]["arn"],"tags_all":m.q.TAGS},
          m.POLICY:{"arn":m.topic_arn(ACCOUNT),"policy":json.dumps(m.topic_policy(ACCOUNT))},
          m.SUB:{"topic_arn":m.topic_arn(ACCOUNT),"protocol":"sqs","endpoint":m.q.queue_arn(ACCOUNT),"raw_message_delivery":False}}
    for addr,val in vals.items():
        new["resource_changes"].append({"address":addr,"mode":"managed","change":{"actions":["create"],"before":None,"after":deepcopy(val),"after_unknown":{}}})
        new["planned_values"]["root_module"]["resources"].append({"address":addr,"mode":"managed","values":deepcopy(val)})
    return baseline,new

class SNSPlan(unittest.TestCase):
    def test_candidate_only_intended_changes(self):
        raw=(m.HERE.parent/"terraform/workload"/m.FILE).read_bytes()
        old=json.loads(raw);new=json.loads(m.candidate_source(raw));rs=new["resource"];account=m.q.ACCOUNT_VAR
        self.assertEqual(json.loads(rs["aws_sns_topic_policy"]["stage7_cloudtrail_notifications"]["policy"]),m.topic_policy(account))
        self.assertEqual(rs["aws_sns_topic_subscription"]["stage7_cloudtrail_notifications"]["endpoint"],m.q.queue_arn(account))
        self.assertEqual(rs["aws_sns_topic"]["stage7_cloudtrail_notifications"]["kms_master_key_id"],"${aws_kms_key.stage7_cloudtrail.arn}")
        for k in ("aws_sns_topic","aws_sns_topic_policy","aws_sns_topic_subscription"):rs.pop(k)
        original=old["resource"];trail=rs["aws_cloudtrail"]["stage7_object_audit"]
        self.assertEqual(trail.pop("sns_topic_name"),m.NAME)
        self.assertEqual(trail["depends_on"][-2:],[m.POLICY,m.SUB]);trail["depends_on"]=trail["depends_on"][:-2]
        for resource,name in (("aws_kms_key","stage7_cloudtrail"),("aws_sqs_queue_policy","stage7_audit_notifications")):
            rs[resource][name]["policy"]=original[resource][name]["policy"]
        self.assertEqual(new,old)
    def test_exact_plan(self):
        old,new=scenario()
        self.assertEqual(m.verify_plan(new,old,ACCOUNT,BUCKET),{"create_count":3,"update_count":3,"existing_noops":97,"delete_count":0,"replacement_count":0})
    def test_reject_unapproved(self):
        for addr,field,val in ((m.TRAIL,"enable_logging",False),(m.TRAIL,"sns_topic_name","other"),
            (m.TRAIL,"sns_topic_arn","other"),(m.KEY,"policy","{}"),(m.q.POLICY,"policy","{}"),
            (m.TOPIC,"kms_master_key_id","alias/aws/sns"),(m.POLICY,"policy","{}"),(m.SUB,"endpoint","other"),
            (m.SUB,"raw_message_delivery",True),(m.SUB,"protocol","email")):
            old,new=scenario();m.g.rows(new,103)[addr]["change"]["after"][field]=val
            next(z for z in new["planned_values"]["root_module"]["resources"] if z["address"]==addr)["values"][field]=val
            with self.assertRaises(ValueError,msg=addr+field):m.verify_plan(new,old,ACCOUNT,BUCKET)
    def test_scoped_policy(self):
        trail=m.topic_policy(ACCOUNT)["Statement"][1]
        self.assertEqual(trail["Principal"],{"Service":"cloudtrail.amazonaws.com"})
        self.assertEqual(trail["Condition"],{"ArnEquals":{"aws:SourceArn":m.trail_arn(ACCOUNT)}})
        old={"Version":"2012-10-17","Statement":[]};new=m.key_policy(old,ACCOUNT)
        self.assertEqual(old["Statement"],[])
        for stmt in new["Statement"]:
            self.assertEqual(stmt["Condition"]["StringEquals"],{"kms:EncryptionContext:aws:sns:topicArn":m.topic_arn(ACCOUNT)})
        self.assertEqual(new["Statement"][1]["Condition"]["ArnEquals"],{"aws:SourceArn":m.topic_arn(ACCOUNT)})
        self.assertEqual(m.queue_policy(ACCOUNT,BUCKET)["Statement"][:2],m.q.policy(ACCOUNT,BUCKET)["Statement"])
    def test_main_aliases(self):
        for name in ("F","f","v","a","q","g","r","p","c","d","e"):
            self.assertNotIn(name,m.main.__code__.co_varnames)
            self.assertNotIn(name,m.main.__code__.co_cellvars)

if __name__=="__main__":unittest.main()
