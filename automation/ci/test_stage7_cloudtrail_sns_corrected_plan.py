from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_cloudtrail_sns_plan import scenario,ACCOUNT,BUCKET

spec=importlib.util.spec_from_file_location("sns_corrected",Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-sns-corrected-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
s=m.s
ARN=s.topic_arn(ACCOUNT)

def default_policy():
    return {"Version":"2012-10-17","Id":"__default_policy_ID","Statement":[{"Sid":"__default_statement_ID",
        "Effect":"Allow","Principal":{"AWS":"*"},"Action":sorted(m.DEFAULT_ACTIONS),"Resource":ARN,
        "Condition":{"StringEquals":{"AWS:SourceOwner":ACCOUNT}}}]}

def partial_fixture():
    baseline,original=scenario();canon={"values":deepcopy(baseline["prior_state"]["values"])}
    ctx={"canonical":canon,"actual":m.g.values(canon["values"],100),"state":{"lineage":"fixture","serial":10},
        "sns_show":original,"owner":{"Account":ACCOUNT}}
    partial=deepcopy(canon)
    values=m.g.values(partial["values"],100);learned=m.g.rows(original,103)
    for addr in (s.KEY,m.q.POLICY):
        values[addr].update(deepcopy(learned[addr]["change"]["after"]))
    values[m.q.QUEUE]["policy"]=json.dumps(s.queue_policy(ACCOUNT,BUCKET))
    topic=deepcopy(learned[s.TOPIC]["change"]["after"]);topic.update(id=ARN,arn=ARN,policy=json.dumps(default_policy()))
    partial["values"]["root_module"]["resources"].append({"address":s.TOPIC,"mode":"managed","values":topic})
    state={"lineage":"fixture","serial":13}
    return state,partial,ctx

def corrected_fixture():
    state,partial,ctx=partial_fixture()
    actual=m.g.values(partial["values"],101)
    new=deepcopy(ctx["sns_show"]);new["prior_state"]={"values":deepcopy(partial["values"])}
    rows=m.g.rows(new,103)
    for addr,value in actual.items():
        if addr==s.TRAIL:continue
        rows[addr]["change"]={"actions":["no-op"],"before":deepcopy(value),"after":deepcopy(value),"after_unknown":{}}
        next(x for x in new["planned_values"]["root_module"]["resources"] if x["address"]==addr)["values"]=deepcopy(value)
    policy=json.dumps(m.corrected_policy(ACCOUNT));rows[s.POLICY]["change"]["after"]["policy"]=policy
    next(x for x in new["planned_values"]["root_module"]["resources"] if x["address"]==s.POLICY)["values"]["policy"]=policy
    new["resource_drift"]=[]
    return new,ctx,partial

class SNSCorrected(unittest.TestCase):
    def test_only_wildcard_correction(self):
        before=s.topic_policy(ACCOUNT);after=m.corrected_policy(ACCOUNT)
        self.assertNotIn("sns:*",after["Statement"][-1]["Action"])
        self.assertIn("sns:Publish",after["Statement"][-1]["Action"])
        self.assertEqual(after["Statement"][-1]["Condition"],before["Statement"][-1]["Condition"])
        self.assertEqual(after["Statement"][:2],before["Statement"][:2])
        raw=(m.HERE.parent/"terraform/workload"/s.FILE).read_bytes()
        initial=json.loads(s.candidate_source(raw));candidate=json.loads(m.candidate_source(raw))
        row=candidate["resource"]["aws_sns_topic_policy"]["stage7_cloudtrail_notifications"]
        self.assertEqual(json.loads(row["policy"]),m.corrected_policy(m.q.ACCOUNT_VAR))
        row["policy"]=initial["resource"]["aws_sns_topic_policy"]["stage7_cloudtrail_notifications"]["policy"]
        self.assertEqual(initial,candidate)
    def test_partial_exact(self):
        state,partial,ctx=partial_fixture()
        self.assertEqual(len(m.verify_partial(state,partial,ctx)),101)
    def test_partial_reject_another_change(self):
        for addr,key,val in ((s.TRAIL,"sns_topic_name",s.NAME),(s.KEY,"policy","{}"),(m.q.POLICY,"policy","{}"),
                              (s.TOPIC,"kms_master_key_id","wrong"),(m.q.QUEUE,"policy","{}")):
            state,partial,ctx=partial_fixture();m.g.values(partial["values"],101)[addr][key]=val
            with self.assertRaises(ValueError,msg=addr+key):m.verify_partial(state,partial,ctx)
    def test_reported_topic_defaults_only(self):
        state,partial,ctx=partial_fixture()
        topic=m.g.values(partial["values"],101)[s.TOPIC]
        ch=m.g.rows(ctx["sns_show"],103)[s.TOPIC]["change"]
        self.assertEqual(len(m.EMPTY_TOPIC_TEXT|m.ZERO_TOPIC_RATES),18)
        for field in m.EMPTY_TOPIC_TEXT|m.ZERO_TOPIC_RATES:
            ch["after"][field]=None;topic[field]="" if field in m.EMPTY_TOPIC_TEXT else 0
            ch.get("after_unknown",{}).pop(field,None)
        self.assertEqual(len(m.verify_partial(state,partial,ctx)),101)
        for field in m.EMPTY_TOPIC_TEXT|m.ZERO_TOPIC_RATES:
            original=topic[field]
            topic[field]="unexpected" if field in m.EMPTY_TOPIC_TEXT else 1
            with self.assertRaises(ValueError,msg=field):m.verify_partial(state,partial,ctx)
            topic[field]=original
    def test_optional_defaults_do_not_accept_permissions_or_boolean_rate(self):
        self.assertFalse(m.topic_optional_default("kms_master_key_id",None,""))
        self.assertFalse(m.topic_optional_default("sqs_success_feedback_sample_rate",None,False))
        self.assertFalse(m.topic_optional_default("sqs_success_feedback_role_arn","a",""))
        self.assertFalse(m.topic_optional_default("http_failure_feedback_role_arn",None,"arn:changed"))
        self.assertFalse(m.topic_optional_default("lambda_success_feedback_sample_rate",None,10))
    def test_owner_default(self):
        m.owner_default(json.dumps(default_policy()),ACCOUNT)
        for field,value in (("Condition",{}),("Action",["sns:*"]),("Resource","*"),("Principal",{"AWS":"arn:aws:iam::000000000000:root"})):
            policy=default_policy();policy["Statement"][0][field]=value
            with self.assertRaises(ValueError,msg=field):m.owner_default(json.dumps(policy),ACCOUNT)
    def test_exact_observed_legacy_default_policy(self):
        state,partial,ctx=partial_fixture()
        policy=default_policy();policy["Version"]="2008-10-17"
        policy["Statement"][0]["Action"]=["SNS:GetTopicAttributes","SNS:SetTopicAttributes","SNS:AddPermission",
            "SNS:RemovePermission","SNS:DeleteTopic","SNS:Subscribe","SNS:ListSubscriptionsByTopic","SNS:Publish"]
        topic=m.g.values(partial["values"],101)[s.TOPIC];topic["policy"]=json.dumps(policy)
        ch=m.g.rows(ctx["sns_show"],103)[s.TOPIC]["change"]
        for field in m.EMPTY_TOPIC_TEXT|m.ZERO_TOPIC_RATES:
            ch["after"][field]=None;topic[field]="" if field in m.EMPTY_TOPIC_TEXT else 0
            ch.get("after_unknown",{}).pop(field,None)
        self.assertEqual(len(m.verify_partial(state,partial,ctx)),101)
        for field,value in (("Version","1999-01-01"),("Id","other")):
            bad=deepcopy(policy);bad[field]=value
            with self.assertRaises(ValueError):m.owner_default(json.dumps(bad),ACCOUNT)
        for key,value in (("Action",["sns:Publish"]),("Action",policy["Statement"][0]["Action"]+["sns:Receive"]),
                          ("Condition",{"StringEquals":{"AWS:SourceOwner":"000000000000"}}),
                          ("Sid","other"),("Resource","*")):
            bad=deepcopy(policy);bad["Statement"][0][key]=value
            with self.assertRaises(ValueError,msg=key):m.owner_default(json.dumps(bad),ACCOUNT)
    def test_exact_corrected_plan(self):
        new,ctx,partial=corrected_fixture()
        result=m.verify_corrected_plan(new,ctx,partial)
        self.assertEqual((result["create_count"],result["update_count"],result["existing_noops"]),(2,1,100))
    def test_reject_unapproved(self):
        for addr,field,val in ((s.POLICY,"policy",json.dumps(s.topic_policy(ACCOUNT))),(s.SUB,"endpoint","bad"),
            (s.TRAIL,"enable_logging",False),(s.TRAIL,"sns_topic_arn","wrong"),(s.TOPIC,"kms_master_key_id","bad")):
            new,ctx,partial=corrected_fixture()
            m.g.rows(new,103)[addr]["change"]["after"][field]=val
            m.g.values(new["planned_values"],103)[addr][field]=val
            with self.assertRaises(ValueError,msg=addr+field):m.verify_corrected_plan(new,ctx,partial)
    def test_main_aliases(self):
        for name in ("u","s","F","v","a","q","f","g","e","c","d","r","p"):
            self.assertNotIn(name,m.main.__code__.co_varnames)
            self.assertNotIn(name,m.main.__code__.co_cellvars)

if __name__=="__main__":unittest.main()
