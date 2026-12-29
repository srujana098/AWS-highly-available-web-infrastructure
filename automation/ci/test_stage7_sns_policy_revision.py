import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("revision", Path(__file__).parents[1]/"verify/stage7-sns-policy-revision.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
ACCOUNT = "123456789012"
TOPIC = f"arn:aws:sns:us-east-1:{ACCOUNT}:project1-monitoring-alerts"


def candidate():
    policy = {"Version":"2012-10-17", "Statement":[
        {"Sid":"OwnerManagement","Effect":"Allow","Principal":{"AWS":f"arn:aws:iam::{ACCOUNT}:root"},
         "Action":["sns:GetTopicAttributes","sns:SetTopicAttributes","sns:Subscribe",
                   "sns:ListSubscriptionsByTopic","sns:DeleteTopic","sns:TagResource","sns:UntagResource",
                   "sns:ListTagsForResource"],"Resource":TOPIC},
        {"Sid":"Project1AlarmPublish","Effect":"Allow","Principal":{"Service":"cloudwatch.amazonaws.com"},
         "Action":"sns:Publish","Resource":TOPIC,"Condition":{
            "ArnEquals":{"aws:SourceArn":[f"arn:aws:cloudwatch:us-east-1:{ACCOUNT}:alarm:{n}"
                                         for n in m.combined.m.alerts.ALARM_NAMES]},
            "StringEquals":{"aws:SourceAccount":ACCOUNT}}}]}
    return {"provider":{"aws":{"allowed_account_ids":[ACCOUNT]}},
            "resource":{"aws_sns_topic_policy":{"stage7_alerts":{"policy":json.dumps(policy)}},
                        "aws_cloudwatch_metric_alarm":{"one":{"actions_enabled":False}},
                        "aws_cloudwatch_event_rule":{"stage7_deployment_failed":{"state":"DISABLED"}},
                        "aws_cloudtrail":{"stage7_object_audit":{"enable_logging":False}}}}


def scan_fixture(original=True):
    findings = set(m.review.FINDINGS)
    if not original:
        findings.remove(m.FINDING)
    return {"findings":[{"check_id":k,"resource":v} for k,v in sorted(findings)],
            "failed":len(findings),"passed":35-len(findings),"reported_resource_count":20,
            "resources_with_checks":12,"extra_addresses_checked":["provider.aws"],
            "default_provider_alias_count":1,"no_check_addresses":[],
            "security_gate_pass":False,"formal_acceptance":False,"aws_mutations":False}


class Tests(unittest.TestCase):
    def test_exact_revision(self):
        original=candidate()
        before=copy.deepcopy(original)
        revised=m.revise(original)
        self.assertEqual(original,before)
        self.assertTrue(m.check_revision(original,revised))
        p=json.loads(m.policy_block(revised)["policy"])
        self.assertEqual(p["Statement"][0]["Condition"],{"StringEquals":{"aws:PrincipalAccount":ACCOUNT}})

    def test_reject_policy_scope_broadening(self):
        original=candidate()
        for flag in ("account","wildcard","source","action","extra"):
            revised=m.revise(original)
            p=json.loads(m.policy_block(revised)["policy"])
            if flag=="account":
                p["Statement"][0]["Condition"]["StringEquals"]["aws:PrincipalAccount"]="210987654321"
            elif flag=="wildcard":
                p["Statement"][0]["Principal"]="*"
            elif flag=="source":
                del p["Statement"][1]["Condition"]
            elif flag=="action":
                p["Statement"][0]["Action"].append("sns:Publish")
            else:
                p["Statement"].append(copy.deepcopy(p["Statement"][0]))
            m.policy_block(revised)["policy"]=json.dumps(p)
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                m.check_revision(original,revised)

    def test_reject_other_candidate_changes(self):
        original=candidate()
        revised=m.revise(original)
        revised["resource"]["aws_cloudtrail"]["stage7_object_audit"]["enable_logging"]=True
        with self.assertRaises(ValueError):
            m.check_revision(original,revised)

    def test_expected_finding_delta(self):
        self.assertEqual(m.compare_scan(scan_fixture(),scan_fixture(False)),13)

    def test_no_unrelated_finding_or_coverage_waiver(self):
        for flag in ("finding","coverage","passed","acceptance"):
            after=scan_fixture(False)
            if flag=="finding":
                after["findings"].pop()
            elif flag=="coverage":
                after["resources_with_checks"]=11
            elif flag=="passed":
                after["passed"]=21
            else:
                after["security_gate_pass"]=True
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                m.compare_scan(scan_fixture(),after)


if __name__=="__main__":
    unittest.main()
