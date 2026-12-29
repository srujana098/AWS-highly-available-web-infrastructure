import copy
import hashlib
import tempfile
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


    def saved_fixture(self, d, original="a", revised="b"):
        report = {"draft_sha256":revised,"original_draft_sha256":original,"revision":"sns_owner_account_only",
                  "provider_version":"6.75.0","terraform_version":"1.17.2","candidate_resources":20,
                  "required_inputs":len(m.combined.VARIABLES),"valid":True,"warning_count":0}
        report.update({k:False for k in ("actions_enabled","rule_enabled","trail_logging_enabled","real_plan",
                                        "aws_mutations","formal_acceptance")})
        for name in m.VALIDATION_FILES:
            (d/name).write_text("")
        (d/"results.json").write_text(json.dumps(report))
        (d/"version.stdout").write_text(json.dumps({"terraform_version":"1.17.2"}))
        (d/"validate.stdout").write_text(json.dumps({"valid":True,"error_count":0,"warning_count":0}))
        self.manifest(d)
        return report

    def manifest(self, d):
        (d/"checksums.txt").write_text("".join(hashlib.sha256((d/n).read_bytes()).hexdigest()+"  "+n+"\n"
                                                for n in sorted(m.VALIDATION_FILES)))

    def test_resume_exact_saved_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            expected = self.saved_fixture(d)
            self.assertEqual(m.saved_revision_validation(d, "a", "b"), expected)
            with self.assertRaises(ValueError):
                m.saved_revision_validation(d, "a", "wrong")
            with self.assertRaises(ValueError):
                m.saved_revision_validation(d, "wrong", "b")

    def test_resume_rejects_tampering_or_new_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.saved_fixture(d)
            (d/"init.stderr").write_text("changed")
            with self.assertRaises(ValueError):
                m.saved_revision_validation(d,"a","b")
            self.saved_fixture(d)
            (d/"unexpected").touch()
            with self.assertRaises(ValueError):
                m.saved_revision_validation(d,"a","b")

    def test_resume_rejects_rehashed_scope_or_invalid_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for flag in ("actions_enabled","rule_enabled","trail_logging_enabled","aws_mutations","formal_acceptance"):
                report = self.saved_fixture(d)
                report[flag] = True
                (d/"results.json").write_text(json.dumps(report))
                self.manifest(d)
                with self.assertRaises(ValueError):
                    m.saved_revision_validation(d,"a","b")
            self.saved_fixture(d)
            (d/"validate.stdout").write_text(json.dumps({"valid":False,"error_count":1,"warning_count":0}))
            self.manifest(d)
            with self.assertRaises(ValueError):
                m.saved_revision_validation(d,"a","b")


if __name__=="__main__":
    unittest.main()
