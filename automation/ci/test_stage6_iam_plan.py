"""Stage 6.3 IAM metadata normalization must remain fail-closed."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "stage6_iam_plan", Path(__file__).resolve().parents[1] / "verify/stage6-iam-plan.py"
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
ACCOUNT = "123456789012"
POLICY = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": "ecr:DescribeImages",
    "Resource": f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/project1-test"
}]}
PROVIDER = f"arn:aws:iam::{ACCOUNT}:oidc-provider/{gate.ISSUER}"
TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
    "Principal": {"Federated": PROVIDER},
    "Condition": {"StringEquals": {gate.ISSUER + ":aud": "sts.amazonaws.com",
                                    gate.ISSUER + ":sub": gate.SUBJECT}}
}]}
THUMB = "a" * 40


def change(address, before, after, actions):
    return {"address": address, "mode": "managed",
            "change": {"before": copy.deepcopy(before), "after": copy.deepcopy(after),
                       "actions": actions}}


def fixture():
    tagfields = {"tags": {}, "tags_all": dict(gate.DEFAULT_TAGS)}
    oidc = {"arn": PROVIDER, "url": gate.ISSUER,
            "client_id_list": ["sts.amazonaws.com"], "thumbprint_list": [THUMB], **tagfields}
    role = {"arn": f"arn:aws:iam::{ACCOUNT}:role/{gate.RELEASE_NAME}",
            "name": gate.RELEASE_NAME, "max_session_duration": 3600,
            "assume_role_policy": json.dumps(TRUST), "managed_policy_arns": [],
            "inline_policy": [{"name": gate.POLICY_NAME, "policy": json.dumps(POLICY)}],
            **tagfields}
    explicit = {"name": gate.POLICY_NAME, "role": gate.RELEASE_NAME,
                "policy": json.dumps(POLICY)}
    execution = {"name": gate.ROLE_NAME, "arn": f"arn:aws:iam::{ACCOUNT}:role/{gate.ROLE_NAME}",
                 "assume_role_policy": json.dumps(gate.original_trust())}
    target = dict(execution, assume_role_policy=json.dumps(gate.hardened_trust(ACCOUNT)))
    variables = {"expected_account_id": {"value": ACCOUNT}}
    baseline = {"variables": variables, "planned_values": {"root_module": {"resources": [
        {"address": gate.RELEASE_ROLE, "values": role},
        {"address": gate.RELEASE_POLICY, "values": explicit},
    ]}}}
    plan = {"variables": variables, "resource_changes": [
        change(gate.ROLE, execution, target, ["update"]),
        change(gate.OIDC, oidc, oidc, ["no-op"]),
        change(gate.RELEASE_ROLE, role, role, ["no-op"]),
        change(gate.RELEASE_POLICY, explicit, explicit, ["no-op"]),
    ], "resource_drift": [
        change(gate.OIDC, dict(oidc, tags=None), oidc, ["update"]),
        change(gate.RELEASE_ROLE, dict(role, tags=None, inline_policy=[]), role, ["update"]),
    ]}
    return copy.deepcopy(plan), copy.deepcopy(baseline)


def live_fixture():
    return {
        "get-open-id-connect-provider": {"Url": gate.ISSUER, "ClientIDList": ["sts.amazonaws.com"],
                                         "ThumbprintList": [THUMB],
                                         "Tags": [{"Key": k, "Value": v} for k, v in gate.DEFAULT_TAGS.items()]},
        "get-role": {"Role": {"Arn": f"arn:aws:iam::{ACCOUNT}:role/{gate.RELEASE_NAME}",
                              "MaxSessionDuration": 3600, "AssumeRolePolicyDocument": TRUST,
                              "Tags": [{"Key": k, "Value": v} for k, v in gate.DEFAULT_TAGS.items()]}},
        "list-attached-role-policies": {"AttachedPolicies": []},
        "list-role-policies": {"PolicyNames": [gate.POLICY_NAME]},
        "get-role-policy": {"PolicyDocument": POLICY},
    }


class IamMetadataGate(unittest.TestCase):
    def setUp(self):
        self.plan, self.baseline = fixture()

    def assert_blocked(self):
        with self.assertRaises(SystemExit):
            gate.verify_plan(self.plan, ACCOUNT, self.baseline)

    def test_exact_metadata_reconciliation(self):
        self.assertTrue(gate.verify_plan(self.plan, ACCOUNT, self.baseline))

    def test_metadata_requires_reviewed_baseline(self):
        with self.assertRaises(SystemExit):
            gate.verify_plan(self.plan, ACCOUNT)

    def test_unknown_tag_blocked(self):
        self.plan["resource_drift"][0]["change"]["before"]["tags"] = {"Unknown": None}
        self.assert_blocked()

    def test_effective_tag_change_blocked(self):
        self.plan["resource_drift"][0]["change"]["before"]["tags_all"] = {}
        self.assert_blocked()

    def test_thumbprint_change_blocked(self):
        self.plan["resource_drift"][0]["change"]["before"]["thumbprint_list"] = ["b" * 40]
        self.assert_blocked()

    def test_audience_change_blocked(self):
        self.plan["resource_drift"][0]["change"]["before"]["client_id_list"] = ["wrong"]
        self.assert_blocked()

    def test_inline_metadata_wrong_policy_blocked(self):
        self.plan["resource_drift"][1]["change"]["before"]["inline_policy"] = [
            {"name": gate.POLICY_NAME, "policy": "{}"}]
        self.assert_blocked()

    def test_inline_metadata_extra_policy_blocked(self):
        self.plan["resource_drift"][1]["change"]["before"]["inline_policy"] = [
            {"name": "unknown", "policy": "{}"}]
        self.assert_blocked()

    def test_role_trust_change_blocked(self):
        self.plan["resource_drift"][1]["change"]["before"]["assume_role_policy"] = "{}"
        self.assert_blocked()

    def test_explicit_managed_policy_change_blocked(self):
        self.plan["resource_changes"][3]["change"]["after"]["policy"] = "{}"
        self.assert_blocked()

    def test_release_role_update_blocked(self):
        self.plan["resource_changes"][2]["change"]["actions"] = ["update"]
        self.assert_blocked()

    def test_unknown_drift_blocked(self):
        self.plan["resource_drift"].append(change("aws_iam_role.other", {"x": 1}, {"x": 2}, ["update"]))
        self.assert_blocked()

    def test_live_exact_release(self):
        replies = live_fixture()
        gate.verify_live_release(lambda _, op, *args: replies[op], self.plan, self.baseline, ACCOUNT)

    def test_live_policy_change_blocked(self):
        replies = live_fixture()
        replies["get-role-policy"] = {"PolicyDocument": {}}
        with self.assertRaises(SystemExit):
            gate.verify_live_release(lambda _, op, *args: replies[op], self.plan, self.baseline, ACCOUNT)

    def test_live_extra_attachment_blocked(self):
        replies = live_fixture()
        replies["list-attached-role-policies"] = {"AttachedPolicies": [{"PolicyName": "other"}]}
        with self.assertRaises(SystemExit):
            gate.verify_live_release(lambda _, op, *args: replies[op], self.plan, self.baseline, ACCOUNT)

    def test_live_thumbprint_change_blocked(self):
        replies = live_fixture()
        replies["get-open-id-connect-provider"]["ThumbprintList"] = ["b" * 40]
        with self.assertRaises(SystemExit):
            gate.verify_live_release(lambda _, op, *args: replies[op], self.plan, self.baseline, ACCOUNT)
