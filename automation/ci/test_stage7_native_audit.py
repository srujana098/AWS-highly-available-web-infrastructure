"""Offline adversarial and representative native security audit fixtures."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("native", Path(__file__).parents[1] / "verify/stage6-native-security-audit.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Tests(unittest.TestCase):
    def test_read_allowlist_rejects_mutation_or_broad_discovery(self):
        with patch.object(m.subprocess, "run") as run:
            for service, op in (("ecs", "update-service"), ("ecr", "start-image-scan"),
                                ("s3api", "get-object"), ("iam", "list-users"),
                                ("cloudtrail", "lookup-events"), ("logs", "get-log-events")):
                with self.assertRaises(ValueError):
                    m.Reader()(service, op)
            run.assert_not_called()

    def test_read_bounded_and_single_attempt(self):
        p = subprocess.CompletedProcess([], 0, b'{"Account":"123456789012"}', b"")
        r = m.Reader()
        with patch.object(m.subprocess, "run", return_value=p) as run:
            self.assertEqual(r("sts", "get-caller-identity")["Account"], "123456789012")
            args = run.call_args.args[0]
            self.assertIn("--no-paginate", args)
            self.assertEqual(run.call_args.kwargs["env"]["AWS_MAX_ATTEMPTS"], "1")
            r.calls = m.MAX_CALLS
            with self.assertRaises(ValueError):
                r("sts", "get-caller-identity")
            self.assertEqual(run.call_count, 1)

    def test_denied_repository_policy_not_treated_as_absent(self):
        with patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 254, b"", b"An error occurred (AccessDeniedException) when calling the GetRepositoryPolicy operation")):
            with self.assertRaises(m.ReadError):
                m.Reader()("ecr", "get-repository-policy", "--repository-name", "dummy")

    def test_repository_policy_exact_absence(self):
        with patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 254, b"", b"An error occurred (RepositoryPolicyNotFoundException) when calling the GetRepositoryPolicy operation")):
            self.assertIsNone(m.Reader()("ecr", "get-repository-policy", "--repository-name", "dummy"))

    def test_pagination_and_malformed_data_blocked(self):
        for raw in (b'{"NextToken":"more"}', b'{"nextToken":"more"}', b'{"IsTruncated":true}', b'[]', b'not json'):
            with patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, raw, b"")):
                with self.assertRaises(m.ReadError):
                    m.Reader()("ec2", "describe-security-groups", "--group-ids", "sg-dummy")

    def test_exact_response_rejects_extra_wrong_duplicate_and_missing(self):
        for rows in ([{"id":"a"},{"id":"b"}], [{"id":"b"}], [{"id":"a"},{"id":"a"}], []):
            with self.assertRaises(ValueError):
                m.exact_rows({"rows":rows}, "rows", "id", ["a"])
        self.assertEqual(m.exact_rows({"rows":[{"id":"a"}]}, "rows", "id", ["a"]), {"a":{"id":"a"}})

    def test_policy_review_accepts_order_not_expanded_permission(self):
        a = {"Statement":[{"Action":["s3:GetObject","s3:ListBucket"],"Resource":"test","Effect":"Allow"}]}
        b = {"Statement":[{"Action":["s3:ListBucket","s3:GetObject"],"Resource":"test","Effect":"Allow"}]}
        self.assertTrue(m.policy_equal(a, json.dumps(b)))
        b["Statement"][0]["Action"].append("s3:PutObject")
        self.assertFalse(m.policy_equal(a, b))

    def test_manifest_requires_every_file_and_valid_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            f = p / "result.json"
            f.write_text("{}")
            (p / "checksums.txt").write_text(m.apply.digest(f) + "  result.json\n")
            self.assertEqual(set(m.complete_manifest(p)), {"result.json"})
            f.write_text("changed")
            with self.assertRaises(ValueError):
                m.complete_manifest(p)
            (p / "checksums.txt").write_text(m.apply.digest(f) + "  result.json\n")
            (p / "unlisted").touch()
            with self.assertRaises(ValueError):
                m.complete_manifest(p)

    def test_cloudtrail_pending_not_pass(self):
        a = m.Audit(lambda *args: self.fail("Unexpected AWS read"), {"values":{}})
        with contextlib.redirect_stdout(io.StringIO()):
            a.group("CloudTrail", a.cloudtrail)
        self.assertEqual([x["status"] for x in a.rows], ["PENDING"])

    def test_failure_blocked_does_not_stop_other_area_or_false_pass(self):
        a = m.Audit(None, {"values":{}})
        def fail():
            a.check("A failed control", False)
            raise m.ReadError("AWS read failed: iam get-role")
        with contextlib.redirect_stdout(io.StringIO()):
            a.group("IAM", fail)
            a.group("CloudTrail", a.cloudtrail)
        self.assertEqual([x["status"] for x in a.rows], ["FAIL","BLOCKED","PENDING"])

    def test_kms_wrong_key_rejects_before_followup(self):
        calls = []
        def read(*args):
            calls.append(args)
            return {"KeyMetadata":{"Arn":"wrong"}}
        a = m.Audit(read, {"values":{"aws_kms_key.logs":{"arn":"expected"}}})
        with contextlib.redirect_stdout(io.StringIO()):
            a.group("KMS", a.kms)
        self.assertEqual(len(calls), 1)
        self.assertEqual(a.rows[0]["status"], "BLOCKED")

    def test_kms_positive_and_disabled_rotation(self):
        key = {"arn":"dummy","policy":json.dumps({"Statement":[]})}
        for rotation in (True, False):
            data = [{"KeyMetadata":{"Arn":"dummy","Enabled":True,"KeyState":"Enabled","KeyManager":"CUSTOMER",
                                   "KeyUsage":"ENCRYPT_DECRYPT","KeySpec":"SYMMETRIC_DEFAULT"}},
                    {"KeyRotationEnabled":rotation},{"Policy":key["policy"]}]
            a = m.Audit(lambda *args: data.pop(0), {"values":{"aws_kms_key.logs":key}})
            with contextlib.redirect_stdout(io.StringIO()):
                a.group("KMS", a.kms)
            self.assertEqual([x["status"] for x in a.rows], ["PASS", "PASS" if rotation else "FAIL", "PASS"])

    def test_ecr_absent_policy_pass_existing_policy_fails(self):
        repo = {"name":"dummy","arn":"arn:dummy","repository_url":"dummy"}
        policy = '{"rules":[]}'
        for actual in (None, {"policyText":"{}"}):
            responses = [{"repositories":[{"repositoryArn":"arn:dummy","registryId":"123456789012","repositoryName":"dummy",
                          "imageTagMutability":"IMMUTABLE","imageScanningConfiguration":{"scanOnPush":True},
                          "encryptionConfiguration":{"encryptionType":"AES256"}}]},
                         {"registryId":"123456789012","repositoryName":"dummy","lifecyclePolicyText":policy}, actual,
                         {"imageDetails":[{"imageDigest":"sha256:dummy","registryId":"123456789012","repositoryName":"dummy"}]}]
            a = m.Audit(lambda *args: responses.pop(0), {"values":{"aws_ecr_repository.app":repo,
                "aws_ecr_lifecycle_policy.app":{"policy":policy}}, "account":"123456789012","approved":"sha256:dummy"})
            with contextlib.redirect_stdout(io.StringIO()):
                a.group("ECR", a.ecr)
            self.assertEqual([x["status"] for x in a.rows], ["PASS"]*4 + ["PASS" if actual is None else "FAIL", "PASS","REVIEW"])

    def test_logs_prefix_collision_blocks(self):
        a = m.Audit(lambda *args: {"logGroups":[{"logGroupName":"exact"},{"logGroupName":"exact-other"}]},
                    {"values":{},"groups":{"exact":{"kms_key_id":"test"}}})
        with contextlib.redirect_stdout(io.StringIO()):
            a.group("CloudWatch", a.cloudwatch)
        self.assertEqual([x["status"] for x in a.rows], ["BLOCKED"])

    def test_s3_two_buckets_and_owner_bound_every_call(self):
        policy = '{"Statement":[]}'
        a = "123456789012"
        scope = {"account":a, "bootstrap":{"aws_s3_bucket":{"bucket":"state-dummy"},
                    "aws_s3_bucket_policy":{"policy":policy}}, "values":{
                    "aws_s3_bucket.access_logs":{"bucket":"logs-dummy"}, "aws_s3_bucket_policy.access_logs":{"policy":policy}}}
        responses = {
            "get-public-access-block":{"PublicAccessBlockConfiguration":{k:True for k in
                ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")}},
            "get-bucket-policy-status":{"PolicyStatus":{"IsPublic":False}},
            "get-bucket-policy":{"Policy":policy},
            "get-bucket-encryption":{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}},
            "get-bucket-versioning":{"Status":"Enabled"},
            "get-bucket-ownership-controls":{"OwnershipControls":{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}}
        }
        calls = []
        def read(service, op, *args):
            self.assertEqual(service, "s3api")
            self.assertEqual(args[0], "--bucket")
            self.assertIn(args[1], {"state-dummy","logs-dummy"})
            self.assertEqual(args[2:], ("--expected-bucket-owner",a))
            calls.append((op,args[1]))
            return responses[op]
        for b in (False, True):
            responses["get-bucket-policy-status"]["PolicyStatus"]["IsPublic"] = b
            audit = m.Audit(read, scope)
            with contextlib.redirect_stdout(io.StringIO()):
                audit.group("S3", audit.s3)
            statuses = [x["status"] for x in audit.rows]
            self.assertEqual(statuses.count("PASS"), 10 if b else 12)
            self.assertEqual(statuses.count("FAIL"), 2 if b else 0)
        self.assertEqual(len(calls), 24)

    def test_iam_exact_names_and_extra_policy_detected(self):
        account = "123456789012"
        scope = {"values":{}}
        p = '{"Statement":[]}'
        for key in ("execution","flow","github_release"):
            scope["values"]["aws_iam_role."+key] = {"name":key,"arn":"arn:"+key,"assume_role_policy":p}
            scope["values"]["aws_iam_role_policy."+key] = {"name":key+"-policy","policy":p}
        scope["values"]["aws_iam_openid_connect_provider.github"] = {"arn":"oidc-expected"}
        for extra in (False, True):
            calls = []
            def read(svc, op, *args):
                self.assertEqual(svc, "iam")
                calls.append(op)
                if op == "get-open-id-connect-provider":
                    self.assertEqual(args, ("--open-id-connect-provider-arn","oidc-expected"))
                    return {"Url":"token.actions.githubusercontent.com","ClientIDList":["sts.amazonaws.com"]}
                self.assertIn(args[1], ("execution","flow","github_release"))
                key = args[1]
                if op == "get-role":
                    return {"Role":{"Arn":"arn:"+key,"AssumeRolePolicyDocument":json.loads(p)}}
                if op == "list-attached-role-policies":
                    return {"AttachedPolicies":[{"PolicyArn":"unexpected"}] if extra else []}
                if op == "list-role-policies":
                    return {"PolicyNames":[key+"-policy"]}
                self.assertEqual(args[2:], ("--policy-name",key+"-policy"))
                return {"RoleName":key,"PolicyName":key+"-policy","PolicyDocument":json.loads(p)}
            audit = m.Audit(read, scope)
            with contextlib.redirect_stdout(io.StringIO()):
                audit.group("IAM", audit.iam)
            self.assertEqual(len(calls), 13)
            self.assertEqual([x["status"] for x in audit.rows].count("FAIL"), 3 if extra else 0)
            self.assertNotIn("BLOCKED", [x["status"] for x in audit.rows])

    def test_waf_wrong_association_blocks_second_call(self):
        calls = []
        def read(*args):
            calls.append(args)
            return {"WebACL":{"ARN":"wrong"}}
        a = m.Audit(read, {"values":{},"acl":{"ARN":"expected"},"lb":"dummy"})
        with contextlib.redirect_stdout(io.StringIO()):
            a.group("WAF", a.waf)
        self.assertEqual(len(calls), 1)
        self.assertEqual(a.rows[0]["status"], "BLOCKED")

    def test_ecs_definition_drift_stops_task_discovery(self):
        c = "cluster-dummy"
        svc = "service-dummy"
        expected = {"network_configuration":[{"subnets":["sub"],"security_groups":["sg"]}],
                    "task_definition":"expected"}
        data = [{"clusters":[{"clusterArn":c,"status":"ACTIVE","settings":[{"name":"containerInsights","value":"enabled"}]}]},
                {"services":[{"clusterArn":c,"serviceArn":svc,"status":"ACTIVE","launchType":"FARGATE",
                "runningCount":2,"desiredCount":2,"pendingCount":0,"propagateTags":"SERVICE","enableExecuteCommand":False,
                "deploymentConfiguration":{"deploymentCircuitBreaker":{"enable":True,"rollback":True}},
                "networkConfiguration":{"awsvpcConfiguration":{"assignPublicIp":"DISABLED","subnets":["sub"],"securityGroups":["sg"]}},
                "taskDefinition":"unexpected"}]}]
        audit = m.Audit(lambda *args:data.pop(0), {"cluster":c,"service":svc,"values":{m.gate.ADDRESS:expected}})
        with contextlib.redirect_stdout(io.StringIO()):
            audit.group("ECS", audit.ecs)
        self.assertFalse(data)
        self.assertEqual([x["status"] for x in audit.rows], ["PASS"]*4+["BLOCKED"])


if __name__ == "__main__":
    unittest.main()
