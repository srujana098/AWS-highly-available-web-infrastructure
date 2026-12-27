"""Credential-free Stage 6 apply safety guards; no AWS calls."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

path = Path(__file__).resolve().parents[1] / "verify" / "stage6-iam-apply.py"
spec = importlib.util.spec_from_file_location("apply_guard", path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
ACCOUNT = "123456789012"
TOKEN = "s6iam-" + "a" * 24
DEFINITION = f"arn:aws:ecs:us-east-1:{ACCOUNT}:task-definition/project1-secure-apache:6"
NETWORK = {"subnets": ["subnet-a", "subnet-b"], "securityGroups": ["sg-a"],
           "assignPublicIp": "DISABLED"}


def fixture():
    return {"taskArn": f"arn:aws:ecs:us-east-1:{ACCOUNT}:task/project1-container-cluster/" + "b"*32,
            "clusterArn": f"arn:aws:ecs:us-east-1:{ACCOUNT}:cluster/project1-container-cluster",
            "taskDefinitionArn": DEFINITION, "startedBy": TOKEN, "group": "family:project1-secure-apache"}


class ApplyGuard(unittest.TestCase):
    def test_exact_test_identity(self):
        self.assertTrue(m.expected_test(fixture(), ACCOUNT, DEFINITION, TOKEN))

    def test_service_task_never_matches(self):
        t = fixture()
        t["group"] = "service:project1-secure-apache"
        self.assertFalse(m.expected_test(t, ACCOUNT, DEFINITION, TOKEN))

    def test_wrong_token_rejected(self):
        t = fixture()
        t["startedBy"] = "other"
        self.assertFalse(m.expected_test(t, ACCOUNT, DEFINITION, TOKEN))

    def test_wrong_account_or_revision_rejected(self):
        t = fixture()
        self.assertFalse(m.expected_test(t, "987654321098", DEFINITION, TOKEN))
        self.assertFalse(m.expected_test(t, ACCOUNT, DEFINITION + "1", TOKEN))

    def test_request_single_private_task_and_bounded_command(self):
        args = m.test_request({"networkConfiguration": {"awsvpcConfiguration": NETWORK}},
                              DEFINITION, TOKEN)
        self.assertEqual(args[:2], ["ecs", "run-task"])
        self.assertEqual(args[args.index("--count")+1], "1")
        self.assertEqual(args[args.index("--started-by")+1], TOKEN)
        self.assertEqual(args[args.index("--client-token")+1], TOKEN)
        self.assertEqual(json.loads(args[args.index("--network-configuration")+1]),
                         {"awsvpcConfiguration": NETWORK})
        command = json.loads(args[args.index("--overrides")+1])["containerOverrides"][0]["command"]
        self.assertIn("sleep 300", command[2])
        self.assertEqual(command[-1], TOKEN)
        self.assertNotIn("--enable-execute-command", args)

    def test_public_network_rejected(self):
        with self.assertRaises(m.Blocked):
            m.test_request({"networkConfiguration": {"awsvpcConfiguration":
                           dict(NETWORK, assignPublicIp="ENABLED")}}, DEFINITION, TOKEN)

    def test_network_drift_rejected(self):
        with self.assertRaises(m.Blocked):
            m.compare_network({"networkConfiguration": {"awsvpcConfiguration": NETWORK}},
                             {"network_configuration": [{"subnets": ["subnet-x"],
                              "security_groups": ["sg-a"], "assign_public_ip": False}]})

    def test_rollback_exact_trust_only(self):
        self.assertEqual(m.rollback_action(m.gate.original_trust(), ACCOUNT), "none")
        self.assertEqual(m.rollback_action(m.gate.hardened_trust(ACCOUNT), ACCOUNT), "restore")
        self.assertEqual(m.rollback_action({}, ACCOUNT), "unknown")

    def test_manifest_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            lines = []
            for name in sorted(m.FILES):
                (folder / name).write_bytes(b"fixture")
                lines.append(hashlib.sha256(b"fixture").hexdigest() + "  " + name + "\n")
            (folder / "evidence.sha256").write_text("".join(lines))
            m.check_manifest(folder)
            (folder / "plan.json").write_bytes(b"modified")
            with self.assertRaises(m.Blocked):
                m.check_manifest(folder)

    def test_manifest_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / "evidence.sha256").write_text("a"*64 + "  ../other\n")
            with self.assertRaises(m.Blocked):
                m.check_manifest(folder)
