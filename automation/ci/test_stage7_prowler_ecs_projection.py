import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("ecs_projection", Path(__file__).parents[1]/"verify/stage6-prowler-ecs-projection.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A = "123456789012"
BASE = f"arn:aws:ecs:us-east-1:{A}:"
C = BASE+"cluster/project1-container-cluster"
S = BASE+"service/project1-container-cluster/project1-secure-apache"
TD = BASE+"task-definition/project1-secure-apache:2"
SCOPE = A,C,S,TD


def fixture():
    return (
        {"clusterArn": C, "status": "ACTIVE", "settings": [{"name":"containerInsights","value":"enhanced"}]},
        {"serviceArn": S, "clusterArn": C, "taskDefinition": TD, "status":"ACTIVE", "launchType":"FARGATE",
         "platformVersion":"1.4.0", "platformFamily":"Linux",
         "networkConfiguration":{"awsvpcConfiguration":{"assignPublicIp":"DISABLED"}}},
        {"taskDefinitionArn":TD, "status":"ACTIVE", "family":"project1-secure-apache", "revision":2,
         "requiresCompatibilities":["FARGATE"], "networkMode":"awsvpc", "containerDefinitions":[
             {"name":"apache","privileged":False,"readonlyRootFilesystem":True,"user":"1001",
              "logConfiguration":{"logDriver":"awslogs","options":{"secret":"PRIVATE_OPTION"}},
              "environment":[{"name":"PRIVATE_VAR","value":"PRIVATE_VALUE"}],"secrets":[{"valueFrom":"PRIVATE_SECRET"}]}]},
    )


class Tested(unittest.TestCase):
    def test_exact_scope(self):
        s = {"account":A,"cluster":C,"service":S,"values":{m.native.gate.ADDRESS:{"task_definition":TD}}}
        self.assertEqual(m.project_scope(s), SCOPE)
        s["service"] = S+"2"
        with self.assertRaises(ValueError):
            m.project_scope(s)

    def test_projection_excludes_sensitive_fields_and_preserves_check_inputs(self):
        out = m.project(*fixture(), SCOPE)
        self.assertNotIn("PRIVATE",json.dumps(out))
        self.assertFalse(out["service"]["assign_public_ip"])
        self.assertEqual(out["cluster"]["settings"][0]["value"], "enhanced")
        self.assertTrue(out["task"]["container_definitions"][0]["readonly_rootfilesystem"])
        self.assertEqual(out["task"]["container_definitions"][0]["user"], "1001")

    def test_preserve_insecure_fields_not_normalize_to_safe(self):
        c,s,t = fixture()
        c["settings"][0]["value"]="disabled"
        s["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"]="ENABLED"
        t["pidMode"]="host"
        t["containerDefinitions"][0].update(privileged=True, readonlyRootFilesystem=False, user="")
        out=m.project(c,s,t,SCOPE)
        self.assertEqual(out["cluster"]["settings"][0]["value"],"disabled")
        self.assertTrue(out["service"]["assign_public_ip"])
        self.assertEqual(out["task"]["pid_mode"],"host")
        self.assertTrue(out["task"]["container_definitions"][0]["privileged"])
        self.assertFalse(out["task"]["container_definitions"][0]["readonly_rootfilesystem"])

    def test_fail_closed_on_unexpected_identity_or_missing_platform(self):
        for change in (lambda c,s,t:s.update(taskDefinition=TD+"0"),
                       lambda c,s,t:s.pop("platformFamily"),
                       lambda c,s,t:t["containerDefinitions"].append({"name":"other"}),
                       lambda c,s,t:c.update(clusterArn=C+"2")):
            c,s,t=fixture()
            change(c,s,t)
            with self.assertRaises(ValueError):
                m.project(c,s,t,SCOPE)

    def test_only_exact_four_requests(self):
        c,s,t=fixture()
        responses=[{"Account":A},{"clusters":[c]},{"services":[s]},{"taskDefinition":t}]
        calls=[]
        def read(*args):
            calls.append(args)
            return responses.pop(0)
        m.read_projection(read,SCOPE)
        self.assertEqual(calls,[
            ("sts","get-caller-identity"),
            ("ecs","describe-clusters","--clusters",C,"--include","SETTINGS"),
            ("ecs","describe-services","--cluster",C,"--services",S),
            ("ecs","describe-task-definition","--task-definition",TD)])

    def test_wrong_account_stops_before_discovery(self):
        calls=[]
        def read(*args):
            calls.append(args)
            return {"Account":"000000000000"}
        with self.assertRaises(ValueError):
            m.read_projection(read,SCOPE)
        self.assertEqual(len(calls),1)

    def test_container_runner_syntax(self):
        compile(m.RUNNER,"runner","exec")
        self.assertEqual(len(m.CHECKS),8)


if __name__=="__main__":
    unittest.main()
