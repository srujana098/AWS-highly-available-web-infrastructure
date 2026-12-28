import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("tag_apply",
    Path(__file__).parents[1] / "verify/stage6-ecs-cost-tag-apply.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A = "123456789012"
C = f"arn:aws:ecs:us-east-1:{A}:cluster/project1-container-cluster"
S = f"arn:aws:ecs:us-east-1:{A}:service/project1-container-cluster/project1-secure-apache"
TG = f"arn:aws:elasticloadbalancing:us-east-1:{A}:targetgroup/project1-container-web/1234"
TD = f"arn:aws:ecs:us-east-1:{A}:task-definition/project1:2"
DIGEST = "sha256:" + "a" * 64
EXPECTED = {"task_definition": TD, "network_configuration": [
    {"assign_public_ip": False, "subnets": ["subnet-a", "subnet-b"], "security_groups": ["sg-a"]}]}


def fixture(propagation="NONE", tagged=False):
    arns = [f"arn:aws:ecs:us-east-1:{A}:task/project1-container-cluster/{n:032x}" for n in (1, 2)]
    tasks = [{"taskArn": a, "clusterArn": C, "group": "service:project1-secure-apache",
              "launchType": "FARGATE", "lastStatus": "RUNNING", "desiredStatus": "RUNNING",
              "taskDefinitionArn": TD, "startedAt": "2026-12-26", "availabilityZone": "us-east-1" + az,
              "containers": [{"name": "apache", "lastStatus": "RUNNING", "imageDigest": DIGEST, "containerArn": a + "/container"}],
              "attachments": [{"type":"ElasticNetworkInterface", "status":"ATTACHED",
                               "details":[{"name":"privateIPv4Address", "value": "10.0.0." + str(n)}]}],
              "tags": [{"key": "Existing", "value": "unchanged"}] + ([{"key":"Project","value":m.PROJECT}] if tagged else [])}
             for a, az, n in zip(arns, "ab", (1, 2))]
    service = {"serviceArn": S, "clusterArn": C, "status": "ACTIVE", "launchType": "FARGATE",
               "runningCount":2, "desiredCount":2, "pendingCount":0, "propagateTags":propagation,
               "enableECSManagedTags":False, "taskDefinition":TD, "tags":[{"key":"Project","value":m.PROJECT}],
               "deployments":[{"id":"deployment", "status":"PRIMARY", "rolloutState":"COMPLETED",
                               "desiredCount":2, "runningCount":2, "pendingCount":0, "taskDefinition":TD}],
               "networkConfiguration":{"awsvpcConfiguration":{"assignPublicIp":"DISABLED","subnets":["subnet-b","subnet-a"],
                                                               "securityGroups":["sg-a"]}},
               "loadBalancers":[{"targetGroupArn":TG, "containerName":"apache", "containerPort":8080}]}
    return [{"services":[service]}, {"taskArns":arns}, {"tasks":tasks},
            {"TargetHealthDescriptions":[{"Target":{"Id":"10.0.0."+str(n),"Port":8080},
                                          "TargetHealth":{"State":"healthy"}} for n in (1,2)]}]


def snap(rows, propagation="NONE", tagged=False):
    return m.snapshot(lambda *a: rows.pop(0), A, C, S, TG, EXPECTED, DIGEST, propagation, tagged)


class Tests(unittest.TestCase):
    def test_exact_unchanged(self):
        b = snap(fixture())
        m.unchanged(b, snap(fixture("SERVICE"), "SERVICE"), False)
        m.unchanged(b, snap(fixture("SERVICE", True), "SERVICE", True), True)

    def test_reject_wrong_scope_health_and_image(self):
        for path, value in [
            ((0,"services",0,"clusterArn"), "other"),
            ((0,"services",0,"deployments",0,"rolloutState"), "IN_PROGRESS"),
            ((1,"nextToken"), "more"),
            ((2,"tasks",0,"group"), "service:unrelated"),
            ((2,"tasks",0,"containers",0,"imageDigest"), "sha256:" + "b"*64),
            ((2,"tasks",0,"availabilityZone"), "us-east-1b"),
            ((3,"TargetHealthDescriptions",0,"TargetHealth","State"), "unhealthy"),
            ((3,"TargetHealthDescriptions",0,"Target","Id"), "10.0.0.99"),
            ((2,"tasks",0,"tags"), [{"key":"Project","value":"other"}])]:
            rows = fixture()
            d = rows
            for k in path[:-1]:
                d = d[k]
            d[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                snap(rows)

    def test_reject_replacement_and_other_tags(self):
        before = snap(fixture())
        after = snap(fixture("SERVICE", True), "SERVICE", True)
        for key in ("deployment", "tasks", "targets", "service_tags"):
            changed = copy.deepcopy(after)
            changed[key] = "unexpected"
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.unchanged(before, changed, True)
        next(iter(after["task_tags"].values()))["Existing"] = "changed"
        with self.assertRaises(ValueError):
            m.unchanged(before, after, True)

    def test_final_plan(self):
        rows = [{"address":m.gate.ADDRESS if i==0 else "aws_example.r"+str(i),
                 "mode":"managed", "change":{"actions":["no-op"],"before":{"id":i},"after":{"id":i}}}
                for i in range(63)]
        saved = {"variables":{}, "resource_changes":copy.deepcopy(rows)}
        saved["resource_changes"][0]["change"]["actions"] = ["update"]
        plan = {"variables":{}, "resource_changes":rows}
        m.final_plan(plan, saved)
        for change in ("update","delete","create"):
            rows[1]["change"]["actions"] = [change]
            with self.assertRaises(ValueError):
                m.final_plan(plan, saved)
        rows[1]["change"]["actions"] = ["no-op"]
        plan["resource_drift"] = [{}]
        with self.assertRaises(ValueError):
            m.final_plan(plan, saved)

    def test_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in m.NEEDED:
                (folder/name).write_text(json.dumps(m.SUMMARY) if name=="results.json" else name)
            (folder/"checksums.txt").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest()+"  "+p.name+"\n"
                                                       for p in folder.iterdir()))
            self.assertEqual(len(m.manifest(folder)), len(m.NEEDED))
            (folder/"plan.json").write_text("tampered")
            with self.assertRaises(ValueError):
                m.manifest(folder)

    def test_archived_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/"001-aws-describe-tasks.stdout").write_text(json.dumps(fixture()[2]))
            self.assertEqual(m.approved_digest(path, TD), DIGEST)
            with self.assertRaises(ValueError):
                m.approved_digest(path, TD + "wrong")


if __name__ == "__main__":
    unittest.main()
