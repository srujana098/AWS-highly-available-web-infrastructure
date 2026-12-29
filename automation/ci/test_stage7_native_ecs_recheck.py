"""Offline regression tests for the four ECS fields and isolated follow-up."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("recheck", Path(__file__).parents[1] / "verify/stage6-native-ecs-recheck.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def service():
    return {"serviceArn":"service", "clusterArn":"cluster","taskDefinition":"definition",
            "status":"ACTIVE","launchType":"FARGATE","deploymentConfiguration":{
                "deploymentCircuitBreaker":{"enable":True,"rollback":True}},
            "enableExecuteCommand":False,"propagateTags":"SERVICE"}


SCOPE = {"account":"123456789012","service":"service","cluster":"cluster",
         "values":{m.native.gate.ADDRESS:{"task_definition":"definition"}}}


class Tests(unittest.TestCase):
    def test_all_four_pass_and_extra_metadata_allowed(self):
        e = service()
        e["deploymentConfiguration"]["deploymentCircuitBreaker"]["additionalMetadata"] = "irrelevant"
        self.assertEqual([x["status"] for x in m.native.ecs_control_states(e).values()], ["PASS"]*4)

    def test_false_or_unexpected_value_is_not_pass(self):
        e = service()
        e["deploymentConfiguration"]["deploymentCircuitBreaker"]["enable"] = False
        e["deploymentConfiguration"]["deploymentCircuitBreaker"]["rollback"] = False
        e["enableExecuteCommand"] = True
        e["propagateTags"] = "NONE"
        self.assertEqual([x["status"] for x in m.native.ecs_control_states(e).values()], ["FAIL"]*4)

    def test_omitted_fields_not_treated_as_disabled_or_failed(self):
        self.assertEqual([x["status"] for x in m.native.ecs_control_states({}).values()], ["BLOCKED"]*4)
        e = service()
        e.pop("enableExecuteCommand")
        self.assertEqual(m.native.ecs_control_states(e)["ECS Exec disabled"],
                         {"observed":"NOT_RETURNED","status":"BLOCKED"})

    def test_wrong_types_not_accepted(self):
        e = service()
        e["enableExecuteCommand"] = 0
        e["deploymentConfiguration"]["deploymentCircuitBreaker"]["enable"] = "true"
        e["propagateTags"] = {"private":"unexpected"}
        self.assertEqual([x["status"] for x in m.native.ecs_control_states(e).values()],
                         ["BLOCKED","PASS","BLOCKED","BLOCKED"])

    def test_exact_two_reads_include_tags(self):
        calls = []
        def read(*args):
            calls.append(args)
            return {"Account":SCOPE["account"]} if args[0] == "sts" else {"services":[service()]}
        result = m.review(read, SCOPE)
        self.assertEqual(calls, [("sts","get-caller-identity"),("ecs","describe-services","--cluster","cluster",
                                 "--services","service","--include","TAGS")])
        self.assertTrue(all(x["status"] == "PASS" for x in result.values()))

    def test_wrong_account_stops_before_service(self):
        calls = []
        def read(*args):
            calls.append(args)
            return {"Account":"other"}
        with self.assertRaises(ValueError):
            m.review(read, SCOPE)
        self.assertEqual(calls, [("sts","get-caller-identity")])

    def test_wrong_resource_or_definition_blocked(self):
        for key in ("serviceArn","clusterArn","taskDefinition"):
            e = service()
            e[key] = "different"
            with self.assertRaises(ValueError):
                m.service_record({"services":[e]}, SCOPE)
        with self.assertRaises(ValueError):
            m.service_record({"services":[service(),service()]}, SCOPE)

    def test_original_summary_preserved_and_shape_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            p = private / "stage6-native-security-audit-dummy"
            p.mkdir()
            rows = [{"area":m.native.AREAS[i%10],"control":str(i),"status":"PASS"} for i in range(55)]
            rows += [{"area":"ECS","control":m.native.ECS_COMBINED_CONTROL,"status":"FAIL"}]
            rows += [{"area":"ECS","control":"review"+str(i),"status":"REVIEW"} for i in range(4)]
            rows += [{"area":"ECS","control":"pending"+str(i),"status":"PENDING"} for i in range(3)]
            report = {"checks":rows,"counts":m.EXPECTED_COUNTS,"aws_reads":53,"aws_mutations":False,
                      "formal_acceptance":False,"full_prowler_equivalence":False}
            f = p/"results.json"
            def save():
                f.write_text(json.dumps(report))
                (p/"checksums.txt").write_text(m.native.apply.digest(f)+"  results.json\n")
            save()
            self.assertEqual(m.original_result(p,private)[0], report)
            rows[55]["control"] = "another failure"
            save()
            with self.assertRaises(ValueError):
                m.original_result(p,private)


if __name__ == "__main__":
    unittest.main()
