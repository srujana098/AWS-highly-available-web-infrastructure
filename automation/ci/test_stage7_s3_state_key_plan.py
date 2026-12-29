import copy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_s3_backend_readiness import state, A, S

spec=importlib.util.spec_from_file_location("statekey",Path(__file__).resolve().parents[1]/"verify/stage6-s3-state-key-plan.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
B=S["state"];OWNER="arn:aws:iam::"+A+":user/example"


def fixture():
    s=state();rows=[]
    for r in s["resources"]:
        a=r["instances"][0]["attributes"]
        rows.append(dict(address=r["type"]+"."+r["name"],mode="managed",
                         change=dict(actions=["no-op"],before=a,after=copy.deepcopy(a))))
    tags={"Name":"project1-terraform-state-key","Purpose":"TerraformState"}
    after={"description":"Project 1 Terraform state encryption only","customer_master_key_spec":"SYMMETRIC_DEFAULT",
           "key_usage":"ENCRYPT_DECRYPT","is_enabled":True,"enable_key_rotation":True,"multi_region":False,
           "deletion_window_in_days":30,"bypass_policy_lockout_safety_check":False,"tags":tags,
           "tags_all":{**tags,"Project":m.PROJECT,"ManagedBy":"Terraform"},"policy":json.dumps(m.key_policy(A,B,OWNER))}
    rows.append(dict(address=m.KEY,mode="managed",change=dict(actions=["create"],before=None,after=after)))
    plan=dict(applyable=True,complete=True,errored=False,variables={k:{"value":v} for k,v in
              {"expected_account_id":A,"state_bucket_name":B,m.VAR:OWNER}.items()},resource_changes=rows,
              planned_values={"root_module":{"resources":[{"mode":"data","address":m.IDENTITY,
              "type":"aws_caller_identity","provider_name":"registry.terraform.io/hashicorp/aws",
              "values":{"arn":OWNER,"account_id":A}}]}},
              checks=[{"address":{"to_display":m.KEY.removesuffix("[0]")},"status":"pass",
                       "instances":[{"address":{"to_display":m.KEY},"status":"pass"}]}])
    return s,plan


class StateKeyTests(unittest.TestCase):
    def check(self,change=None):
        s,p=fixture()
        if change:change(p)
        return m.verify_plan(p,s,A,B,OWNER)
    def test_one_create(self):self.assertTrue(self.check())
    def test_any_existing_update(self):
        with self.assertRaises(ValueError):self.check(lambda p:p["resource_changes"][0]["change"].update(actions=["update"]))
    def test_extra_create(self):
        with self.assertRaises(ValueError):self.check(lambda p:p["resource_changes"].append(copy.deepcopy(p["resource_changes"][-1])))
    def test_drift(self):
        with self.assertRaises(ValueError):self.check(lambda p:p.update(resource_drift=[{}]))
    def test_cross_account_provider(self):
        with self.assertRaises(ValueError):self.check(lambda p:p["planned_values"]["root_module"]["resources"][0]["values"].update(arn="other"))
    def test_bypass(self):
        with self.assertRaises(ValueError):self.check(lambda p:p["resource_changes"][-1]["change"]["after"].update(bypass_policy_lockout_safety_check=True))
    def test_wrong_policy(self):
        with self.assertRaises(ValueError):self.check(lambda p:p["resource_changes"][-1]["change"]["after"].update(policy="{}"))
    def test_scope(self):
        statements=m.key_policy(A,B,OWNER)["Statement"]
        self.assertEqual(statements[0]["Condition"]["StringEquals"]["aws:PrincipalArn"],"arn:aws:iam::"+A+":root")
        self.assertEqual(statements[2]["Condition"]["StringEquals"]["kms:ViaService"],"s3.us-east-1.amazonaws.com")
        contexts=statements[2]["Condition"]["StringLike"]["kms:EncryptionContext:aws:s3:arn"]
        self.assertEqual(len(contexts),4)
        self.assertTrue(all(x.startswith("arn:aws:s3:::"+B) for x in contexts))
        self.assertNotIn("kms:*",json.dumps(statements))
    def test_subject_guard(self):
        with self.assertRaises(ValueError):m.key_policy(A,B,"arn:aws:iam::"+A+":root")
    def test_source_pinned_optin(self):
        f=Path(__file__).resolve().parents[1]/"terraform/bootstrap/project1-state-key.tf"
        self.assertEqual(m.blob_sha(f.read_bytes()),m.SOURCE[f.name])
        self.assertIn("default     = null",f.read_text())
        self.assertIn("prevent_destroy = true",f.read_text())
    def test_wrong_input(self):
        with self.assertRaises(ValueError):self.check(lambda p:p["variables"]["state_bucket_name"].update(value="another"))
    def test_wrong_key_tags(self):
        with self.assertRaises(ValueError):self.check(lambda p:p["resource_changes"][-1]["change"]["after"]["tags_all"].update(Project="other"))

if __name__=="__main__":unittest.main()
