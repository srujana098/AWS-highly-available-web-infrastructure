import copy
import json
import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location("workload",Path(__file__).resolve().parents[1]/"verify/stage6-s3-workload-remediation.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
A="project1-alb-bucket";S="project1-s3-access-audit-0123456789abcdef";B="project1-state";K="arn:aws:kms:us-east-1:123456789012:key/abc"
def row(addr,v,actions=None):
    return {"mode":"managed","address":addr,"change":{"actions":actions or ["no-op"],"before":v,"after":v}}
def baseline():
    values=[row(m.BUCKET,{"bucket":A,"id":A,"logging":[]})]
    values.extend(row("aws_test.example["+str(i)+"]",{"id":str(i)}) for i in range(62))
    return {"complete":True,"applyable":True,"variables":{"old":{"value":"one"}},"resource_changes":values}
def proposed():
    b=baseline()
    p=copy.deepcopy(b);p["variables"][m.VAR]={"value":S}
    n=row(m.ADD,{"bucket":A,"target_bucket":S,"target_prefix":"alb-logs/"},["create"]);n["change"]["before"]=None
    p["resource_changes"].append(n)
    return b,p
def backend():
    return {"backend":{"type":"s3","config":{"bucket":B,"region":"us-east-1","key":"project1/workload/terraform.tfstate","encrypt":True,"use_lockfile":True,"kms_key_id":None}}}
class TestWorkload(unittest.TestCase):
    def test_exact(self):
        b,p=proposed();m.verify_plan(p,b,A,S)
    def test_wrong_target(self):
        b,p=proposed();p["resource_changes"][-1]["change"]["after"]["target_bucket"]="wrong"
        with self.assertRaises(ValueError):m.verify_plan(p,b,A,S)
    def test_existing_update(self):
        b,p=proposed();p["resource_changes"][0]["change"]["actions"]=["update"]
        with self.assertRaises(ValueError):m.verify_plan(p,b,A,S)
    def test_final(self):
        b,p=proposed();f=copy.deepcopy(p);n=f["resource_changes"][-1]["change"];n["before"]=n["after"];n["actions"]=["no-op"]
        self.assertFalse(m.verify_final(f,p,A,S))
    def test_mirror(self):
        old={"bucket":A,"logging":[]};new={**old,"logging":[{"target_bucket":S,"target_prefix":"alb-logs/"}]}
        self.assertTrue(m.mirror_only([{"address":m.BUCKET,"change":{"actions":["update"],"before":old,"after":new}}],A,S))
        with self.assertRaises(ValueError):m.mirror_only([{"address":m.BUCKET,"change":{"actions":["update"],"before":old,"after":{**new,"bucket":"wrong"}}}],A,S)
    def test_backend(self):
        a=backend();b=copy.deepcopy(a);b["backend"]["config"]["kms_key_id"]=K;m.backend_guard(a,b,B,K)
        b["backend"]["config"]["key"]="other"
        with self.assertRaises(ValueError):m.backend_guard(a,b,B,K)
    def test_exact_interrupted_account_guard(self):
        old=backend();old["backend"]["config"]["allowed_account_ids"]=["123456789012"]
        recover=copy.deepcopy(old);recover["backend"]["config"].update(allowed_account_ids=None,kms_key_id=K)
        m.permitted_interrupted_backend(old,recover,B,K,"123456789012")
        with self.assertRaises(ValueError):m.backend_guard(old,recover,B,K)
        recover["backend"]["config"]["allowed_account_ids"]=["123456789012"]
        m.backend_guard(old,recover,B,K)
        with self.assertRaises(ValueError):m.permitted_interrupted_backend(old,recover,B,K,"123456789012")
    def test_interruption_other_diff_rejected(self):
        old=backend();old["backend"]["config"]["allowed_account_ids"]=["123456789012"]
        recover=copy.deepcopy(old);recover["backend"]["config"].update(allowed_account_ids=None,kms_key_id=K,profile="unexpected")
        with self.assertRaises(ValueError):m.permitted_interrupted_backend(old,recover,B,K,"123456789012")
    def test_private_backend_config_contains_account_guard(self):
        self.assertEqual(m.private_backend_config(B,K,"123456789012"),
                         'bucket = "project1-state"\nallowed_account_ids = ["123456789012"]\nkms_key_id = "'+K+'"\n')
        with self.assertRaises(ValueError):m.private_backend_config(B,K,"wrong")
    def test_restored_status(self):
        original=backend();original["backend"]["config"]["allowed_account_ids"]=["123456789012"]
        interrupted=copy.deepcopy(original);interrupted["backend"]["config"].update(allowed_account_ids=None,kms_key_id=K)
        corrected=copy.deepcopy(original);corrected["backend"]["config"]["kms_key_id"]=K
        encode=lambda value:json.dumps(value).encode()
        self.assertFalse(m.restored_backend_status(encode(original),encode(interrupted),encode(interrupted),B,K,"123456789012"))
        self.assertTrue(m.restored_backend_status(encode(original),encode(interrupted),encode(corrected),B,K,"123456789012"))
        corrected["backend"]["config"]["key"]="other"
        with self.assertRaises(ValueError):m.restored_backend_status(encode(original),encode(interrupted),encode(corrected),B,K,"123456789012")
    def test_restore_only_blocks_mutations(self):
        for args in (["apply","plan"],["plan"],["state","push","file"],["init","-migrate-state"],["destroy"],["state","rm","resource"]):
            self.assertFalse(m.restore_terraform_allowed(args))
        self.assertTrue(m.restore_terraform_allowed(["state","pull"]))
        self.assertTrue(m.restore_terraform_allowed(["init","-reconfigure","-input=false","-no-color","-get=false","-lockfile=readonly","-backend-config=private.hcl"]))
    def test_workload_budget_updated_without_changing_key_history(self):
        self.assertEqual(str(m.WORKLOAD_CEILING),"2000")
        self.assertEqual(str(m.b.a.CEILING),"1500")
        self.assertEqual(str(m.workload_budget_guard("1950")),"1950")
        self.assertEqual(str(m.workload_budget_guard("1900.00")),"1900.00")
    def test_workload_budget_denies_missing_headroom(self):
        for v in ("1950.01","2000","UNKNOWN","-1","NaN","1e3"):
            with self.subTest(v=v),self.assertRaises(ValueError):m.workload_budget_guard(v)
    def test_state_version(self):
        a={"VersionId":"old","ServerSideEncryption":"AES256"};b={"VersionId":"new","ServerSideEncryption":"aws:kms","SSEKMSKeyId":K}
        m.head_migration(a,b,K)
        with self.assertRaises(ValueError):m.head_migration(a,{**b,"VersionId":"old"},K)
    def test_state_rows(self):
        d={"resources":[{"mode":"managed","type":"aws_x","name":"example","instances":[{"index_key":"a","attributes":{"id":"a"}},{"index_key":2,"attributes":{"id":"b"}}]}]}
        self.assertEqual(set(m.state_rows(d)),{'aws_x.example["a"]','aws_x.example[2]'})
if __name__=="__main__":unittest.main()
