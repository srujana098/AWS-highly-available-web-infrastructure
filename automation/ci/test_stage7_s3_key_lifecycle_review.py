import copy
import unittest
from test_stage7_s3_state_key_plan import fixture,m,A,B,OWNER

LEGACY={"id":m.RULE_ID,"enabled":True,"abort_incomplete_multipart_upload_days":7,
        "prefix":"","tags":{},"expiration":[],"noncurrent_version_expiration":[],
        "noncurrent_version_transition":[],"transition":[]}
RULE={"id":m.RULE_ID,"status":"Enabled","prefix":"","filter":[{
    "prefix":"","and":[],"tag":[],"object_size_greater_than":None,"object_size_less_than":None}],
    "abort_incomplete_multipart_upload":[{"days_after_initiation":7}],
    "expiration":[],"noncurrent_version_expiration":[],"noncurrent_version_transition":[],"transition":[]}


def sample():
    s,p=fixture()
    by={r["address"]:r["change"] for r in p["resource_changes"]}
    bucket=next(r["instances"][0]["attributes"] for r in s["resources"] if r["type"]=="aws_s3_bucket")
    life=next(r["instances"][0]["attributes"] for r in s["resources"] if r["type"]=="aws_s3_bucket_lifecycle_configuration")
    bucket["lifecycle_rule"]=[]
    life["bucket"]=B;life["rule"]=[copy.deepcopy(RULE)]
    before=copy.deepcopy(bucket);after={**before,"lifecycle_rule":[copy.deepcopy(LEGACY)]}
    p["resource_drift"]=[{"address":m.BUCKET_ADDRESS,"mode":"managed",
                         "change":{"actions":["update"],"before":before,"after":after}}]
    by[m.BUCKET_ADDRESS].update(before=copy.deepcopy(after),after=copy.deepcopy(after))
    by[m.LIFECYCLE_ADDRESS].update(before=copy.deepcopy(life),after=copy.deepcopy(life))
    p["prior_state"]={"values":{"root_module":{"resources":[
        {"address":m.BUCKET_ADDRESS,"mode":"managed","values":copy.deepcopy(after)},
        {"address":m.LIFECYCLE_ADDRESS,"mode":"managed","values":copy.deepcopy(life)}]}}}
    return s,p


class LifecycleReviewTests(unittest.TestCase):
    def review(self,mutation=None):
        s,p=sample()
        if mutation:mutation(s,p)
        return m.verify_plan(p,s,A,B,OWNER,review_exact_mirror=True)
    def test_exact_mirror(self):self.assertTrue(self.review())
    def test_default_stays_strict(self):
        s,p=sample()
        with self.assertRaises(ValueError):m.verify_plan(p,s,A,B,OWNER)
    def test_additional_drift(self):
        with self.assertRaises(ValueError):self.review(lambda s,p:p["resource_drift"].append({}))
    def test_changed_rule(self):
        with self.assertRaises(ValueError):self.review(lambda s,p:p["resource_drift"][0]["change"]["after"]["lifecycle_rule"][0].update(abort_incomplete_multipart_upload_days=8))
    def test_object_expiration(self):
        with self.assertRaises(ValueError):self.review(lambda s,p:p["resource_drift"][0]["change"]["after"]["lifecycle_rule"][0].update(expiration=[{"days":7}]))
    def test_changed_bucket_field(self):
        with self.assertRaises(ValueError):self.review(lambda s,p:p["resource_drift"][0]["change"]["after"].update(versioning=[]))
    def test_missing_rule(self):
        with self.assertRaises(ValueError):self.review(lambda s,p:p["resource_drift"][0]["change"]["after"].update(lifecycle_rule=[]))
    def test_changed_lifecycle_plan(self):
        def mutate(s,p):
            next(r for r in p["resource_changes"] if r["address"]==m.LIFECYCLE_ADDRESS)["change"]["actions"]=["update"]
        with self.assertRaises(ValueError):self.review(mutate)
    def test_conflicting_old_rule(self):
        def mutate(s,p):
            next(r for r in s["resources"] if r["type"]=="aws_s3_bucket_lifecycle_configuration")["instances"][0]["attributes"]["rule"][0]["expiration"]=[{"days":7}]
        with self.assertRaises(ValueError):self.review(mutate)
    def test_reject_bound_filter(self):
        rule=copy.deepcopy(RULE);rule["filter"][0]["object_size_greater_than"]=5
        self.assertFalse(m.exact_managed_rule([rule]))
    def test_prior_state_differs(self):
        with self.assertRaises(ValueError):self.review(lambda s,p:p["prior_state"]["values"]["root_module"]["resources"][0]["values"].update(lifecycle_rule=[]))

if __name__=="__main__":unittest.main()
