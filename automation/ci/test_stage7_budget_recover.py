import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('recovery',Path(__file__).resolve().parents[1]/'verify/stage7-budget-recover.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
spec2=importlib.util.spec_from_file_location('apply_test',Path(__file__).with_name('test_stage7_budget_apply.py'))
t=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(t)
p=r.p


class TestBudgetRecovery(unittest.TestCase):
    def test_optional_type_exact_absence(self):
        response=t.live_notifications()
        for row in response['Notifications']:del row['ThresholdType']
        before=copy.deepcopy(response)
        pairs,n=r.optional_notification_type(response)
        self.assertEqual(set(pairs),p.NOTIFICATIONS)
        self.assertEqual(n,4)
        self.assertTrue(all(row['ThresholdType']=='PERCENTAGE' for row in pairs.values()))
        self.assertEqual(response,before)
        pairs,n=r.optional_notification_type(t.live_notifications())
        self.assertEqual(n,0)
        self.assertEqual(set(pairs),p.NOTIFICATIONS)
    def test_explicit_wrong_type_and_other_changes_blocked(self):
        for k,v in [('ThresholdType','ABSOLUTE_VALUE'),('ThresholdType',None),('ThresholdType',''),
                    ('ComparisonOperator','LESS_THAN'),('Threshold',51),('NotificationType','OTHER')]:
            d=t.live_notifications();d['Notifications'][0][k]=v
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):r.optional_notification_type(d)
        for d in ({'Notifications':[]},{**t.live_notifications(),'NextToken':'more'}):
            with self.assertRaises(ValueError):r.optional_notification_type(d)
    def test_exact_applied_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);work=root/'stage6-s3-workload-remediation-test';work.mkdir()
            plan=root/'stage7-budget-plan-test';plan.mkdir()
            (plan/'checksums.txt').write_text('approved manifest')
            folder=root/'stage7-budget-apply-test';folder.mkdir()
            base,_=t.planned()
            before,after=t.states()
            inputs={'expected_account_id':t.A,p.EMAIL:t.E}
            blob=b'approved-plan';plan_manifest={'budget.tfplan':p.digest(blob)}
            latest={**t.HEAD,'VersionId':'v2'}
            j={'stage6_workload_evidence':work.name,'plan_evidence':plan.name,
               'plan_manifest_sha256':p.digest((plan/'checksums.txt').read_bytes()),
               'plan_sha256':plan_manifest['budget.tfplan'],'aws_reads':8,
               'apply_attempted':True,'apply_succeeded':True,'state_verified':True,'live_budget_verified':True,
               'notification_config_verified':False,'actions_absent':False,'final_noop':False,'email_delivery_verified':False,'formal_acceptance':False}
            resp=t.live_notifications()
            for row in resp['Notifications']:del row['ThresholdType']
            files={label+suffix:b'' for label in ('version','workspace','show-approved','identity','absence',
                    'state-head-before','state-before','apply','state-after','state-head-after','state-old-version',
                    'live-budget','live-tags','live-notifications') for suffix in ('.stdout','.stderr')}
            files.update({'approved-workload.tfvars.json':json.dumps(inputs).encode(),
                          'terraform-cli.tfrc':b'disable_checkpoint=true','approved-budget.tfplan':blob,
                          'results.json':json.dumps(j).encode(),'apply.stdout':b'Apply complete! Resources: 1 added, 0 changed, 0 destroyed.',
                          'state-before.stdout':json.dumps(before).encode(),'state-after.stdout':json.dumps(after).encode(),
                          'state-head-before.stdout':json.dumps(t.HEAD).encode(),'state-old-version.stdout':json.dumps(t.HEAD).encode(),
                          'state-head-after.stdout':json.dumps(latest).encode(),'live-budget.stdout':json.dumps(t.live_budget()).encode(),
                          'live-tags.stdout':json.dumps({'ResourceTags':[{'Key':k,'Value':v} for k,v in r.a.EXPECTED_TAGS.items()]}).encode(),
                          'live-notifications.stdout':json.dumps(resp).encode()})
            def write():
                for k,v in files.items():(folder/k).write_bytes(v)
                (folder/'checksums.txt').write_text(''.join(p.digest(v)+'  '+k+'\n' for k,v in sorted(files.items())))
            def load():
                return r.applied_archive(folder,root,work,plan,plan_manifest,inputs,t.A,t.E,base,t.HEAD,t.KEY,before)
            write();self.assertEqual(load()[-1],latest)
            for name,data in [('results.json',json.dumps({**j,'apply_succeeded':False}).encode()),
                              ('approved-budget.tfplan',b'wrong'),('state-head-after.stdout',json.dumps(t.HEAD).encode()),
                              ('live-notifications.stdout',json.dumps(t.live_notifications()).encode())]:
                prev=files[name];files[name]=data;write()
                try:
                    with self.assertRaises(ValueError):load()
                finally:files[name]=prev
            write();(folder/'apply.stdout').write_bytes(b'changed')
            with self.assertRaises(ValueError):load()


if __name__=='__main__':unittest.main()
