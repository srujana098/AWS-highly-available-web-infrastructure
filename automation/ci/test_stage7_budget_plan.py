import copy
import importlib.util
import json
import tempfile
import subprocess
import unittest
from pathlib import Path

spec=importlib.util.spec_from_file_location('budget',Path(__file__).resolve().parents[1]/'verify/stage7-budget-plan.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
A='123456789012'; E='test@example.invalid'; ALB='project1-alb'; SINK='project1-s3-access-audit-0123456789abcdef'
KEY='arn:aws:kms:us-east-1:'+A+':key/01234567-0123-0123-0123-012345678901'

def example():
    return dict(account_id=A,name=m.NAME,budget_type='COST',time_unit='MONTHLY',limit_unit='USD',limit_amount='15',
                cost_filter=[{'name':'TagKeyValue','values':[m.TAG]}],cost_types=[dict(m.COST_TYPES)],
                notification=[dict(notification_type=t,threshold=n,threshold_type='PERCENTAGE',comparison_operator='GREATER_THAN',
                                   subscriber_email_addresses=[E],subscriber_sns_topic_arns=[]) for t,n in sorted(m.NOTIFICATIONS)],
                tags_all={'Project':m.PROJECT,'ManagedBy':'Terraform'})

def plans():
    rows=[dict(mode='managed',address=f'aws_example.old[{n}]',change={'actions':['no-op'],'before':{'id':str(n)},'after':{'id':str(n)}}) for n in range(64)]
    b={'complete':True,'errored':False,'resource_changes':rows,'variables':{'expected_account_id':{'value':A}}}
    p=copy.deepcopy(b);p['applyable']=True;p['variables'][m.EMAIL]={'value':E}
    p['resource_changes'].append(dict(mode='managed',address=m.ADD,change={'actions':['create'],'before':None,'after':example()}))
    return b,p

class TestBudgetPlan(unittest.TestCase):
    def test_exact_budget(self):
        m.verify_budget(example(),A,E)
        self.assertTrue(m.valid_email(E))
    def test_other_budget_configuration(self):
        for k,v in [('account_id','999999999999'),('limit_amount','20'),('time_unit','DAILY'),('budget_type','USAGE'),
                    ('cost_filter',[]),('cost_filter',[{'name':'TagKeyValue','values':['user:Project$other']}]),
                    ('auto_adjust_data',[{}]),('planned_limit',[{}]),('filter_expression',[{}]),('billing_view_arn','other')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                d=example();d[k]=v;m.verify_budget(d,A,E)
    def test_credits_and_notification(self):
        d=example();d['cost_types'][0]['include_credit']=True
        with self.assertRaises(ValueError):m.verify_budget(d,A,E)
        for k,v in [('threshold',30),('subscriber_email_addresses',['another@example.invalid']),('subscriber_sns_topic_arns',['arn:other']),('comparison_operator','LESS_THAN')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                d=example();d['notification'][0][k]=v;m.verify_budget(d,A,E)
    def test_exact_plan(self):
        b,p=plans();m.verify_plan(p,b,A,E,ALB,SINK)
    def test_update_replace_delete_import_blocked(self):
        for action in (['update'],['delete'],['delete','create']):
            with self.subTest(action=action),self.assertRaises(ValueError):
                b,p=plans();p['resource_changes'][0]['change']['actions']=action;m.verify_plan(p,b,A,E,ALB,SINK)
        b,p=plans();p['resource_changes'][-1]['change']['importing']={'id':'existing'}
        with self.assertRaises(ValueError):m.verify_plan(p,b,A,E,ALB,SINK)
    def test_extra_resource_variable_or_drift(self):
        b,p=plans();p['resource_changes'].append(dict(mode='managed',address='aws_budgets_budget_action.other',change={'actions':['create'],'before':None,'after':{}}))
        with self.assertRaises(ValueError):m.verify_plan(p,b,A,E,ALB,SINK)
        b,p=plans();p['variables']['expected_account_id']={'value':'999999999999'}
        with self.assertRaises(ValueError):m.verify_plan(p,b,A,E,ALB,SINK)
        b,p=plans();p['resource_drift']=[{'address':'other'}]
        with self.assertRaises(ValueError):m.verify_plan(p,b,A,E,ALB,SINK)
    def test_modified_existing_noop_values_blocked(self):
        b,p=plans();p['resource_changes'][0]['change'].update(before={'id':'other'},after={'id':'other'})
        with self.assertRaises(ValueError):m.verify_plan(p,b,A,E,ALB,SINK)
    def test_exact_missing_budget_not_denial(self):
        msg=b'An error occurred (NotFoundException) when calling the DescribeBudget operation: Budget not found'
        m.only_absent(subprocess.CompletedProcess([],254,b'',msg))
        retry=msg.replace(b'operation:',b'operation (reached max retries: 0):')
        m.only_absent(subprocess.CompletedProcess([],254,b'',retry+b'\n'))
        m.only_absent(subprocess.CompletedProcess([],254,b'',b'aws: [ERROR]: '+msg+b'\n'))
        m.only_absent(subprocess.CompletedProcess([],254,b'',b'\naws: [ERROR]: '+retry+b'\n'))
        structured=b'{"Code":"NotFoundException","Message":"Budget not found"}'
        m.only_absent(subprocess.CompletedProcess([],254,b'',structured))
        for rc,out,err in ((0,b'',msg),(254,b'{"Budget":{}}',msg),
                (254,b'',b'An error occurred (AccessDeniedException)'),
                (254,b'',b'Connection timeout'),(254,b'',msg.replace(b'DescribeBudget',b'CreateBudget')),
                (254,b'',msg.replace(b'NotFoundException',b'ThrottlingException')),
                (254,b'',b'{"Code":"AccessDeniedException","Message":"NotFoundException"}'),
                (254,b'',b'{"Code":"ThrottlingException","Message":"Budget not found"}'),
                (254,b'',b'{"Code":"NotFoundException"}'),(0,b'',structured),
                (254,b'{"Budget":{}}',structured)):
            with self.subTest(rc=rc,err=err),self.assertRaises(ValueError):
                m.only_absent(subprocess.CompletedProcess([],rc,out,err))
    def test_resume_exact_interrupted_email(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);work=root/'stage6-s3-workload-remediation-test';work.mkdir()
            (work/'checksums.txt').write_text('example-manifest')
            folder=root/'stage7-budget-plan-test';folder.mkdir()
            owner={'Account':A,'Arn':f'arn:aws:iam::{A}:user/test'}
            variables={'expected_account_id':A}
            journal={'stage6_workload_evidence':work.name,'stage6_workload_manifest_sha256':m.digest((work/'checksums.txt').read_bytes()),
                     'budget_usd':15,'budget_period':'MONTHLY','aws_reads':2,'plan_verified':False,
                     'apply_attempted':False,'aws_mutations':False,'formal_acceptance':False}
            files={'approved-workload.tfvars.json':json.dumps({**variables,m.EMAIL:E}),
                   'terraform-cli.tfrc':'disable_checkpoint = true\n','results.json':json.dumps(journal),
                   'identity.stdout':json.dumps(owner),'identity.stderr':'','exact-budget-absence.stdout':'',
                   'exact-budget-absence.stderr':'An error occurred (NotFoundException) when calling the DescribeBudget operation (reached max retries: 0): absent'}
            def write():
                for name,data in files.items(): (folder/name).write_text(data)
                (folder/'checksums.txt').write_text(''.join(m.digest((folder/name).read_bytes())+'  '+name+'\n' for name in sorted(files)))
            write()
            self.assertEqual(m.resume_email(folder,root,work,owner,variables),E)
            # Unverified changes or unexpectedly progressed attempts cannot resume.
            (folder/'identity.stdout').write_text('{}')
            with self.assertRaises(ValueError): m.resume_email(folder,root,work,owner,variables)
            for name,value in [('results.json',json.dumps({**journal,'apply_attempted':True})),
                               ('results.json',json.dumps({**journal,'aws_reads':3})),
                               ('results.json',json.dumps({**journal,'stage6_workload_manifest_sha256':'wrong'})),
                               ('approved-workload.tfvars.json',json.dumps({'expected_account_id':'wrong',m.EMAIL:E})),
                               ('identity.stdout',json.dumps({**owner,'Account':'wrong'}))]:
                with self.subTest(name=name),self.assertRaises(ValueError):
                    prev=files[name];files[name]=value;write()
                    try: m.resume_email(folder,root,work,owner,variables)
                    finally: files[name]=prev
            # Even a previous read failure or collision can reuse the email ONLY.
            # The live guard independently blocks any response except absent.
            files['exact-budget-absence.stderr']='unknown historical CLI format'
            write()
            self.assertEqual(m.resume_email(folder,root,work,owner,variables),E)
            files['exact-budget-absence.stdout']='{"Budget":{}}'
            write()
            self.assertEqual(m.resume_email(folder,root,work,owner,variables),E)
            (folder/'budget.tfplan').write_text('unexpected')
            with self.assertRaises(ValueError): m.resume_email(folder,root,work,owner,variables)
    def test_private_email_and_kms_version(self):
        for value in ('bad','a@b','a@example.invalid\n','a b@example.invalid','a@example.invalid,a@b.invalid'):
            self.assertFalse(m.valid_email(value))
        h={'VersionId':'v1','ETag':'x','ContentLength':100,'ServerSideEncryption':'aws:kms','SSEKMSKeyId':KEY}
        m.verify_head(h,h,KEY)
        with self.assertRaises(ValueError):m.verify_head(h,{**h,'VersionId':'v2'},KEY)
    def test_source_blob(self):
        source=Path(__file__).resolve().parents[1]/'terraform/workload/project1-budget.tf'
        self.assertEqual(m.m.blob_sha(source.read_bytes()),m.SOURCE_SHA)
        self.assertNotIn(E, source.read_text())

if __name__=='__main__':unittest.main()
