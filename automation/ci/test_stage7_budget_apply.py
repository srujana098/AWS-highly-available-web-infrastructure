import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('apply_budget',Path(__file__).resolve().parents[1]/'verify/stage7-budget-apply.py')
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
p=a.p
A='123456789012';E='test@example.invalid'
ALB='project1-alb';SINK='project1-audit'
KEY='arn:aws:kms:us-east-1:'+A+':key/01234567-0123-0123-0123-012345678901'
HEAD={'VersionId':'v1','ETag':'etag','ContentLength':100,'ServerSideEncryption':'aws:kms','SSEKMSKeyId':KEY}


def live_budget():
    return {'Budget':{'BudgetName':p.NAME,'BudgetType':'COST','TimeUnit':'MONTHLY',
                      'BudgetLimit':{'Amount':'15.000','Unit':'USD'},
                      'CostFilters':{'TagKeyValue':[p.TAG]},'CostTypes':dict(a.API_COST_TYPES)}}


def live_notifications():
    return {'Notifications':[{'NotificationType':t,'Threshold':n,'ComparisonOperator':'GREATER_THAN',
                              'ThresholdType':'PERCENTAGE','NotificationState':'OK'} for t,n in sorted(p.NOTIFICATIONS)]}


def planned():
    rows=[{'mode':'managed','address':f'aws_example.old{i}','change':{'actions':['no-op'],
                'before':{'id':str(i)},'after':{'id':str(i)}}} for i in range(64)]
    base={'complete':True,'errored':False,'resource_changes':rows,'variables':{'expected_account_id':{'value':A}}}
    budget={'account_id':A,'name':p.NAME,'budget_type':'COST','time_unit':'MONTHLY','limit_unit':'USD','limit_amount':'15',
            'cost_filter':[{'name':'TagKeyValue','values':[p.TAG]}],'cost_types':[dict(p.COST_TYPES)],
            'notification':[{'notification_type':t,'threshold':n,'threshold_type':'PERCENTAGE','comparison_operator':'GREATER_THAN',
                             'subscriber_email_addresses':[E],'subscriber_sns_topic_arns':[]} for t,n in sorted(p.NOTIFICATIONS)],
            'tags_all':dict(a.EXPECTED_TAGS)}
    final=copy.deepcopy(base)
    final['variables'][p.EMAIL]={'value':E}
    final['resource_changes'].append({'mode':'managed','address':p.ADD,'change':{'actions':['no-op'],'before':budget,'after':budget}})
    return base,final


def states():
    resources=[{'mode':'managed','type':'aws_example','name':f'old{i}','instances':[{'attributes':{'id':str(i)}}]} for i in range(64)]
    old={'lineage':'project1','serial':7,'resources':resources}
    new=copy.deepcopy(old);new['serial']=8
    new['resources'].append({'type':'aws_budgets_budget','mode':'managed','name':'stage7_project_before_credit',
                             'instances':[{'attributes':{'account_id':A,'name':p.NAME}}]})
    return old,new


class TestBudgetApply(unittest.TestCase):
    def test_live_exact_budget(self):
        a.verify_live_budget(live_budget())
        for k,v in [('BudgetName','other'),('BudgetLimit',{'Amount':'16','Unit':'USD'}),
                    ('CostFilters',{'TagKeyValue':['user:Project$other']}),('TimeUnit','DAILY'),
                    ('AutoAdjustData',{'AutoAdjustType':'HISTORICAL'}),('BudgetLimitDimensions',['IAM_PRINCIPAL']),
                    ('Metrics',['NetUnblendedCost']),('BillingViewArn','other')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                d=live_budget();d['Budget'][k]=v;a.verify_live_budget(d)
        d=live_budget();d['Budget']['CostTypes']['IncludeCredit']=True
        with self.assertRaises(ValueError):a.verify_live_budget(d)
    def test_notifications_and_subscribers(self):
        n=a.notifications(live_notifications())
        self.assertEqual(set(n),p.NOTIFICATIONS)
        for k,v in [('Threshold',30),('ThresholdType','ABSOLUTE_VALUE'),('ComparisonOperator','LESS_THAN')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                d=live_notifications();d['Notifications'][0][k]=v;a.notifications(d)
        for data in ({'Notifications':[]},{**live_notifications(),'NextToken':'more'}):
            with self.assertRaises(ValueError):a.notifications(data)
        a.verify_subscribers({'Subscribers':[{'SubscriptionType':'EMAIL','Address':E}]},E)
        for data in ({'Subscribers':[]},{'Subscribers':[{'SubscriptionType':'EMAIL','Address':'other@example.invalid'}]},
                     {'Subscribers':[{'SubscriptionType':'SNS','Address':E}]},
                     {'Subscribers':[{'SubscriptionType':'EMAIL','Address':E}],'NextToken':'more'}):
            with self.assertRaises(ValueError):a.verify_subscribers(data,E)
    def test_tags_and_no_actions(self):
        a.verify_tags({'ResourceTags':[{'Key':k,'Value':v} for k,v in a.EXPECTED_TAGS.items()]})
        a.verify_actions({'Actions':[]})
        for r in ({'Actions':[{}]},{'Actions':[],'NextToken':'more'},{}):
            with self.assertRaises(ValueError):a.verify_actions(r)
        with self.assertRaises(ValueError):a.verify_tags({'ResourceTags':[{'Key':'Project','Value':'other'}]})
    def test_state_exact_added_budget(self):
        base,_=planned();old,new=states()
        a.verify_new_state(old,new,base,A,E)
        for mutate in (lambda n:n.update(lineage='other'),lambda n:n.update(serial=7),
                       lambda n:n['resources'].pop(0),lambda n:n['resources'][0]['instances'][0]['attributes'].update(id='other'),
                       lambda n:n['resources'][-1]['instances'][0]['attributes'].update(name='other')):
            d=copy.deepcopy(new);mutate(d)
            with self.assertRaises(ValueError):a.verify_new_state(old,d,base,A,E)
    def test_final_exact_noop(self):
        base,final=planned();inputs={'expected_account_id':A,p.EMAIL:E}
        a.verify_final(final,base,inputs,A,E,ALB,SINK)
        for mutate in (lambda f:f['resource_changes'][0]['change'].update(actions=['update']),
                       lambda f:f['resource_changes'][0]['change'].update(before={'id':'x'},after={'id':'x'}),
                       lambda f:f['resource_changes'][-1]['change'].update(actions=['delete']),
                       lambda f:f['resource_changes'].pop(),lambda f:f.update(resource_drift=[{'address':'other'}]),
                       lambda f:f['variables'].update({p.EMAIL:{'value':'other@example.invalid'}})):
            d=copy.deepcopy(final);mutate(d)
            with self.assertRaises(ValueError):a.verify_final(d,base,inputs,A,E,ALB,SINK)
    def test_saved_plan_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);work=root/'stage6-s3-workload-remediation-test';work.mkdir()
            (work/'checksums.txt').write_text('baseline-manifest')
            folder=root/'stage7-budget-plan-test';folder.mkdir()
            base,show=planned()
            show['applyable']=True
            show['resource_changes'][-1]['change']['actions']=['create']
            show['resource_changes'][-1]['change']['before']=None
            state,_=states();backend=b'approved-backend'
            plan=b'synthetic saved plan'
            j={'stage6_workload_evidence':work.name,'stage6_workload_manifest_sha256':p.digest((work/'checksums.txt').read_bytes()),
               'budget_usd':15,'budget_period':'MONTHLY','plan_verified':True,'aws_reads':4,'apply_attempted':False,
               'aws_mutations':False,'formal_acceptance':False,'plan_sha256':p.digest(plan),'backend_sha256':p.digest(backend),
               'source_commit':'a'*40,'state_lineage':state['lineage'],'state_serial':state['serial'],'reviewed_mirror_drift':False}
            files={label+suffix:b'' for label in ('identity','exact-budget-absence','state-head-before','version','workspace',
                   'state-before','validate','plan','show','state-after','state-head-after') for suffix in ('.stdout','.stderr')}
            files.update({'approved-workload.tfvars.json':json.dumps({'expected_account_id':A,p.EMAIL:E}).encode(),
                          'terraform-cli.tfrc':b'disable_checkpoint = true\n','budget.tfplan':plan,'results.json':json.dumps(j).encode(),
                          'state-before.stdout':json.dumps(state).encode(),'state-after.stdout':json.dumps(state).encode(),
                          'state-head-before.stdout':json.dumps(HEAD).encode(),'state-head-after.stdout':json.dumps(HEAD).encode(),
                          'show.stdout':json.dumps(show).encode()})
            def write():
                for k,v in files.items():(folder/k).write_bytes(v)
                (folder/'checksums.txt').write_text(''.join(p.digest(v)+'  '+k+'\n' for k,v in sorted(files.items())))
            def load():
                return a.load_plan(folder,root,work,base,A,{'expected_account_id':A},ALB,SINK,backend,HEAD,KEY,state)
            write();self.assertEqual(load()[5],E)
            for name,val in [('budget.tfplan',b'wrong'),('results.json',json.dumps({**j,'apply_attempted':True}).encode()),
                             ('results.json',json.dumps({**j,'state_serial':99}).encode()),
                             ('state-head-after.stdout',json.dumps({**HEAD,'VersionId':'different'}).encode())]:
                old=files[name];files[name]=val;write()
                try:
                    with self.assertRaises(ValueError):load()
                finally:files[name]=old
            write()
            (folder/'budget.tfplan').write_bytes(b'corrupt')
            with self.assertRaises(ValueError):load()

if __name__=='__main__':unittest.main()
