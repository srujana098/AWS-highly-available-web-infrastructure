import copy
from datetime import timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage7_eventbridge_plan import fixture,proposal
from test_stage7_monitoring_enable_final_review import post_fixture
from test_stage7_monitoring_plan import A
from test_stage7_monitoring_apply import OWNER,HEAD,KEY,BACKEND,TOPIC,write,manifest
from test_stage7_monitoring_enable_plan import SUB,ATTRS
import test_stage7_monitoring_live_review as live_tests

spec=importlib.util.spec_from_file_location('eventapply',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-apply.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def successful_fixture(root):
    show,canonical,inputs,source=fixture();_,before,_,_,_,_=post_fixture()
    stamp=r.a.utc(r.g.RETRY_AUTHORIZATION['reviewed_at_utc'])+timedelta(minutes=20)
    show['timestamp']=stamp.isoformat();now=stamp+timedelta(minutes=1)
    rows=r.w.state_rows(before);raw=(json.dumps(source,indent=2)+'\n').encode()
    folder=root/r.PLAN_NAME;folder.mkdir();(root/r.g.RETRY_MARKER).write_text(folder.name+'\n')
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show','rule-absence',
        'group-absence','alias-absence','alarms','topic','subscriptions','subscription','plan','show','state-after','state-head-after')
    for label in labels:
        for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_text('')
    (folder/'workspace.stdout').write_text('default\n')
    (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
    (folder/'candidate-deployment-events.tf.json').write_bytes(raw)
    saved=folder/'eventbridge.tfplan';saved.write_bytes(b'synthetic successful plan');os.utime(saved,(stamp.timestamp(),stamp.timestamp()))
    live=live_tests.TestLive();live.setUp()
    for alarm in live.alarms['MetricAlarms']:alarm['ActionsEnabled']=True
    for name,value in {'version.stdout':{'terraform_version':'1.17.2','provider_selections':{'registry.terraform.io/hashicorp/aws':'6.75.0'}},
        'validate.stdout':{'valid':True,'error_count':0,'warning_count':0},'identity.stdout':OWNER,
        'state-head-before.stdout':HEAD,'state-head-after.stdout':HEAD,'state-before.stdout':before,'state-after.stdout':before,
        'state-show.stdout':canonical,'alarms.stdout':live.alarms,
        'rule-absence.stderr':{'Code':'ResourceNotFoundException','Message':'absent'},
        'alias-absence.stderr':{'Code':'NotFoundException','Message':'absent'},'group-absence.stdout':{'logGroups':[]},
        'topic.stdout':{'Attributes':live.attrs},'subscriptions.stdout':{'Subscriptions':[live.subscription]},
        'subscription.stdout':{'Attributes':{**live.subscription,**ATTRS}},'show.stdout':show,
        'approved-workload.tfvars.json':inputs}.items():write(folder,name,value)
    journal={'source_commit':r.PLAN_COMMIT,'authorization':r.g.RETRY_AUTHORIZATION,'tracked_source_hashes':{},
        'backend_sha256':r.p.digest(BACKEND),'candidate_sha256':r.p.digest(raw),'archives':{},'aws_reads':10,
        'plan_verified':True,'state_unchanged_verified':True,'plan_sha256':r.p.digest(saved.read_bytes()),
        'state_lineage':before['lineage'],'state_serial':before['serial'],'reviewed_metadata_drift':[],
        'create_count':6,'existing_noops':74,'update_count':0,'delete_count':0,'replacement_count':0,
        'observed_at_utc':(stamp+timedelta(seconds=1)).isoformat(),
        **{k:False for k in ('apply_attempted','rule_enabled','event_published','aws_mutations','formal_acceptance')}}
    write(folder,'results.json',journal);manifest(folder)
    args=(folder,root,(),{},source,raw,inputs,before,canonical,HEAD,KEY,A,OWNER,BACKEND,rows,TOPIC,SUB,now)
    return folder,journal,args

def post_apply_fixture():
    show,canonical,_,source=fixture();_,before,_,_,_,_=post_fixture()
    after=copy.deepcopy(before);after['serial']+=1
    target=copy.deepcopy(canonical);values=target['values']['root_module']['resources']
    kid='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';arn=f'arn:aws:kms:us-east-1:{A}:key/{kid}'
    group=proposal()['event_log_target_arn']
    for addr,fields in r.g.expected_fields(source,A).items():
        typ,name=addr.split('.',1);actual={k:v for k,v in fields.items() if k not in ('lifecycle','depends_on')}
        if 'tags' in actual:actual['tags_all']=actual['tags']
        if typ=='aws_kms_key':actual.update(key_id=kid,arn=arn)
        if typ=='aws_kms_alias':actual['target_key_id']=kid
        if typ=='aws_cloudwatch_log_group':actual.update(kms_key_id=arn,arn=group)
        if typ=='aws_cloudwatch_log_resource_policy':actual['policy_scope']='RESOURCE'
        if typ=='aws_cloudwatch_event_rule':actual['arn']=f'arn:aws:events:us-east-1:{A}:rule/{r.g.RULE}'
        after['resources'].append({'mode':'managed','type':typ,'name':name,'instances':[{'attributes':copy.deepcopy(actual)}]})
        values.append({'mode':'managed','address':addr,'values':actual})
    return before,after,show,canonical,target,source,A,KEY

class ApplyTests(unittest.TestCase):
    def test_successful_exact_archive(self):
        with tempfile.TemporaryDirectory() as td:
            folder,j,args=successful_fixture(Path(td))
            self.assertEqual(r.completed_plan(*args)[2],j)
            for k,val in [('plan_verified',False),('create_count',7),('apply_attempted',True),('rule_enabled',True)]:
                write(folder,'results.json',{**j,k:val});manifest(folder)
                with self.assertRaises(ValueError):r.completed_plan(*args)
            write(folder,'results.json',j);manifest(folder)
            (folder/'eventbridge.tfplan').write_bytes(b'tamper')
            with self.assertRaises(ValueError):r.completed_plan(*args)

    def test_post_exact_resources_and_noops(self):
        args=post_apply_fixture()
        self.assertEqual(r.verify_post(*args),'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')
        for typ,k,value in [('aws_cloudwatch_event_rule','state','ENABLED'),
            ('aws_cloudwatch_log_resource_policy','policy_scope','ACCOUNT'),
            ('aws_cloudwatch_event_target','role_arn','unexpected'),('aws_cloudwatch_log_group','retention_in_days',0)]:
            args=post_apply_fixture()
            row=next(z for z in args[4]['values']['root_module']['resources'] if z['address']==typ+'.'+r.g.NAME)
            row['values'][k]=value
            # Raw state and canonical fixture represent the same actual state.
            raw=next(z for z in args[1]['resources'] if z['type']==typ and z['name']==r.g.NAME)
            raw['instances'][0]['attributes'][k]=value
            with self.subTest(typ=typ,k=k),self.assertRaises(ValueError):r.verify_post(*args)

    def test_disabled_rule(self):
        source=r.g.candidate(proposal(),A)
        expected={'Name':r.g.RULE,'Arn':f'arn:aws:events:us-east-1:{A}:rule/{r.g.RULE}',
            'EventBusName':'default','State':'DISABLED','Description':'Project1 ECS deployment failure events',
            'EventPattern':json.dumps(proposal()['event_pattern'])}
        r.verify_rule(expected,source,A)
        for k,val in [('State','ENABLED'),('EventBusName','unrelated'),('RoleArn','unexpected'),('EventPattern','{}')]:
            with self.assertRaises(ValueError):r.verify_rule({**expected,k:val},source,A)

    def test_one_attempt_marker(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);r.no_attempt(root)
            (root/r.MARKER).write_text('previous')
            with self.assertRaises(ValueError):r.no_attempt(root)

    def test_independent_approval_and_scope(self):
        now=r.a.utc(r.g.RETRY_AUTHORIZATION['reviewed_at_utc'])+timedelta(minutes=20)
        gate={'owner_approved':True,'scope':'one-exact-project1-disabled-eventbridge-saved-plan-apply',
            'plan_evidence':r.PLAN_NAME,'plan_commit':r.PLAN_COMMIT,'limit_inr':2800,
            'plan_cost_review':r.g.RETRY_AUTHORIZATION,'creates':6,'unchanged':74,
            'approved_at_utc':now.isoformat(),'review_deadline_utc':r.g.RETRY_AUTHORIZATION['review_deadline_utc'],
            **{k:False for k in ('activate_rule','publish_event','deploy_application','project2','update_delete_replace')}}
        with patch.object(r,'APPLY_AUTHORIZATION',None):
            with self.assertRaises(ValueError):r.cost_gate(gate,now)
        with patch.object(r,'APPLY_AUTHORIZATION',gate):
            self.assertEqual(sum(r.cost_gate(gate,now,start=True)),2800)
            for k in ('activate_rule','publish_event','deploy_application','project2','update_delete_replace'):
                with self.assertRaises(ValueError):r.cost_gate({**gate,k:True},now)
            with self.assertRaises(ValueError):r.cost_gate(gate,r.a.utc(gate['review_deadline_utc'])-timedelta(minutes=5),start=True)
