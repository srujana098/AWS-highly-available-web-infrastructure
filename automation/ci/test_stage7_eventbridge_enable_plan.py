"""Exact EventBridge activation plan scope, completed delivery chain and negative tests."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage7_eventbridge_live_retry import failed_fixture
from test_stage7_eventbridge_apply import post_apply_fixture
from test_stage7_eventbridge_plan import fixture
from test_stage7_monitoring_apply import write,manifest
from test_stage7_monitoring_enable_plan import SUB,ATTRS
from test_stage7_monitoring_plan import A

spec=importlib.util.spec_from_file_location('event_enable_plan',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-enable-plan.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def gate_fixture():
    now=r.a.a.utc(r.EXPIRED_AUTHORIZATION['review_deadline_utc'])+timedelta(minutes=10)
    scope={'owner_approved':True,'scope':'one-project1-eventbridge-enable-plan-only','limit_inr':4000,
        'delivery_evidence':r.DELIVERY_NAME,'delivery_commit':r.DELIVERY_COMMIT,'prior_review':r.z.AUTHORIZATION,
        'max_direct_reads':5,'parallelism':4,'updates':1,'noops':79,'previous_plan_review':r.EXPIRED_AUTHORIZATION,
        'approved_at_utc':now.isoformat(),'review_deadline_utc':(now+timedelta(hours=1)).isoformat(),
        **{k:False for k in ('apply_authorized','activate_rule','publish_event','deploy_application','project2')}}
    return scope,now

def activation_fixture():
    plan,_,inputs,_=fixture()
    _,_,_,_,canon,src,_,_=post_apply_fixture()
    values=r.l.state_values(canon)
    for row in plan['resource_changes']:
        address=row['address']
        if address in r.g.NEW:
            before=deepcopy(values[address]);after=deepcopy(before)
            if address==r.RULE_ADDRESS:after['state']='ENABLED'
            row['change']={'before':before,'after':after,'after_unknown':{},
                'actions':['update'] if address==r.RULE_ADDRESS else ['no-op']}
    plan['applyable']=True
    return plan,canon,inputs,src

def successful_delivery(root):
    prior,_,ctx,_=failed_fixture(root)
    retry=root/r.z.RETRY_NAME;retry.mkdir()
    stamp=r.a.a.utc(r.z.AUTHORIZATION['approved_at_utc'])+timedelta(minutes=5)
    write(retry,'results.json',{'observed_at_utc':r.q.RETRY_AUTHORIZATION['approved_at_utc']});manifest(retry)
    rm=r.p.m.native.complete_manifest(retry)
    folder=root/r.DELIVERY_NAME;folder.mkdir();(root/r.z.MARKER).write_text(folder.name+'\n')
    labels=('identity','state-head-before','state-before','rule-before','targets-before','key-alias','key-rotation','key-policy',
        'log-group','log-policy','subscription-filters','metric-filters','account-subscriptions','account-metrics','default-rules',
        'bus-absence','create-event-bus','bus-created','bus-tags-created','rules-empty','put-rule','put-targets','bus-ready',
        'bus-tags-ready','rules-ready','targets-test-ready','put-events','bus-cleanup','bus-tags-cleanup','rules-cleanup',
        'targets-test-cleanup','remove-targets','targets-test-removed','delete-rule','rules-removed','delete-event-bus','bus-removed',
        'rule-after','targets-after','state-after','state-head-after','test-log-0','test-log-1')
    for label in labels:
        for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
    for label in ('identity','key-alias','key-rotation','key-policy','log-group','log-policy'):
        (folder/(label+'.stdout')).write_bytes((prior/(label+'.stdout')).read_bytes())
    for suffix in ('before','after'):
        for name,old in [('state-head','state-head-before'),('state','state-before'),('rule','rule'),('targets','targets')]:
            (folder/(name+'-'+suffix+'.stdout')).write_bytes((prior/(old+'.stdout')).read_bytes())
    account=ctx['account'];arn=r.l.state_values(ctx['canonical'])['aws_cloudwatch_log_group.'+r.g.NAME]['arn']
    nonce='0123456789abcdef01234567';test=r.z.design(account,nonce,arn)
    write(folder,'test-design.json',test)
    (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
    (folder/'mutation-attempts.txt').write_text(''.join(op+'\n' for op in r.z.WRITES))
    event='01234567-89ab-cdef-0123-456789abcdef'
    bus={'Name':test['name'],'Arn':test['bus'],'Description':r.z.DESCRIPTION}
    rule={'Name':test['name'],'Arn':test['rule'],'EventBusName':test['name'],'Description':r.z.DESCRIPTION,'State':'ENABLED',
        'EventPattern':json.dumps(test['pattern'])}
    records={'subscription-filters':{'subscriptionFilters':[]},'metric-filters':{'metricFilters':[]},
        'account-subscriptions':{'accountPolicies':[]},'account-metrics':{'accountPolicies':[]},'default-rules':{'Rules':[]},
        'create-event-bus':{'EventBusArn':test['bus']},'rules-empty':{'Rules':[]},'put-rule':{'RuleArn':test['rule']},
        'put-targets':{'FailedEntryCount':0,'FailedEntries':[]},'remove-targets':{'FailedEntryCount':0,'FailedEntries':[]},
        'targets-test-removed':{'Targets':[]},'rules-removed':{'Rules':[]},
        'put-events':{'FailedEntryCount':0,'Entries':[{'EventId':event}]},
        'test-log-0':{'events':[]},'test-log-1':{'events':[{'timestamp':int(stamp.timestamp()*1000),
            'message':json.dumps({'id':event,'source':r.z.SOURCE,'detail-type':r.z.DETAIL_TYPE,'account':account,
                'region':r.p.REGION,'detail':test['detail'],'resources':[]})}]}}
    for suffix in ('created','ready','cleanup'):
        records['bus-'+suffix]=bus;records['bus-tags-'+suffix]={'Tags':test['tags']}
    for suffix in ('ready','cleanup'):
        records['rules-'+suffix]={'Rules':[rule]};records['targets-test-'+suffix]={'Targets':[test['target']]}
    for label in ('bus-absence','bus-removed'):
        write(folder,label+'.stderr',{'Error':{'Code':'ResourceNotFoundException','Message':'synthetic'}})
    for label,value in records.items():write(folder,label+'.stdout',value)
    j={'source_commit':r.DELIVERY_COMMIT,'retry_evidence':retry.name,'retry_manifest_sha256':r.p.digest((retry/'checksums.txt').read_bytes()),
        'authorization':r.z.AUTHORIZATION,'write_attempts':list(r.z.WRITES),'aws_reads':len(labels)-len(r.z.WRITES)-2,
        'test_id':nonce,'event_id':event,'matched_log_entries':1,'observed_at_utc':stamp.isoformat(),
        **{k:True for k in ('production_rule_unchanged_verified','state_unchanged_verified','synthetic_delivery_verified',
            'event_published','cleanup_verified','aws_mutations')},
        **{k:False for k in ('production_rule_enabled','formal_acceptance','temporary_resources_possible')}}
    write(folder,'results.json',j);manifest(folder)
    return folder,j,ctx,retry,rm,stamp+timedelta(seconds=1)

class EnablePlanTests(unittest.TestCase):
    def test_actual_owner_plan_only_authorization(self):
        gate=r.AUTHORIZATION;now=r.a.a.utc(gate['approved_at_utc'])
        self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
        deadline=r.a.a.utc(gate['review_deadline_utc'])
        self.assertEqual(deadline-now,timedelta(hours=1))
        self.assertEqual(gate['previous_plan_review'],r.EXPIRED_AUTHORIZATION)
        self.assertGreater(now,r.a.a.utc(r.EXPIRED_AUTHORIZATION['review_deadline_utc']))
        with self.assertRaises(ValueError):r.cost_gate(gate,deadline+timedelta(seconds=1))

    def test_expired_approval_stays_rejected(self):
        old=r.EXPIRED_AUTHORIZATION
        with self.assertRaises(ValueError):r.cost_gate(old,r.a.a.utc(old['review_deadline_utc'])+timedelta(seconds=1))
        gate,now=gate_fixture()
        with patch.object(r,'AUTHORIZATION',{**gate,'previous_plan_review':None}):
            with self.assertRaises(ValueError):r.cost_gate(r.AUTHORIZATION,now)
        bad={**gate,'approved_at_utc':old['approved_at_utc'],'review_deadline_utc':old['review_deadline_utc']}
        with patch.object(r,'AUTHORIZATION',bad):
            with self.assertRaises(ValueError):r.cost_gate(bad,r.a.a.utc(old['approved_at_utc']))

    def test_one_plan_only_gate_and_expiry(self):
        gate,now=gate_fixture()
        with patch.object(r,'AUTHORIZATION',None):
            with self.assertRaises(ValueError):r.cost_gate(gate,now)
        with patch.object(r,'AUTHORIZATION',gate):
            self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
            for key,val in [('apply_authorized',True),('activate_rule',True),('publish_event',True),('project2',True),
                            ('updates',2),('noops',78),('limit_inr',8000),('max_direct_reads',6)]:
                with self.assertRaises(ValueError):r.cost_gate({**gate,key:val},now)
            with self.assertRaises(ValueError):r.cost_gate(gate,now+timedelta(minutes=51),start=True)

    def test_source_transition_exact_bytes(self):
        _,_,_,src=activation_fixture()
        raw=(json.dumps(src,indent=2)+'\n').encode();enabled=r.candidate_source(raw)
        self.assertEqual(enabled.replace(b'"state": "ENABLED"',b'"state": "DISABLED"'),raw)
        with self.assertRaises(ValueError):r.candidate_source(enabled)

    def test_only_one_update_79_noops(self):
        plan,can,inputs,_=activation_fixture()
        self.assertEqual(r.verify_plan(plan,can,inputs,SUB,ATTRS),[])
        for addr,action in [(r.RULE_ADDRESS,['delete','create']),('aws_kms_key.'+r.g.NAME,['update'])]:
            bad=deepcopy(plan);r.w.managed(bad)[addr]['actions']=action
            with self.assertRaises(ValueError):r.verify_plan(bad,can,inputs,SUB,ATTRS)
        for key,value in [('event_pattern','{}'),('name','other'),('state','DISABLED')]:
            bad=deepcopy(plan);r.w.managed(bad)[r.RULE_ADDRESS]['after'][key]=value
            with self.assertRaises(ValueError):r.verify_plan(bad,can,inputs,SUB,ATTRS)
        bad=deepcopy(plan);r.w.managed(bad)[r.RULE_ADDRESS]['after_unknown']={'state':True}
        with self.assertRaises(ValueError):r.verify_plan(bad,can,inputs,SUB,ATTRS)
        bad=deepcopy(plan);bad['resource_drift']=[{'address':r.RULE_ADDRESS}]
        with self.assertRaises(ValueError):r.verify_plan(bad,can,inputs,SUB,ATTRS)

    def test_completed_private_delivery_and_cleanup_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,ctx,retry,rm,now=successful_delivery(root)
            self.assertEqual(r.delivery_archive(folder,root,ctx,retry,rm,now)[0],folder)
            for key,value in [('cleanup_verified',False),('event_published',False),('synthetic_delivery_verified',False),
                              ('temporary_resources_possible',True),('production_rule_enabled',True),('aws_reads',99)]:
                write(folder,'results.json',{**j,key:value});manifest(folder)
                with self.assertRaises(ValueError):r.delivery_archive(folder,root,ctx,retry,rm,now)
            write(folder,'results.json',j);manifest(folder)
            write(folder,'test-log-1.stdout',{'events':[]});manifest(folder)
            with self.assertRaises(ValueError):r.delivery_archive(folder,root,ctx,retry,rm,now)

    def test_exact_archive_inventory_and_scope(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,ctx,retry,rm,now=successful_delivery(root)
            target=json.loads((folder/'targets-test-removed.stdout').read_text())
            write(folder,'targets-test-removed.stdout',{'Targets':[{}]});manifest(folder)
            with self.assertRaises(ValueError):r.delivery_archive(folder,root,ctx,retry,rm,now)
            write(folder,'targets-test-removed.stdout',target);manifest(folder)
            (folder/'bus-removed.stderr').unlink();manifest(folder)
            with self.assertRaises(ValueError):r.delivery_archive(folder,root,ctx,retry,rm,now)
