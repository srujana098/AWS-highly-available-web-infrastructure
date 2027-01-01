"""Read-only six-resource live metadata and 80-noop verification."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from test_stage7_eventbridge_apply import post_apply_fixture,proposal
from test_stage7_eventbridge_plan import fixture
from test_stage7_monitoring_enable_plan import SUB,ATTRS
from test_stage7_monitoring_plan import A

spec=importlib.util.spec_from_file_location('event_live',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-live-review.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def gate_fixture():
    now=r.a.a.utc(r.a.FRESH_APPLY_AUTHORIZATION['approved_at_utc'])+timedelta(minutes=13)
    gate={'owner_approved':True,'scope':'one-read-only-project1-eventbridge-live-and-noop',
        'apply_evidence':r.r.APPLY_NAME,'reconcile_commit':r.RECONCILE_COMMIT,
        'limit_inr':4000,'apply_cost_review':r.a.FRESH_APPLY_AUTHORIZATION,
        'max_direct_reads':10,'managed_noops':80,'approved_at_utc':now.isoformat(),
        'review_deadline_utc':r.a.FRESH_APPLY_AUTHORIZATION['review_deadline_utc'],
        **{k:False for k in ('apply_authorized','activate_rule','publish_event','deploy_application','project2')}}
    return gate,now

class EventLiveTests(unittest.TestCase):
    def test_actual_owner_approved_read_only_scope(self):
        gate=r.REVIEW_AUTHORIZATION;now=r.a.a.utc(gate['approved_at_utc'])
        self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
        self.assertEqual(gate['apply_evidence'],r.r.APPLY_NAME)
        self.assertEqual(gate['max_direct_reads'],10)
        self.assertFalse(gate['apply_authorized'])

    def test_exact_read_only_gate(self):
        gate,now=gate_fixture()
        with patch.object(r,'REVIEW_AUTHORIZATION',None):
            with self.assertRaises(ValueError):r.cost_gate(gate,now)
        with patch.object(r,'REVIEW_AUTHORIZATION',gate):
            self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
            for k in ('apply_authorized','activate_rule','publish_event','deploy_application','project2'):
                with self.subTest(k=k),self.assertRaises(ValueError):r.cost_gate({**gate,k:True},now)
            with self.assertRaises(ValueError):
                r.cost_gate(gate,r.a.a.utc(gate['review_deadline_utc'])-timedelta(minutes=9),start=True)

    def test_target_only_exact_log_group(self):
        src=r.g.candidate(proposal(),A);f=r.g.expected_fields(src,A)['aws_cloudwatch_event_target.'+r.g.NAME]
        response={'Targets':[{'Id':f['target_id'],'Arn':f['arn']}]}
        r.verify_target(response,src,A)
        for changed in ({**response,'NextToken':'unexpected'},{'Targets':[]},
                        {'Targets':[dict(response['Targets'][0],RoleArn='unexpected')]},
                        {'Targets':[dict(response['Targets'][0],Arn='arn:other')]}):
            with self.assertRaises(ValueError):r.verify_target(changed,src,A)

    def test_key_and_rotation(self):
        _,_,_,_,can,src,account,_=post_apply_fixture()
        key=r.state_values(can)['aws_kms_key.'+r.g.NAME];kid=key['key_id']
        meta={'KeyMetadata':{'KeyId':kid,'Arn':key['arn'],'AWSAccountId':account,'KeyManager':'CUSTOMER',
            'Enabled':True,'KeyState':'Enabled','KeyUsage':'ENCRYPT_DECRYPT','Description':key['description'],
            'Origin':'AWS_KMS','KeySpec':'SYMMETRIC_DEFAULT','MultiRegion':False}}
        rotation={'KeyId':kid,'KeyRotationEnabled':True};policy={'Policy':key['policy']}
        r.verify_key(meta,rotation,policy,can,src,account,kid)
        for k,val in [('Enabled',False),('KeyManager','AWS'),('MultiRegion',True),('KeyId','other')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                r.verify_key({'KeyMetadata':{**meta['KeyMetadata'],k:val}},rotation,policy,can,src,account,kid)
        with self.assertRaises(ValueError):r.verify_key(meta,{**rotation,'KeyRotationEnabled':False},policy,can,src,account,kid)

    def test_exact_encrypted_group_and_policy(self):
        _,_,_,_,can,src,account,_=post_apply_fixture();items=r.state_values(can)
        group=items['aws_cloudwatch_log_group.'+r.g.NAME];policy=items['aws_cloudwatch_log_resource_policy.'+r.g.NAME]
        record={'logGroupName':group['name'],'arn':group['arn']+':*','logGroupArn':group['arn'],
            'retentionInDays':7,'kmsKeyId':group['kms_key_id'],'logGroupClass':'STANDARD'}
        pol={'resourceArn':group['arn'],'policyScope':'RESOURCE','revisionId':'revision','policyDocument':policy['policy_document']}
        r.verify_logs({'logGroups':[record]},{'resourcePolicies':[pol]},can,src,account)
        for k,val in [('retentionInDays',0),('kmsKeyId','other'),('logGroupClass','DELIVERY')]:
            with self.assertRaises(ValueError):r.verify_logs({'logGroups':[dict(record,**{k:val})]},{'resourcePolicies':[pol]},can,src,account)
        with self.assertRaises(ValueError):r.verify_logs({'logGroups':[record]},{'resourcePolicies':[dict(pol,policyScope='ACCOUNT')]},can,src,account)

    def test_80_noops_no_new_drift(self):
        plan,_,inputs,_=fixture()
        _,_,_,_,can,_,_,_=post_apply_fixture()
        values=r.state_values(can)
        for row in plan['resource_changes']:
            addr=row['address']
            if addr in r.g.NEW:row['change']={'before':values[addr],'after':values[addr],'after_unknown':{},'actions':['no-op']}
        self.assertEqual(r.verify_noop(plan,can,inputs,SUB,ATTRS),[])
        for addr,actions in [('aws_cloudwatch_event_rule.'+r.g.NAME,['update']),('aws_kms_key.'+r.g.NAME,['delete'])]:
            bad=deepcopy(plan);row=next(z for z in bad['resource_changes'] if z['address']==addr);row['change']['actions']=actions
            with self.assertRaises(ValueError):r.verify_noop(bad,can,inputs,SUB,ATTRS)
        bad=deepcopy(plan);bad['resource_drift']=[{'address':'aws_cloudwatch_event_rule.'+r.g.NAME}]
        with self.assertRaises(ValueError):r.verify_noop(bad,can,inputs,SUB,ATTRS)
