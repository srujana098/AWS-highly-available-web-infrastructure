import copy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import unittest
import tempfile
from unittest.mock import patch

from test_stage7_monitoring_enable_final_review import post_fixture
from test_stage7_monitoring_enable_plan import ATTRS,SUB
from test_stage7_monitoring_plan import A
from test_stage7_monitoring_apply import OWNER,HEAD,KEY,BACKEND,write,manifest

spec=importlib.util.spec_from_file_location('eventplan',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-plan.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)


def proposal():
    group=f'arn:aws:logs:us-east-1:{A}:log-group:{r.GROUP}'
    return {'event_log_target_arn':group,
        'event_pattern':{'source':['aws.ecs'],'detail-type':['ECS Deployment State Change'],'account':[A],
            'region':['us-east-1'],'resources':[f'arn:aws:ecs:us-east-1:{A}:service/project1-container-cluster/project1-secure-apache'],
            'detail':{'eventName':['SERVICE_DEPLOYMENT_FAILED']}},
        'event_log_statement':{'Sid':'Project1DeploymentEventWrite','Effect':'Allow',
            'Principal':{'Service':['events.amazonaws.com','delivery.logs.amazonaws.com']},
            'Action':['logs:CreateLogStream','logs:PutLogEvents'],'Resource':group+':*'}}


def fixture():
    _,_,_,canonical,plan,inputs=post_fixture();plan['applyable']=True
    source=r.candidate(proposal(),A)
    for addr,fields in r.expected_fields(source,A).items():
        after={k:v for k,v in fields.items() if k not in ('lifecycle','depends_on')}
        unknown={}
        if 'tags' in after:after['tags_all']=after['tags']
        for k in ('kms_key_id','target_key_id'):
            if k in after:after[k]=None;unknown[k]=True
        plan['resource_changes'].append({'address':addr,'mode':'managed','provider_name':'registry.terraform.io/hashicorp/aws',
            'change':{'before':None,'after':after,'after_unknown':unknown,'actions':['create']}})
    return plan,canonical,inputs,source

def conflict_diagnostic():
    address='aws_cloudwatch_log_resource_policy.'+r.NAME
    return '\n'.join(
        f'Error: Invalid combination of arguments\n\n'
        f'  with {address},\n'
        f'  on {r.FILE} line {i}, in resource.{address}:\n'
        f'  {i}:         "{attr}": "{value}",\n\n'
        f'"{attr}": only one of `policy_name,resource_arn` can be specified, but\n'
        f'`policy_name,resource_arn` were specified.\n'
        for i,attr,value in [(39,'policy_name','project1-deployment-event-log-write'),
            (40,'resource_arn',proposal()['event_log_target_arn'])])

class EventPlan(unittest.TestCase):
    def test_private_candidate_scope(self):
        src=r.candidate(proposal(),A);expected=r.expected_fields(src,A)
        self.assertNotIn(A,json.dumps(src));self.assertEqual(set(expected),r.NEW)
        rule=expected['aws_cloudwatch_event_rule.'+r.NAME]
        self.assertEqual(rule['state'],'DISABLED')
        self.assertEqual(json.loads(rule['event_pattern']),proposal()['event_pattern'])
        policy=expected['aws_cloudwatch_log_resource_policy.'+r.NAME]
        self.assertEqual(policy['resource_arn'],proposal()['event_log_target_arn'])
        self.assertNotIn('policy_name',policy)
        self.assertEqual(json.loads(policy['policy_document'])['Statement'],[proposal()['event_log_statement']])
        key=expected['aws_kms_key.'+r.NAME]
        self.assertTrue(key['enable_key_rotation'])
        self.assertEqual(json.loads(key['policy'])['Statement'][1]['Condition']['ArnEquals']['kms:EncryptionContext:aws:logs:arn'],
            proposal()['event_log_target_arn'])
        self.assertEqual(expected['aws_cloudwatch_log_group.'+r.NAME]['retention_in_days'],7)

    def test_six_creates_74_noops(self):
        self.assertEqual(r.verify_plan(*fixture(),A,SUB,ATTRS),[])

    def test_reject_existing_change_or_new_delete(self):
        for index in (0,-1):
            args=fixture();args[0]['resource_changes'][index]['change']['actions']=['delete']
            with self.assertRaises(ValueError):r.verify_plan(*args,A,SUB,ATTRS)

    def test_reject_enabled_rule_or_role_or_wide_scope(self):
        for typ,key,val in [('aws_cloudwatch_event_rule','state','ENABLED'),
            ('aws_cloudwatch_event_target','role_arn','unexpected'),
            ('aws_cloudwatch_log_resource_policy','resource_arn','*'),
            ('aws_cloudwatch_log_group','retention_in_days',0),
            ('aws_kms_key','enable_key_rotation',False)]:
            args=fixture();row=next(z for z in args[0]['resource_changes'] if z['address']==typ+'.'+r.NAME)
            row['change']['after'][key]=val
            with self.subTest(typ=typ,key=key),self.assertRaises(ValueError):r.verify_plan(*args,A,SUB,ATTRS)

    def test_reject_conflicting_policy_scope(self):
        args=fixture()
        args[3]['resource']['aws_cloudwatch_log_resource_policy'][r.NAME]['policy_name']='incorrect-account-policy'
        with self.assertRaisesRegex(ValueError,'resource-scoped'):
            r.verify_plan(*args,A,SUB,ATTRS)

    def test_exact_failed_archive_with_errored_saved_plan(self):
        _,post,_,canonical,_,inputs=post_fixture()
        source=r.candidate(proposal(),A)
        original=copy.deepcopy(source)
        policy=original['resource']['aws_cloudwatch_log_resource_policy'][r.NAME]
        original['resource']['aws_cloudwatch_log_resource_policy'][r.NAME]={'policy_name':'project1-deployment-event-log-write',**policy}
        raw=(json.dumps(original,indent=2)+'\n').encode()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder=root/r.FAILED;folder.mkdir()
            labels=('version','workspace','validate','identity','state-head-before','state-before','state-show',
                'rule-absence','group-absence','alias-absence','alarms','topic','subscriptions','subscription','plan')
            for label in labels:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_text('')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'candidate-deployment-events.tf.json').write_bytes(raw)
            (folder/'eventbridge.tfplan').write_bytes(b'opaque synthetic errored plan, never used')
            (folder/'plan.stderr').write_text(conflict_diagnostic())
            write(folder,'approved-workload.tfvars.json',inputs)
            write(folder,'state-before.stdout',post);write(folder,'state-show.stdout',canonical)
            write(folder,'state-head-before.stdout',HEAD);write(folder,'identity.stdout',OWNER)
            j={'source_commit':r.FAILED_COMMIT,'authorization':r.AUTHORIZATION,'aws_reads':9,
                'candidate_sha256':r.p.digest(raw),'tracked_source_hashes':{},'backend_sha256':r.p.digest(BACKEND),
                'archives':{},'observed_at_utc':r.AUTHORIZATION['review_deadline_utc'],
                **{k:False for k in ('plan_verified','state_unchanged_verified','apply_attempted','rule_enabled',
                    'event_published','aws_mutations','formal_acceptance')}}
            write(folder,'results.json',j);manifest(folder)
            args=(folder,root,source,inputs,post,canonical,HEAD,KEY,A,OWNER,BACKEND,(),{})
            _,checks=r.failed_archive(*args)
            self.assertEqual(checks['eventbridge.tfplan'],r.p.digest((folder/'eventbridge.tfplan').read_bytes()))
            # Merely being present in a checksum manifest does not make a failed plan usable.
            write(folder,'results.json',{**j,'plan_verified':True});manifest(folder)
            with self.assertRaises(ValueError):r.failed_archive(*args)
            write(folder,'results.json',j);(folder/'eventbridge.tfplan').unlink();manifest(folder)
            with self.assertRaisesRegex(ValueError,'inventory differs'):r.failed_archive(*args)

    def test_realistic_wrapped_provider_conflict(self):
        stderr=conflict_diagnostic()
        self.assertEqual(stderr.count('aws_cloudwatch_log_resource_policy.'+r.NAME),4)
        r.verify_failed_diagnostic(stderr)
        for bad in (stderr+'\nError: unrelated failure\n',
            stderr.replace('with aws_cloudwatch_log_resource_policy.'+r.NAME,'with aws_cloudwatch_log_resource_policy.other',1),
            stderr.replace('only one of','unexpected',1),
            stderr.replace('"resource_arn": only one of','"policy_name": only one of',1)):
            with self.assertRaises(ValueError):r.verify_failed_diagnostic(bad)

    def test_retry_needs_new_authorization(self):
        now=r.a.utc(r.AUTHORIZATION['review_deadline_utc'])
        gate={'scope':'one-corrected-project1-eventbridge-plan-only','owner_approved':True,
            'limit_inr':2800,'original_authorization':r.AUTHORIZATION,'failed_evidence':r.FAILED,
            'reviewed_at_utc':now.isoformat(),'review_deadline_utc':(now+timedelta(hours=1)).isoformat(),
            'apply_authorized':False,'rule_activation_authorized':False,'publish_authorized':False,'project2_authorized':False}
        with patch.object(r,'RETRY_AUTHORIZATION',None):
            with self.assertRaises(ValueError):r.retry_cost_gate(gate,now,start=True)
        with patch.object(r,'RETRY_AUTHORIZATION',gate):
            self.assertEqual(sum(r.retry_cost_gate(gate,now,start=True)),2800)
            with self.assertRaises(ValueError):r.retry_cost_gate(gate,now+timedelta(minutes=55),start=True)
            with self.assertRaises(ValueError):r.retry_cost_gate({**gate,'apply_authorized':True},now)

    def test_exact_renewed_owner_scope(self):
        gate=r.RETRY_AUTHORIZATION
        now=r.a.utc(gate['reviewed_at_utc'])
        self.assertEqual(sum(r.retry_cost_gate(gate,now,start=True)),2800)
        self.assertEqual(gate['failed_evidence'],r.FAILED)
        self.assertEqual(gate['original_authorization'],r.AUTHORIZATION)
        self.assertEqual(r.a.utc(gate['review_deadline_utc'])-now,timedelta(hours=1))
        with self.assertRaises(ValueError):
            r.retry_cost_gate(gate,r.a.utc(gate['review_deadline_utc'])+timedelta(seconds=1))

    def test_cost_and_scope(self):
        gate=r.AUTHORIZATION;now=r.a.utc(gate['review_deadline_utc'])-timedelta(minutes=15)
        self.assertEqual(sum(r.cost_gate(gate,now,start=True)),2800)
        with self.assertRaises(ValueError):r.cost_gate(gate,now+timedelta(minutes=6),start=True)
        for k in ('apply_authorized','rule_activation_authorized','publish_authorized','project2_authorized'):
            with self.subTest(k=k),self.assertRaises(ValueError):r.cost_gate({**gate,k:True},now)
