import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from test_stage7_budget_apply import planned,A,E
from test_stage7_monitoring import LB,TG,baseline

spec=importlib.util.spec_from_file_location('monitor_plan',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-plan.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ROOT=Path(__file__).resolve().parents[2]
LIVE_RAW=(ROOT/m.SOURCE).read_bytes()
# Historical create/confirm/activation plan fixtures remain the exact original
# disabled source. The current reconciled source is only the approved 3 flags.
RAW=LIVE_RAW.replace(b'"actions_enabled": true',b'"actions_enabled": false')
if m.p.m.blob_sha(RAW)!=m.SOURCE_SHA or LIVE_RAW!=RAW.replace(b'"actions_enabled": false',b'"actions_enabled": true'):
    raise ValueError('Active monitoring source differs from exact historical three-flag reconciliation')
SRC=json.loads(RAW)

def fixture():
    _,old=planned()
    for i,(addr,v) in enumerate((
        ('aws_ecs_cluster.app',{'name':'project1-container-cluster'}),
        ('aws_ecs_service.app',{'name':'project1-secure-apache'}),
        ('aws_lb.app',{'arn':LB}),('aws_lb_target_group.app',{'arn':TG}))):
        old['resource_changes'][i]={'mode':'managed','address':addr,'change':{'actions':['no-op'],'before':v,'after':v}}
    inputs={**{k:v['value'] for k,v in old['variables'].items()},m.EMAIL:E}
    expected=m.rendered_source(SRC,old,A,E)
    plan=copy.deepcopy(old);plan.update(applyable=True,variables={k:{'value':v} for k,v in inputs.items()})
    for addr,fields in expected.items():
        after={k:copy.deepcopy(v) for k,v in fields.items() if k not in ('lifecycle','depends_on')}
        unknown={}
        for k,v in list(after.items()):
            if k in ('kms_master_key_id','target_key_id','topic_arn','arn','alarm_actions') and '${aws_' in str(v):
                after[k]=None if k!='alarm_actions' else [None];unknown[k]=True if k!='alarm_actions' else [True]
        if 'tags' in after:after['tags_all']=m.TAGS
        plan['resource_changes'].append({'mode':'managed','address':addr,'change':{'actions':['create'],'before':None,'after':after,'after_unknown':unknown}})
    return old,plan,inputs,expected

class TestMonitoringPlan(unittest.TestCase):
    def test_exact_source_and_draft_metric_parity(self):
        self.assertEqual(m.p.m.blob_sha(RAW),m.SOURCE_SHA)
        self.assertEqual(LIVE_RAW,RAW.replace(b'"actions_enabled": false',b'"actions_enabled": true'))
        self.assertEqual(LIVE_RAW.count(b'"actions_enabled": true'),3)
        _,_,_,expected=fixture()
        draft=m.m.configuration(*baseline())['resource']
        for n,data in draft['aws_cloudwatch_metric_alarm'].items():
            now=expected['aws_cloudwatch_metric_alarm.'+n]
            for k in ('metric_name','dimensions','namespace','statistic','threshold','period','treat_missing_data',
                      'evaluation_periods','datapoints_to_alarm','comparison_operator','actions_enabled'):
                self.assertEqual(now[k],data[k])
        self.assertEqual(json.loads(expected['aws_cloudwatch_dashboard.stage7_project']['dashboard_body']),
                         json.loads(draft['aws_cloudwatch_dashboard']['stage7_project']['dashboard_body']))
        pub=json.loads(expected['aws_sns_topic_policy.stage7_alerts']['policy'])['Statement'][1]
        self.assertEqual(pub['Condition']['StringEquals']['aws:SourceAccount'],A)
        k=json.loads(expected['aws_kms_key.stage7_alerts']['policy'])['Statement']
        self.assertEqual(k[1]['Condition']['ArnEquals']['aws:SourceArn'],pub['Condition']['ArnEquals']['aws:SourceArn'])
        self.assertTrue(expected['aws_kms_key.stage7_alerts']['enable_key_rotation'])
        self.assertFalse(expected['aws_kms_key.stage7_alerts']['bypass_policy_lockout_safety_check'])

    def test_plan_exact(self):
        old,plan,inputs,expected=fixture()
        m.verify_plan(plan,old,inputs,expected,A)
        self.assertEqual(len(m.w.managed(plan)),74)

    def test_changed_baseline_actions_or_extra_blocked(self):
        for action in ('delete','update','create'):
            old,plan,inputs,expected=fixture()
            plan['resource_changes'][0]['change']['actions']=[action]
            with self.assertRaises(ValueError):m.verify_plan(plan,old,inputs,expected,A)
        old,plan,inputs,expected=fixture()
        plan['resource_changes'][0]['change'].update(before={'id':'other'},after={'id':'other'})
        with self.assertRaises(ValueError):m.verify_plan(plan,old,inputs,expected,A)
        old,plan,inputs,expected=fixture();plan['resource_drift']=[{'address':'other'}]
        with self.assertRaises(ValueError):m.verify_plan(plan,old,inputs,expected,A)
        old,plan,inputs,expected=fixture();plan['resource_changes'].append(copy.deepcopy(plan['resource_changes'][-1]))
        with self.assertRaises(ValueError):m.verify_plan(plan,old,inputs,expected,A)

    def test_alarm_actions_key_policy_and_unknown_refs(self):
        for addr,key,value in (
            ('aws_cloudwatch_metric_alarm.stage7_memory','actions_enabled',True),
            ('aws_cloudwatch_metric_alarm.stage7_memory','threshold',1),
            ('aws_kms_key.stage7_alerts','policy','{}'),
            ('aws_sns_topic.stage7_alerts','kms_master_key_id','arn:aws:kms:us-east-1:999999999999:key/other'),
            ('aws_sns_topic_subscription.stage7_email','endpoint','elsewhere@example.invalid')):
            old,plan,inputs,expected=fixture()
            m.w.managed(plan)[addr]['after'][key]=value
            with self.subTest(addr=addr,key=key),self.assertRaises(ValueError):
                m.verify_plan(plan,old,inputs,expected,A)

    def test_known_null_empty_alarm_actions(self):
        old,plan,inputs,expected=fixture()
        for addr,c in m.w.managed(plan).items():
            if addr.startswith('aws_cloudwatch_metric_alarm.stage7_'):
                c['after'].update(ok_actions=None,insufficient_data_actions=None,alarm_actions=None,metric_query=[])
                c['after_unknown']['alarm_actions']=True
        m.verify_plan(plan,old,inputs,expected,A)

    def test_empty_alarm_action_not_a_waiver(self):
        addr='aws_cloudwatch_metric_alarm.stage7_memory'
        for field in ('ok_actions','insufficient_data_actions'):
            for bad in ('nonempty','unknown','missing','wrong_type'):
                old,plan,inputs,expected=fixture()
                c=m.w.managed(plan)[addr]
                if bad=='nonempty': c['after'][field]=['arn:aws:sns:us-east-1:123456789012:unexpected']
                elif bad=='unknown':
                    c['after'][field]=None
                    c['after_unknown'][field]=True
                elif bad=='missing': del c['after'][field]
                else: c['after'][field]={}
                with self.subTest(field=field,bad=bad),self.assertRaises(ValueError):
                    m.verify_plan(plan,old,inputs,expected,A)
        old,plan,inputs,expected=fixture()
        c=m.w.managed(plan)[addr];c['after_unknown']['metric_query']=True
        with self.assertRaises(ValueError):m.verify_plan(plan,old,inputs,expected,A)

    def test_interrupted_archive_replay_and_negative(self):
        old,plan,approved,expected=fixture()
        inputs={k:v for k,v in approved.items() if k!=m.EMAIL}
        state={'lineage':'fixture','serial':1}
        key='fixture-kms-key';head={'VersionId':'fixture','ETag':'fixture','ContentLength':1,
            'ServerSideEncryption':'aws:kms','SSEKMSKeyId':key}
        owner={'Account':A,'Arn':'fixture-operator'}
        for addr,c in m.w.managed(plan).items():
            if addr.startswith('aws_cloudwatch_metric_alarm.stage7_'):
                c['after'].update(ok_actions=None,insufficient_data_actions=None)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder=root/'stage7-budget-final-review-fixture';folder.mkdir()
            (folder/'checksums.txt').write_text('fixture')
            a=root/'stage7-monitoring-plan-fixture';a.mkdir()
            j={'source_commit':m.INTERRUPTED_SOURCE,'budget_final_evidence':folder.name,
                'budget_final_manifest_sha256':m.p.digest((folder/'checksums.txt').read_bytes()),'aws_reads':6,
                'plan_verified':False,'apply_attempted':False,'aws_mutations':False,'formal_acceptance':False,
                'observed_at_utc':'2026-12-30T10:00:00+00:00'}
            def write(name,obj): (a/name).write_text(json.dumps(obj))
            for label in ('identity','state-head-before','alarm-absence','dashboard-absence','topic-absence',
                          'alias-absence','version','workspace','state-before','validate','plan','show'):
                for suffix in ('.stdout','.stderr'): (a/(label+suffix)).write_text('')
            write('identity.stdout',owner);write('state-head-before.stdout',head)
            write('alarm-absence.stdout',{'MetricAlarms':[],'CompositeAlarms':[]})
            for label,code in (('dashboard-absence','ResourceNotFound'),('topic-absence','NotFound'),('alias-absence','NotFoundException')):
                write(label+'.stderr',{'Code':code,'Message':'absent'})
            write('version.stdout',{'terraform_version':'1.17.2','provider_selections':{'registry.terraform.io/hashicorp/aws':'6.75.0'}})
            (a/'workspace.stdout').write_text('default')
            write('state-before.stdout',state);write('validate.stdout',{'valid':True,'error_count':0,'warning_count':0})
            write('show.stdout',plan);write('approved-workload.tfvars.json',approved);write('results.json',j)
            (a/'terraform-cli.tfrc').write_text('disable_checkpoint = true')
            (a/'monitoring.tfplan').write_bytes(b'fixture, not a real plan')
            def manifest():
                (a/'checksums.txt').write_text(''.join(m.p.digest(p.read_bytes())+'  '+p.name+'\n'
                    for p in sorted(a.iterdir()) if p.name!='checksums.txt'))
            def read():
                return m.read_interrupted(a,root,folder,old,inputs,state,head,key,A,owner,SRC)
            manifest();self.assertEqual(read()[4],plan)
            write('results.json',{**j,'apply_attempted':True});manifest()
            with self.assertRaises(ValueError):read()
            write('results.json',j);manifest()
            (a/'monitoring.tfplan').write_bytes(b'tamper')
            with self.assertRaises(ValueError):read()
            manifest();write('alias-absence.stderr',{'Code':'AccessDenied','Message':'denied'});manifest()
            with self.assertRaises(ValueError):read()

    def test_exact_absence_not_denial(self):
        code={'NotFoundException'}
        for err in (b'An error occurred (NotFoundException) when calling the DescribeKey operation: Absent',
                    b'aws: [ERROR]: An error occurred (NotFoundException) when calling the DescribeKey operation (reached max retries: 0): Absent',
                    b'{"Code":"NotFoundException","Message":"Absent"}',
                    b'{"Error":{"Code":"NotFoundException","Message":"Absent"}}'):
            self.assertTrue(m.missing(subprocess.CompletedProcess([],254,b'',err),code,'DescribeKey'))
        for err in (b'An error occurred (AccessDeniedException) when calling the DescribeKey operation: No',
                    b'An error occurred (NotFoundException) when calling the DeleteKey operation: Absent',
                    b'{"Code":"NotFoundException"}',b'Connection timeout'):
            self.assertFalse(m.missing(subprocess.CompletedProcess([],254,b'',err),code,'DescribeKey'))
        self.assertFalse(m.missing(subprocess.CompletedProcess([],0,b'',b'{"Code":"NotFoundException","Message":"Absent"}'),code,'DescribeKey'))
