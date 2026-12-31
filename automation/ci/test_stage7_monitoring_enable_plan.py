import copy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_monitoring_plan import fixture
from test_stage7_monitoring_apply import state_fixture,RAW,TOPIC

spec=importlib.util.spec_from_file_location('enable_plan',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-enable-plan.py')
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
SUB=''+TOPIC+':aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
SUBADDR='aws_sns_topic_subscription.stage7_email'
ATTRS={'PendingConfirmation':'false','ConfirmationWasAuthenticated':'false'}


def scenario():
    baseline,_,inputs,expected=fixture()
    _,post=state_fixture(baseline,expected)
    values=e.w.state_rows(post)
    values[SUBADDR].update(arn=SUB,pending_confirmation=True,confirmation_was_authenticated=True)
    values[e.p.ADD].update(metrics=None,tags=None)
    canonical={'values':{'root_module':{'resources':[{'address':k,'mode':'managed','values':copy.deepcopy(v)}
        for k,v in values.items()]}}}
    changes=[]
    for addr,x in values.items():
        after=copy.deepcopy(x)
        if addr in e.ALARMS:after['actions_enabled']=True
        changes.append({'address':addr,'mode':'managed','change':{'before':copy.deepcopy(x),'after':after,
            'actions':['update'] if addr in e.ALARMS else ['no-op'],'after_unknown':{}}})
    plan={'applyable':True,'complete':True,'errored':False,'variables':{k:{'value':v} for k,v in inputs.items()},
        'resource_changes':changes}
    return plan,canonical,baseline,inputs,SUB,ATTRS


def drift(args,addr,changes):
    plan=args[0];row=next(x for x in plan['resource_changes'] if x['address']==addr);before=copy.deepcopy(row['change']['before'])
    after={**before,**changes};row['change']['before']=copy.deepcopy(after);row['change']['after']=copy.deepcopy(after)
    plan.setdefault('resource_drift',[]).append({'mode':'managed','address':addr,'change':{'actions':['update'],'before':before,'after':after}})


class TestEnablePlan(unittest.TestCase):
    def test_candidate_exactly_three_flags(self):
        result=e.candidate_source(RAW)
        self.assertEqual(result,RAW.replace(b'"actions_enabled": false',b'"actions_enabled": true'))
        self.assertEqual(result.count(b'"actions_enabled": true'),3)
        for bad in (result,RAW.replace(b'"actions_enabled": false',b'"actions_enabled": true',1)):
            with self.assertRaises(ValueError):e.candidate_source(bad)

    def test_exact_plan(self):
        args=scenario()
        self.assertEqual(e.verify_plan(*args),[])
        rows=e.w.managed(args[0])
        self.assertEqual(sum(c['actions']==['update'] for c in rows.values()),3)
        self.assertEqual(sum(c['actions']==['no-op'] for c in rows.values()),71)

    def test_known_metadata_drift(self):
        args=scenario()
        drift(args,e.p.ADD,{'metrics':[],'tags':{}})
        drift(args,SUBADDR,{'pending_confirmation':False,'confirmation_was_authenticated':False})
        self.assertEqual(set(e.verify_plan(*args)),{e.p.ADD,SUBADDR})

    def test_wrong_drift_blocked(self):
        for addr,delta in ((e.p.ADD,{'metrics':['Other']}),(SUBADDR,{'pending_confirmation':False,'endpoint':'wrong'}),
                           ('aws_ecs_service.app',{'name':'wrong'})):
            args=scenario();drift(args,addr,delta)
            with self.subTest(addr=addr),self.assertRaises(ValueError):e.verify_plan(*args)

    def test_unknown_replacement_extra_change_blocked(self):
        for field,value in (('actions',['delete','create']),('after_unknown',{'arn':True}),('replace_paths',[['id']]),
            ('importing',{'id':'x'})):
            args=scenario()
            alarm=next(x for x in args[0]['resource_changes'] if x['address'] in e.ALARMS)
            alarm['change'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):e.verify_plan(*args)
        args=scenario();alarm=next(x for x in args[0]['resource_changes'] if x['address'] in e.ALARMS)
        alarm['change']['after']['threshold']=999
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_no_other_update_or_missing_alarm(self):
        args=scenario();row=next(x for x in args[0]['resource_changes'] if x['address'] not in e.ALARMS)
        row['change']['actions']=['update']
        with self.assertRaises(ValueError):e.verify_plan(*args)
        args=scenario();row=next(x for x in args[0]['resource_changes'] if x['address'] in e.ALARMS)
        row['change']['actions']=['no-op']
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_duplicate_and_moved_address(self):
        args=scenario();args[0]['resource_changes'].append(copy.deepcopy(args[0]['resource_changes'][0]))
        with self.assertRaises(ValueError):e.verify_plan(*args)
        args=scenario();args[0]['resource_changes'][0]['previous_address']='unexpected'
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_scope_cost_and_deadline(self):
        gate=e.PLAN_AUTHORIZATION;review=gate['shared_cost_review']
        when=e.a.utc(review['reviewed_at_utc'])+timedelta(minutes=5)
        args=(review['approved_apply_evidence'],review['approved_live_evidence'],e.a.COST_AUTHORIZATION)
        gross,reserve=e.deadline(gate,when,*args,plan=True)
        self.assertEqual(str(gross+reserve),'2190')
        for k,v in (('apply_authorized',True),('alarm_activation_authorized',True),('project2_authorized',True),('limit_inr',2300),('scope','apply')):
            with self.subTest(k=k),self.assertRaises(ValueError):e.deadline({**gate,k:v},when,*args)
        expiry=e.a.utc(gate['review_deadline_utc'])
        with self.assertRaises(ValueError):e.deadline(gate,expiry+timedelta(seconds=1),*args)
        with self.assertRaises(ValueError):e.deadline(gate,expiry-timedelta(minutes=9),*args,plan=True)
        self.assertNotIn(('sns','publish'),e.d.OPERATIONS)
        self.assertNotIn(('cloudwatch','enable-alarm-actions'),e.d.OPERATIONS)

if __name__=='__main__':unittest.main()
