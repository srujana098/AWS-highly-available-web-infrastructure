import copy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_monitoring_enable_apply import completed_fixture
from test_stage7_monitoring_plan import A,RAW,LIVE_RAW
from test_stage7_monitoring_apply import HEAD,KEY,OWNER,write,manifest,TOPIC
from test_stage7_monitoring_enable_plan import ATTRS,SUB,SUBADDR

spec=importlib.util.spec_from_file_location('enable_final',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-enable-final-review.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)


def post_fixture():
    with tempfile.TemporaryDirectory() as td:
        _,_,before,plan,_=completed_fixture(Path(td))
        after=copy.deepcopy(before);after['serial']+=1
        changes=r.w.managed(plan)
        for row in after['resources']:
            address=row['type']+'.'+row['name'];row['instances'][0]['attributes']=copy.deepcopy(changes[address]['after'])
        canonical={'values':{'root_module':{'resources':[{'address':addr,'mode':'managed','values':copy.deepcopy(c['after'])}
            for addr,c in changes.items()]}}}
        noop=copy.deepcopy(plan)
        noop.pop('resource_drift',None)
        for row in noop['resource_changes']:
            c=row['change'];c['actions']=['no-op'];c['before']=copy.deepcopy(c['after'])
        inputs={k:v['value'] for k,v in plan['variables'].items()}
        return before,after,plan,canonical,noop,inputs


class TestFinalReview(unittest.TestCase):
    def test_historical_source_exact(self):
        self.assertEqual(r.historical_source(LIVE_RAW),RAW)
        for bad in (RAW,LIVE_RAW.replace(b'"actions_enabled": true',b'"actions_enabled": false',1),LIVE_RAW+b' '):
            with self.assertRaises(ValueError):r.historical_source(bad)

    def test_exact_noop_and_negative_changes(self):
        _,_,_,canonical,noop,inputs=post_fixture()
        self.assertEqual(r.verify_noop(noop,canonical,inputs,SUB,ATTRS),[])
        for change in ('update','create','delete','replace'):
            bad=copy.deepcopy(noop);bad['resource_changes'][0]['change']['actions']=[change]
            with self.subTest(change=change),self.assertRaises(ValueError):r.verify_noop(bad,canonical,inputs,SUB,ATTRS)
        bad=copy.deepcopy(noop);bad['resource_changes'].pop()
        with self.assertRaises(ValueError):r.verify_noop(bad,canonical,inputs,SUB,ATTRS)
        bad=copy.deepcopy(noop);bad['resource_changes'][0]['change']['after']['unexpected']=1
        with self.assertRaises(ValueError):r.verify_noop(bad,canonical,inputs,SUB,ATTRS)

    def test_only_equivalent_metadata_refresh(self):
        _,_,_,canonical,noop,inputs=post_fixture()
        address=next(iter(r.e.ALARMS));row=next(x for x in noop['resource_changes'] if x['address']==address)
        old=copy.deepcopy(row['change']['before']);new=copy.deepcopy(old)
        new['ok_actions']=None if old['ok_actions']==[] else []
        row['change']['before']=copy.deepcopy(new);row['change']['after']=copy.deepcopy(new)
        noop['resource_drift']=[{'address':address,'mode':'managed','change':{'before':old,'after':new,'actions':['update']}}]
        self.assertEqual(r.verify_noop(noop,canonical,inputs,SUB,ATTRS),[address])
        noop['resource_drift'][0]['change']['after']['ok_actions']=[TOPIC]
        with self.assertRaises(ValueError):r.verify_noop(noop,canonical,inputs,SUB,ATTRS)

    def test_read_only_cost_review(self):
        gate=r.REVIEW_AUTHORIZATION;cost=gate['cost_review'];now=r.a.utc(cost['reviewed_at_utc'])+timedelta(minutes=5)
        args=(cost['approved_apply_evidence'],cost['approved_live_evidence'],r.a.COST_AUTHORIZATION)
        self.assertEqual(sum(r.cost_gate(gate,now,*args,start=True)),2800)
        for k in ('apply_authorized','publish_authorized','forced_alarm_test_authorized','project2_authorized'):
            with self.subTest(k=k),self.assertRaises(ValueError):r.cost_gate({**gate,k:True},now,*args)
        with self.assertRaises(ValueError):r.cost_gate(gate,r.a.utc(gate['review_deadline_utc'])+timedelta(seconds=1),*args)

    def test_successful_activation_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);plan,pj,before,show,read=completed_fixture(root)
            _,pm,_,_,canonical,_,sub,attrs=read()
            inputs={k:v['value'] for k,v in show['variables'].items()}
            # Same exact fixture state and all actual applied values.
            after=copy.deepcopy(before);after['serial']+=1
            changes=r.w.managed(show)
            for row in after['resources']:
                addr=row['type']+'.'+row['name'];row['instances'][0]['attributes']=copy.deepcopy(changes[addr]['after'])
            aftercanonical={'values':{'root_module':{'resources':[{'address':addr,'mode':'managed','values':copy.deepcopy(c['after'])}
                for addr,c in changes.items()]}}}
            folder=root/r.APPLY_NAME;folder.mkdir()
            (root/r.x.MARKER).write_text(folder.name+'\n')
            labels=('version','workspace','canonical-before','show-approved','identity','state-head-before','state-before',
                'alarms-before','key-alias','key-policy','topic','subscriptions','subscription','apply','state-after',
                'canonical-after','state-head-after','state-old-version','alarms-after')
            for label in labels:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_text('')
            mappings={'version':'version','workspace':'workspace','canonical-before':'state-show','show-approved':'show',
                'identity':'identity','state-head-before':'state-head-before','state-before':'state-before','alarms-before':'alarms',
                'key-alias':'key-alias','key-policy':'key-policy','topic':'topic','subscriptions':'subscriptions','subscription':'subscription',
                'state-old-version':'state-head-before'}
            for target,source in mappings.items():(folder/(target+'.stdout')).write_bytes((plan/(source+'.stdout')).read_bytes())
            for name in ('approved-workload.tfvars.json','terraform-cli.tfrc','candidate-monitoring.tf.json'):
                (folder/name).write_bytes((plan/name).read_bytes())
            (folder/'approved-alarm-enablement.tfplan').write_bytes((plan/'alarm-enablement.tfplan').read_bytes())
            (folder/'apply.stdout').write_text('Apply complete! Resources: 0 added, 3 changed, 0 destroyed.')
            live=json.loads((folder/'alarms-before.stdout').read_text())
            for alarm in live['MetricAlarms']:alarm['ActionsEnabled']=True
            write(folder,'alarms-after.stdout',live)
            write(folder,'state-after.stdout',after);write(folder,'canonical-after.stdout',aftercanonical)
            newhead={**HEAD,'VersionId':'fixture-new'};write(folder,'state-head-after.stdout',newhead)
            j={'source_commit':r.APPLY_COMMIT,'plan_evidence':plan.name,'plan_manifest_sha256':r.p.digest((plan/'checksums.txt').read_bytes()),
                'plan_sha256':pm['alarm-enablement.tfplan'],'candidate_sha256':r.p.digest(LIVE_RAW),'cost_authorization':r.x.APPLY_AUTHORIZATION,
                'aws_reads':11,'publish_calls':0,'alarm_states':{x['AlarmName']:x['StateValue'] for x in live['MetricAlarms']},
                'observed_at_utc':(r.a.utc(pj['observed_at_utc'])+timedelta(minutes=1)).isoformat()}
            j.update({k:True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','live_alarms_enabled')})
            j.update({k:False for k in ('cloudwatch_delivery_verified','final_noop','formal_acceptance','source_reconciled')})
            write(folder,'results.json',j);manifest(folder)
            # Recover the fixture's original 65 baseline from plan rows.
            baseline=copy.deepcopy(show);baseline['resource_changes']=[z for z in baseline['resource_changes'] if z['address'] not in r.m.NEW]
            c=r.e.RENEWED_PLAN_AUTHORIZATION
            applied=root/c['approved_apply_evidence'];live_folder=root/c['approved_live_evidence']
            def review():
                return r.archived_activation(folder,root,plan,pm,pj,show,canonical,before,sub,attrs,LIVE_RAW,before,HEAD,KEY,A,OWNER,
                    inputs,baseline,applied,live_folder,r.a.COST_AUTHORIZATION)
            self.assertEqual(review()[2],after)
            write(folder,'results.json',{**j,'live_alarms_enabled':False});manifest(folder)
            with self.assertRaises(ValueError):review()


if __name__=='__main__':unittest.main()
