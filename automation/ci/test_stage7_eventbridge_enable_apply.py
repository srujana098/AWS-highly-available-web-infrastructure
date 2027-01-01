"""Exact saved-plan activation, fresh evidence, identity and no-op safety tests."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage7_eventbridge_enable_plan import activation_fixture,successful_delivery
from test_stage7_eventbridge_apply import post_apply_fixture
from test_stage7_monitoring_apply import write,manifest

spec=importlib.util.spec_from_file_location('enable_apply',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-enable-apply.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def gate_fixture():
    now=r.a.a.utc(r.PLAN_OBSERVED)+timedelta(minutes=4)
    gate={'owner_approved':True,'scope':'exact-one-project1-eventbridge-rule-enable-only','activate_rule':True,
        'plan_evidence':r.PLAN_NAME,'plan_source_commit':r.PLAN_COMMIT,'plan_review':r.ep.AUTHORIZATION,'limit_inr':4000,
        'updates':1,'noops':79,'max_direct_reads':8,'approved_at_utc':now.isoformat(),
        'review_deadline_utc':r.ep.AUTHORIZATION['review_deadline_utc'],
        **{k:False for k in ('create_delete_replace','new_plan','publish_event','deploy_application','project2')}}
    return gate,now

def plan_archive(root):
    delivery,_,ctx,retry,rm,_=successful_delivery(root)
    dm=r.p.m.native.complete_manifest(delivery);ctx['delivery']=delivery;ctx['archives']=((retry,rm),(delivery,dm))
    ctx['hashes']={r.g.FILE:r.p.digest(ctx['raw'])};ctx['backend_raw']=b'synthetic-private-backend'
    folder=root/r.PLAN_NAME;folder.mkdir();(root/r.ep.MARKER).write_text(folder.name+'\n')
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show','rule','targets','plan','show','state-after','state-head-after')
    for label in labels:
        for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
    (folder/'version.stdout').write_bytes((ctx['folder']/'version.stdout').read_bytes())
    (folder/'workspace.stdout').write_text('default\n');(folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
    for label in ('identity','state-head-before','state-before','state-head-after','state-after'):
        (folder/(label+'.stdout')).write_bytes((delivery/(label+'.stdout')).read_bytes())
    for label in ('rule','targets'):(folder/(label+'.stdout')).write_bytes((delivery/(label+'-before.stdout')).read_bytes())
    write(folder,'validate.stdout',{'valid':True,'error_count':0,'warning_count':0});write(folder,'state-show.stdout',ctx['canonical'])
    write(folder,'approved-workload.tfvars.json',ctx['inputs'])
    candidate=r.ep.candidate_source(ctx['raw']);(folder/'candidate-deployment-events.tf.json').write_bytes(candidate)
    stamp=r.a.a.utc(r.PLAN_OBSERVED);show={'timestamp':(stamp-timedelta(seconds=30)).isoformat()}
    saved=folder/'eventbridge-enablement.tfplan';saved.write_bytes(b'synthetic verified plan');os.utime(saved,(stamp.timestamp(),stamp.timestamp()))
    write(folder,'show.stdout',show)
    journal={'source_commit':r.PLAN_COMMIT,'observed_at_utc':r.PLAN_OBSERVED,'authorization':r.ep.AUTHORIZATION,
        'tracked_source_hashes':ctx['hashes'],'backend_sha256':r.p.digest(ctx['backend_raw']),'disabled_source_sha256':r.p.digest(ctx['raw']),
        'candidate_sha256':r.p.digest(candidate),'delivery_evidence':delivery.name,
        'delivery_manifest_sha256':r.p.digest((delivery/'checksums.txt').read_bytes()),
        'archives':{f.name:r.p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']},
        'aws_reads':5,'plan_sha256':r.p.digest(saved.read_bytes()),'state_lineage':ctx['state']['lineage'],'state_serial':ctx['state']['serial'],
        'reviewed_metadata_drift':[],'update_count':1,'existing_noops':79,'create_count':0,'delete_count':0,'replacement_count':0,
        **{k:True for k in ('plan_verified','state_unchanged_verified')},
        **{k:False for k in ('apply_attempted','rule_enabled','event_published','aws_mutations','formal_acceptance')}}
    write(folder,'results.json',journal);manifest(folder)
    return folder,journal,ctx,stamp+timedelta(minutes=4)

class EnableApplyTests(unittest.TestCase):
    def test_actual_owner_exact_apply_scope(self):
        gate=r.AUTHORIZATION;now=r.a.a.utc(gate['approved_at_utc'])
        self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
        self.assertEqual(gate['review_deadline_utc'],r.ep.AUTHORIZATION['review_deadline_utc'])
        self.assertEqual(gate['plan_evidence'],r.PLAN_NAME)
        self.assertFalse(gate['new_plan'])
        with self.assertRaises(ValueError):r.cost_gate(gate,r.a.a.utc(gate['review_deadline_utc'])+timedelta(seconds=1))

    def test_exact_owner_apply_gate(self):
        gate,now=gate_fixture()
        with patch.object(r,'AUTHORIZATION',None):
            with self.assertRaises(ValueError):r.cost_gate(gate,now)
        with patch.object(r,'AUTHORIZATION',gate):
            self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
            for key,value in [('updates',2),('project2',True),('publish_event',True),('new_plan',True),('activate_rule',False),('create_delete_replace',True)]:
                with self.assertRaises(ValueError):r.cost_gate({**gate,key:value},now)
            with self.assertRaises(ValueError):r.cost_gate(gate,r.a.a.utc(gate['review_deadline_utc'])-timedelta(minutes=9),start=True)

    def test_exact_completed_archive_and_freshness(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,ctx,now=plan_archive(root)
            with patch.object(r.ep,'verify_plan',return_value=[]):
                self.assertEqual(r.completed_plan(folder,root,ctx,now)[2],j)
                for k,val in [('plan_verified',False),('apply_attempted',True),('existing_noops',78),('aws_reads',6),('observed_at_utc',now.isoformat())]:
                    write(folder,'results.json',{**j,k:val});manifest(folder)
                    with self.assertRaises(ValueError):r.completed_plan(folder,root,ctx,now)
                write(folder,'results.json',j);manifest(folder)
                with self.assertRaises(ValueError):r.completed_plan(folder,root,ctx,now+timedelta(hours=1))
                self.assertEqual(r.completed_plan(folder,root,ctx,now+timedelta(hours=1),check_age=False)[2],j)
                (folder/'eventbridge-enablement.tfplan').write_bytes(b'changed')
                with self.assertRaises(ValueError):r.completed_plan(folder,root,ctx,now)

    def test_exact_post_state_and_unchanged_identities(self):
        show,can,_,_=activation_fixture()
        _,before,*_=post_apply_fixture()
        after=deepcopy(before);after['serial']+=1
        for row in after['resources']:
            if row['type']+'.'+row['name']==r.ep.RULE_ADDRESS:row['instances'][0]['attributes']['state']='ENABLED'
        post=deepcopy(can);r.l.state_values(post)[r.ep.RULE_ADDRESS]['state']='ENABLED'
        self.assertEqual(r.verify_post(before,after,show,can,post)[r.ep.RULE_ADDRESS]['state'],'ENABLED')
        bad=deepcopy(post);r.l.state_values(bad)[r.ep.RULE_ADDRESS]['state']='DISABLED'
        with self.assertRaises(ValueError):r.verify_post(before,after,show,can,bad)
        bad=deepcopy(post);r.l.state_values(bad)['aws_cloudwatch_log_group.'+r.g.NAME]['retention_in_days']=30
        with self.assertRaises(ValueError):r.verify_post(before,after,show,can,bad)
        bad=deepcopy(after)
        for row in bad['resources']:
            if row['type']+'.'+row['name']==r.ep.RULE_ADDRESS:row['instances'][0]['attributes']['arn']='different'
        with self.assertRaises(ValueError):r.verify_post(before,bad,show,can,post)

    def test_live_enabled_rule_only(self):
        with tempfile.TemporaryDirectory() as td:
            folder,_,ctx,*_=successful_delivery(Path(td));rule=json.loads((folder/'rule-before.stdout').read_text())
            with self.assertRaises(ValueError):r.verify_enabled_rule(rule,ctx['source'],ctx['account'])
            r.verify_enabled_rule({**rule,'State':'ENABLED'},ctx['source'],ctx['account'])
            with self.assertRaises(ValueError):r.verify_enabled_rule({**rule,'State':'ENABLED','EventPattern':'{}'},ctx['source'],ctx['account'])

    def test_no_prior_apply_marker_or_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);r.no_attempt(root)
            (root/r.MARKER).write_text('synthetic')
            with self.assertRaises(ValueError):r.no_attempt(root)
            (root/r.MARKER).unlink();(root/'stage7-eventbridge-enable-apply-unknown').mkdir()
            with self.assertRaises(ValueError):r.no_attempt(root)
