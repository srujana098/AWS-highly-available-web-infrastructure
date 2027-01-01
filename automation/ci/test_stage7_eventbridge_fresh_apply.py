"""Verify exact fresh-plan apply authorization and provenance offline."""
from datetime import timedelta
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from test_stage7_eventbridge_apply import r, successful_fixture
from test_stage7_monitoring_apply import write, manifest

def gate_fixture():
    stamp=r.a.utc(r.FRESH_PLAN_OBSERVED)
    now=stamp+timedelta(minutes=32)
    gate={'owner_approved':True,'scope':'one-exact-fresh-project1-disabled-eventbridge-saved-plan-apply',
        'plan_evidence':r.FRESH_PLAN_NAME,'plan_commit':r.FRESH_PLAN_COMMIT,
        'plan_observed_at_utc':r.FRESH_PLAN_OBSERVED,'limit_inr':4000,'plan_cost_review':r.g.FRESH_AUTHORIZATION,
        'account_december_proxy_inr':3500,'uncertainty_inr':350,'shared_reserve_inr':150,
        'creates':6,'unchanged':74,'max_direct_reads':12,
        'approved_at_utc':now.isoformat(),'review_deadline_utc':(now+timedelta(hours=1)).isoformat(),
        **{k:False for k in ('activate_rule','publish_event','deploy_application','project2','update_delete_replace')}}
    return gate,now

def fresh_fixture(root):
    old,j,args=successful_fixture(root)
    fresh=root/r.FRESH_PLAN_NAME
    shutil.copytree(old,fresh)
    (root/r.g.FRESH_MARKER).write_text(fresh.name+'\n')
    stamp=r.a.utc(r.FRESH_PLAN_OBSERVED)
    show=json.loads((fresh/'show.stdout').read_text())
    planned=stamp-timedelta(minutes=1)
    show['timestamp']=planned.isoformat()
    write(fresh,'show.stdout',show)
    saved=fresh/'eventbridge.tfplan'
    saved.write_bytes(b'synthetic new plan, never the expired binary')
    os.utime(saved,(planned.timestamp(),planned.timestamp()))
    prior_manifest=r.p.m.native.complete_manifest(old)
    j={**j,'source_commit':r.FRESH_PLAN_COMMIT,'authorization':r.g.FRESH_AUTHORIZATION,
        'observed_at_utc':r.FRESH_PLAN_OBSERVED,'plan_sha256':r.p.digest(saved.read_bytes()),
        'archives':{old.name:r.p.digest((old/'checksums.txt').read_bytes())}}
    write(fresh,'results.json',j);manifest(fresh)
    newargs=(fresh,root,((old,prior_manifest),),*args[3:-1],stamp+timedelta(minutes=32))
    return fresh,j,newargs

class FreshApplyTests(unittest.TestCase):
    def test_actual_owner_approved_exact_plan(self):
        gate=r.FRESH_APPLY_AUTHORIZATION
        now=r.a.utc(gate['approved_at_utc'])
        self.assertEqual(r.fresh_apply_cost_gate(gate,now,start=True),(3850,150))
        self.assertEqual(gate['plan_evidence'],r.FRESH_PLAN_NAME)
        self.assertEqual(gate['plan_observed_at_utc'],r.FRESH_PLAN_OBSERVED)
        self.assertIsNone(r.APPLY_AUTHORIZATION)

    def test_new_cost_authorization_separate_and_exact(self):
        gate,now=gate_fixture()
        with patch.object(r,'FRESH_APPLY_AUTHORIZATION',None):
            with self.assertRaises(ValueError):r.fresh_apply_cost_gate(gate,now)
        with patch.object(r,'FRESH_APPLY_AUTHORIZATION',gate):
            self.assertEqual(r.fresh_apply_cost_gate(gate,now,start=True),(3850,150))
            for k,val in [('activate_rule',True),('publish_event',True),('deploy_application',True),
                          ('project2',True),('update_delete_replace',True),('creates',7),('limit_inr',8000),
                          ('plan_evidence',r.PLAN_NAME),('plan_commit',r.PLAN_COMMIT)]:
                with self.subTest(k=k),self.assertRaises(ValueError):
                    r.fresh_apply_cost_gate({**gate,k:val},now)
            with self.assertRaises(ValueError):
                r.fresh_apply_cost_gate(gate,now+timedelta(minutes=51),start=True)

    def test_new_archive_and_expiry(self):
        with tempfile.TemporaryDirectory() as td:
            fresh,j,args=fresh_fixture(Path(td))
            self.assertEqual(r.completed_plan(*args,fresh_mode=True)[2],j)
            with self.assertRaises(ValueError):r.completed_plan(*args)
            too_late=r.a.utc(r.FRESH_PLAN_OBSERVED)+timedelta(hours=1)
            with self.assertRaisesRegex(ValueError,'older than 60 minutes'):
                r.completed_plan(*args[:-1],too_late,fresh_mode=True)

    def test_tamper_provenance_and_marker_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            fresh,j,args=fresh_fixture(Path(td))
            for k,val in [('source_commit',r.PLAN_COMMIT),('authorization',r.g.RETRY_AUTHORIZATION),
                          ('observed_at_utc','2027-01-01T11:18:07+00:00'),('archives',{}),
                          ('apply_attempted',True),('create_count',7)]:
                write(fresh,'results.json',{**j,k:val});manifest(fresh)
                with self.subTest(k=k),self.assertRaises(ValueError):
                    r.completed_plan(*args,fresh_mode=True)
            write(fresh,'results.json',j);manifest(fresh)
            (fresh.parent/r.g.FRESH_MARKER).write_text(r.PLAN_NAME+'\n')
            with self.assertRaises(ValueError):r.completed_plan(*args,fresh_mode=True)
