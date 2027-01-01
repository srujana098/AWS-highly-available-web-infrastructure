"""Renewed EventBridge plan-only regression tests. No AWS calls."""
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest

from test_stage7_eventbridge_plan import r
from test_stage7_eventbridge_apply import successful_fixture, r as old_apply
from test_stage7_monitoring_apply import write, manifest

class FreshPlanTests(unittest.TestCase):
    def test_exact_cost_scope_and_deadline(self):
        gate=r.FRESH_AUTHORIZATION
        now=r.a.utc(gate['reviewed_at_utc'])
        self.assertEqual(r.fresh_cost_gate(gate,now,start=True),(3850,150))
        self.assertEqual(r.fresh_cost_gate(gate,now+timedelta(minutes=50),start=True),(3850,150))
        with self.assertRaises(ValueError):
            r.fresh_cost_gate(gate,now+timedelta(minutes=50,seconds=1),start=True)
        with self.assertRaises(ValueError):
            r.fresh_cost_gate(gate,now+timedelta(hours=1,seconds=1))
        with self.assertRaises(ValueError):
            r.fresh_cost_gate(gate,now-timedelta(seconds=1))

    def test_reject_scope_escalation_or_changed_provenance(self):
        gate=r.FRESH_AUTHORIZATION;now=r.a.utc(gate['reviewed_at_utc'])
        for k,val in [('apply_authorized',True),('rule_activation_authorized',True),
                ('publish_authorized',True),('project2_authorized',True),
                ('limit_inr',2800),('prior_plan_evidence','other'),
                ('prior_plan_authorization',{}),('create_proposals',7),('existing_noops',73),
                ('max_direct_reads',11),('owner_approved',False)]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                r.fresh_cost_gate({**gate,k:val},now)
        self.assertNotEqual(r.FRESH_MARKER,r.RETRY_MARKER)
        self.assertIsNone(old_apply.APPLY_AUTHORIZATION)

    def test_expired_successful_plan_is_historical_only(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,args=successful_fixture(root)
            now=r.a.utc(r.FRESH_AUTHORIZATION['reviewed_at_utc'])
            saved=folder/'eventbridge.tfplan'
            before=saved.read_bytes(),saved.stat().st_mtime_ns,(folder/'checksums.txt').read_bytes()
            # The old apply verifier rejects the same archive at the present time.
            with self.assertRaisesRegex(ValueError,'older than 60 minutes'):
                old_apply.completed_plan(*args[:-1],now)
            result=r.historical_plan(*args[:-1],now)
            self.assertEqual(result[0],folder)
            self.assertEqual(before,(saved.read_bytes(),saved.stat().st_mtime_ns,(folder/'checksums.txt').read_bytes()))
            self.assertFalse((root/r.FRESH_MARKER).exists())
            with self.assertRaisesRegex(ValueError,'not established as expired'):
                r.historical_plan(*args)

    def test_historical_archive_tamper_and_prior_apply_block(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,args=successful_fixture(root)
            now=r.a.utc(r.FRESH_AUTHORIZATION['reviewed_at_utc'])
            for k,val in [('plan_verified',False),('apply_attempted',True),('create_count',7)]:
                write(folder,'results.json',{**j,k:val});manifest(folder)
                with self.subTest(k=k),self.assertRaises(ValueError):
                    r.historical_plan(*args[:-1],now)
            write(folder,'results.json',j);manifest(folder)
            (root/old_apply.MARKER).write_text('previous')
            with self.assertRaisesRegex(ValueError,'Prior EventBridge apply attempt'):
                r.historical_plan(*args[:-1],now)
