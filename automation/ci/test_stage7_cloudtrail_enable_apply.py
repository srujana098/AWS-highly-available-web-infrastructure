"""Exact CloudTrail activation saved-plan scope and post-state checks."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

from test_stage7_cloudtrail_enable_plan import activation
from test_stage7_monitoring_apply import write,manifest,HEAD,KEY,OWNER

spec=importlib.util.spec_from_file_location('cloudtrail_enable_apply',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-enable-apply.py')
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)

class ActivationApplyTests(unittest.TestCase):
    def test_post_exact_update(self):
        show,ctx,live=activation();before=ctx['state'];after=deepcopy(before)
        after['serial']+=1
        canonical=deepcopy(ctx['canonical'])
        for row in canonical['values']['root_module']['resources']:
            if row['address'] in a.w.managed(show):row['values']=deepcopy(a.w.managed(show)[row['address']]['after'])
        self.assertTrue(a.verify_post(before,after,show,ctx['canonical'],canonical)[a.ep.TRAIL]['enable_logging'])
        # Original canonical no-op rows are also allowed if the provider did not persist a reviewed mirror.
        original=deepcopy(ctx['canonical'])
        next(x for x in original['values']['root_module']['resources'] if x['address']==a.ep.TRAIL)['values']['enable_logging']=True
        a.verify_post(before,after,show,ctx['canonical'],original)
        for addr,key,value in ((a.ep.TRAIL,'enable_logging',False),(a.ep.TRAIL,'is_multi_region_trail',True),
                               (a.ep.rec.BUCKET,'force_destroy',True),('aws_kms_key.'+a.cp.NAME,'enable_key_rotation',False)):
            bad=deepcopy(canonical);next(x for x in bad['values']['root_module']['resources'] if x['address']==addr)['values'][key]=value
            with self.assertRaises(ValueError):a.verify_post(before,after,show,ctx['canonical'],bad)
        with self.assertRaises(ValueError):a.verify_post(before,before,show,ctx['canonical'],canonical)

    def test_enabled_trail_exact_scope(self):
        show,ctx,live=activation()
        with self.assertRaises(ValueError):a.verify_enabled_trail(ctx,live)
        live['trail-status']['IsLogging']=True;a.verify_enabled_trail(ctx,live)
        bad=deepcopy(live);bad['trail']['Trail']['IsMultiRegionTrail']=True
        with self.assertRaises(ValueError):a.verify_enabled_trail(ctx,bad)

    def test_exact_plan_archive(self):
        show,ctx,live=activation()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);applied=root/'applied';applied.mkdir();recovery=root/'recovery';recovery.mkdir()
            now=a.ep.utc(a.DEADLINE)-timedelta(minutes=15);approved=now-timedelta(minutes=10)
            planstamp=approved+timedelta(minutes=1);stamp=approved+timedelta(minutes=3)
            ver={'terraform_version':'1.17.2','provider_selections':{a.cp.PROVIDER:'6.75.0'}}
            write(applied,'version.stdout',ver);manifest(applied)
            prior={'observed_at_utc':(approved-timedelta(minutes=2)).isoformat()}
            write(recovery,'results.json',prior);manifest(recovery)
            recmf=a.p.m.native.complete_manifest(recovery)
            raw=(json.dumps(a.cp.candidate(),indent=2)+'\n').encode();candidate=a.ep.candidate_source(raw)
            ctx.update(applied=applied,recovery=(recovery,recmf,prior),archives=((applied,a.p.m.native.complete_manifest(applied)),(recovery,recmf)),
                cloudtrail_raw=raw,hashes={a.cp.FILE:a.p.digest(raw)},backend_raw=b'fixture',head=HEAD,key=KEY,owner={**OWNER,'Account':ctx['account']},live=live)
            folder=root/a.PLAN_NAME;folder.mkdir();(root/a.ep.MARKER).write_text(folder.name+'\n')
            for label in a.LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'workspace.stdout').write_text('default\n')
            (folder/'candidate-cloudtrail.tf.json').write_bytes(candidate)
            saved=folder/'cloudtrail-enablement.tfplan';saved.write_bytes(b'synthetic saved binary');os.utime(saved,(planstamp.timestamp(),planstamp.timestamp()))
            show['timestamp']=planstamp.isoformat()
            for label,obj in {'version':ver,'validate':{'valid':True,'error_count':0,'warning_count':0},'identity':ctx['owner'],
                'state-head-before':HEAD,'state-head-after':HEAD,'state-before':ctx['state'],'state-after':ctx['state'],
                'state-show':ctx['canonical'],'show':show,**{x:live[x] for x in a.TRAIL_LABELS}}.items():write(folder,label+'.stdout',obj)
            write(folder,'approved-workload.tfvars.json',ctx['inputs'])
            j={'source_commit':a.PLAN_COMMIT,'scope':a.ep.SCOPE,'owner_approved':True,'tracked_source_hashes':ctx['hashes'],
                'backend_sha256':a.p.digest(ctx['backend_raw']),'disabled_source_sha256':a.p.digest(raw),'candidate_sha256':a.p.digest(candidate),
                'recovery_evidence':recovery.name,'recovery_manifest_sha256':a.p.digest((recovery/'checksums.txt').read_bytes()),
                'archives':{f.name:a.p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']},
                'aws_reads':7,'state_pulls':2,'update_count':1,'existing_noops':89,'create_count':0,'delete_count':0,'replacement_count':0,
                'plan_sha256':a.p.digest(saved.read_bytes()),'state_lineage':ctx['state']['lineage'],'state_serial':ctx['state']['serial'],
                'approved_at_utc':approved.isoformat(),'observed_at_utc':stamp.isoformat(),
                'reviewed_metadata_drift':a.ep.verify_plan(show,ctx,live),'plan_verified':True,'state_unchanged_verified':True,
                **{k:False for k in ('apply_attempted','logging_enabled','aws_mutations','data_event_test','formal_acceptance')}}
            write(folder,'results.json',j);manifest(folder)
            self.assertEqual(a.completed_plan(folder,root,ctx,now)[2],j)
            with self.assertRaises(ValueError):a.freshness(folder,j,show,now+timedelta(hours=1),start=True)
            for key,value in [('plan_verified',False),('existing_noops',88),('aws_reads',8),('logging_enabled',True)]:
                write(folder,'results.json',{**j,key:value});manifest(folder)
                with self.assertRaises(ValueError):a.completed_plan(folder,root,ctx,now)

    def test_no_repeat_and_cost(self):
        end=a.ep.utc(a.DEADLINE);approved=end-timedelta(minutes=40)
        a.cost_gate(approved,end-timedelta(minutes=11),start=True)
        with self.assertRaises(ValueError):a.cost_gate(approved,end-timedelta(minutes=9),start=True)
        self.assertTrue(a.SCOPE['enable_logging'] and a.SCOPE['ongoing_data_event_charges_accepted'])
        self.assertTrue(all(a.SCOPE[k] is False for k in ('new_plan','create_delete_replace','data_event_test','deploy_application','project2')))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);a.no_attempt(root);(root/a.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):a.no_attempt(root)

if __name__=='__main__':unittest.main()
