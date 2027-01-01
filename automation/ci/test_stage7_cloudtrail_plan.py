"""Exact private CloudTrail plan and prior EventBridge closure scope tests."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_eventbridge_enable_final_review import recovered_fixture
from test_stage7_eventbridge_enable_recovery import legacy_fixture
from test_stage7_eventbridge_plan import fixture
from test_stage7_monitoring_enable_plan import SUB,ATTRS
from test_stage7_monitoring_apply import write,manifest

spec=importlib.util.spec_from_file_location('cloudtrail_plan',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-plan.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
ACCOUNT='123456789012';BUCKET='project1-state-example-synthetic';LOG='project1-web-logs-example-synthetic'

def noops():
    _,_,plan,_,canonical=legacy_fixture();_,_,inputs,_=fixture()
    vals=r.l.state_values(canonical)
    for row in plan['resource_changes']:
        addr=row['address']
        if addr in r.g.NEW:row['change']={'before':deepcopy(vals[addr]),'after':deepcopy(vals[addr]),'actions':['no-op'],'after_unknown':{}}
    return plan,canonical,inputs

def new_plan():
    show,can,inputs=noops()
    ctx={'canonical':can,'inputs':inputs,'account':ACCOUNT,'bucket':BUCKET,'sub':SUB,'subscription_attributes':ATTRS}
    show['variables'][r.VAR]={'value':BUCKET}
    def convert(fields):
        actual={};unk={}
        for k,x in fields.items():
            if k in ('lifecycle','depends_on'):continue
            if isinstance(x,str) and x.startswith('${aws_kms_key.'):
                actual[k]=None;unk[k]=True
            elif isinstance(x,dict):
                sub,uk=convert(x);actual[k]=[sub];unk[k]=[uk]
            elif isinstance(x,list) and x and isinstance(x[0],dict):
                rows=[convert(z) for z in x];actual[k]=[z[0] for z in rows];unk[k]=[z[1] for z in rows]
            else:actual[k]=x
        # tags are attributes rather than blocks.
        if 'tags' in fields:actual['tags']=fields['tags'];actual['tags_all']=fields['tags'];unk.pop('tags',None)
        return actual,unk
    for addr,fields in r.known_fields(ctx,LOG).items():
        after,unknown=convert(fields)
        show['resource_changes'].append({'address':addr,'mode':'managed','provider_name':r.PROVIDER,
            'change':{'actions':['create'],'before':None,'after':after,'after_unknown':unknown}})
    show['complete']=True;show['errored']=False;show['applyable']=True
    return show,ctx

class CloudTrailPlanTests(unittest.TestCase):
    def test_exact_candidate_scope_and_security(self):
        src=r.candidate();rows=src['resource']
        self.assertEqual({t+'.'+n for t,items in rows.items() for n in items},r.NEW)
        self.assertEqual(len(r.NEW),10)
        self.assertNotIn(ACCOUNT,json.dumps(src))
        self.assertNotIn('default',src['variable'][r.VAR])
        key=json.loads(rows['aws_kms_key'][r.NAME]['policy'])
        self.assertEqual([j['Action'] for j in key['Statement']],['kms:*','kms:GenerateDataKey*','kms:DescribeKey'])
        trail=rows['aws_cloudtrail'][r.TRAIL_NAME]
        self.assertFalse(trail['enable_logging']);self.assertFalse(trail['is_multi_region_trail'])
        self.assertTrue(trail['enable_log_file_validation'])
        after=r.known_fields({'account':ACCOUNT,'bucket':BUCKET},LOG)
        filters=after['aws_cloudtrail.'+r.TRAIL_NAME]['advanced_event_selector'][0]['field_selector']
        self.assertEqual(filters[-1]['starts_with'],['arn:aws:s3:::'+BUCKET+'/','arn:aws:s3:::'+LOG+'/'])
        self.assertNotIn(r.names(BUCKET),json.dumps(filters))
        self.assertEqual(rows['aws_s3_bucket_lifecycle_configuration'][r.NAME]['rule'][0]['expiration']['days'],30)
        self.assertFalse(rows['aws_s3_bucket_server_side_encryption_configuration'][r.NAME]['rule']['bucket_key_enabled'])

    def test_exact_90_resource_plan_and_policy_gates(self):
        plan,ctx=new_plan()
        self.assertEqual(r.verify_plan(plan,ctx,LOG),[])
        for addr,k,value in [('aws_cloudtrail.'+r.TRAIL_NAME,'enable_logging',True),
                ('aws_cloudtrail.'+r.TRAIL_NAME,'include_global_service_events',True),
                ('aws_cloudtrail.'+r.TRAIL_NAME,'event_selector',[{'include_management_events':True}]),
                ('aws_s3_bucket.'+r.NAME,'force_destroy',True),
                ('aws_s3_bucket_public_access_block.'+r.NAME,'block_public_acls',False),
                ('aws_kms_key.'+r.NAME,'policy','{}')]:
            bad=deepcopy(plan);r.w.managed(bad)[addr]['after'][k]=value
            with self.assertRaises(ValueError):r.verify_plan(bad,ctx,LOG)
        bad=deepcopy(plan);r.w.managed(bad)[r.eb.ep.RULE_ADDRESS]['actions']=['update']
        with self.assertRaises(ValueError):r.verify_plan(bad,ctx,LOG)
        bad=deepcopy(plan);bad['variables'][r.VAR]['value']='unrelated-bucket'
        with self.assertRaises(ValueError):r.verify_plan(bad,ctx,LOG)

    def test_reject_selector_expansion_and_future_key_unknown(self):
        plan,ctx=new_plan();addr='aws_cloudtrail.'+r.TRAIL_NAME
        for field,value in [('starts_with',['arn:aws:s3:::']),('not_equals',['ReadOnly'])]:
            bad=deepcopy(plan);row=r.w.managed(bad)[addr]['after']['advanced_event_selector'][0]['field_selector'][-1];row[field]=value
            with self.assertRaises(ValueError):r.verify_plan(bad,ctx,LOG)
        bad=deepcopy(plan);r.w.managed(bad)[addr]['after_unknown']['kms_key_id']=False
        with self.assertRaises(ValueError):r.verify_plan(bad,ctx,LOG)

    def test_verify_final_eventbridge_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);rec,j,ctx,plan,attempt,stamp=recovered_fixture(root)
            recovered=r.eb.recovery_archive(rec,root,ctx,plan,attempt,stamp)
            ctx.update(recovery=rec,archives=(*ctx['archives'],(plan[0],plan[1]),(attempt[0],attempt[1]),(rec,recovered[1])),
                state=recovered[3],canonical=recovered[4],head=recovered[5],raw=plan[4])
            show,_,_=noops()
            folder=root/r.FINAL_NAME;folder.mkdir();(root/r.eb.MARKER).write_text(folder.name+'\n')
            for label in r.FINAL_LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            for label in ('version','workspace','identity','state-head-before','state-head-after'):
                (folder/(label+'.stdout')).write_bytes((rec/(label+'.stdout')).read_bytes())
            write(folder,'validate.stdout',{'valid':True,'error_count':0,'warning_count':0})
            write(folder,'canonical-enabled.stdout',ctx['canonical']);write(folder,'show.stdout',show)
            for suffix in ('before','after'):write(folder,'state-'+suffix+'.stdout',ctx['state'])
            write(folder,'approved-workload.tfvars.json',ctx['inputs'])
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'eventbridge-enabled-noop.tfplan').write_bytes(b'synthetic plan')
            final={'source_commit':r.FINAL_COMMIT,'scope':r.eb.SCOPE,'owner_approved':True,
                'source_candidate_sha256':r.p.digest(ctx['raw']),'recovery_evidence':rec.name,
                'recovery_manifest_sha256':r.p.digest((rec/'checksums.txt').read_bytes()),
                'archives':{f.name:r.p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']},
                'managed_noops':80,'aws_reads':3,'state_pulls':2,'reviewed_metadata_drift':[],
                'approved_at_utc':(stamp+timedelta(seconds=1)).isoformat(),'observed_at_utc':(stamp+timedelta(seconds=2)).isoformat(),
                **{k:True for k in ('source_reconciled','archived_live_activation_verified','final_noop','state_unchanged_verified')},
                **{k:False for k in ('apply_attempted','aws_mutations','event_published','formal_acceptance')}}
            write(folder,'results.json',final);manifest(folder)
            now=stamp+timedelta(seconds=3)
            self.assertEqual(r.completed_eventbridge(folder,root,ctx,now)[2],final)
            for k,value in [('final_noop',False),('aws_reads',4),('managed_noops',79),('event_published',True)]:
                write(folder,'results.json',{**final,k:value});manifest(folder)
                with self.assertRaises(ValueError):r.completed_eventbridge(folder,root,ctx,now)

    def test_plan_only_cost_scope(self):
        end=r.a.a.utc(r.SCOPE['review_deadline_utc'])
        r.time_gate(end-timedelta(minutes=11),start=True)
        with self.assertRaises(ValueError):r.time_gate(end-timedelta(minutes=9),start=True)
        self.assertEqual((r.SCOPE['creates'],r.SCOPE['existing_noops'],r.SCOPE['direct_reads']),(10,80,9))
        self.assertTrue(all(r.SCOPE[k] is False for k in ('apply','enable_logging','data_event_test','deploy_application','project2')))
