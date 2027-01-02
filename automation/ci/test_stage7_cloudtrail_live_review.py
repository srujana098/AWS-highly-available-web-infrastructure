import runpy
"""Exact CloudTrail source, disabled live configuration and final no-op gates."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_cloudtrail_apply import applied_fixture,live_fixture
from test_stage7_cloudtrail_plan import BUCKET,LOG,ACCOUNT
from test_stage7_monitoring_apply import write,manifest,HEAD,KEY,OWNER

spec=importlib.util.spec_from_file_location('cloudtrail_live',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-live-review.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def context_fixture():
    before,after,show,ctx,canonical,kid,key,trail=applied_fixture()
    ctx.update(base_inputs=ctx['inputs'],inputs={**ctx['inputs'],r.cp.VAR:BUCKET},canonical=canonical,
        state=after,cloudtrail_kid=kid,cloudtrail_keyarn=key,trailarn=trail,log=LOG)
    return before,after,show,ctx,canonical

def live_rows(ctx):
    trail,status,selectors,_,_,_,_=live_fixture()
    expected=r.cp.known_fields(ctx,LOG);tags=[{'Key':k,'Value':v} for k,v in r.cp.TAGS.items()]
    return {'trail':trail,'trail-status':status,'trail-selectors':selectors,
        'trail-tags':{'ResourceTagList':[{'ResourceId':ctx['trailarn'],'TagsList':tags}]},
        'sink-head':{'BucketRegion':'us-east-1'},
        'sink-public':{'PublicAccessBlockConfiguration':{k:True for k in ('BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets')}},
        'sink-policy-status':{'PolicyStatus':{'IsPublic':False}},
        'sink-policy':{'Policy':expected['aws_s3_bucket_policy.'+r.cp.NAME]['policy']},
        'sink-encryption':{'ServerSideEncryptionConfiguration':{'Rules':[{'ApplyServerSideEncryptionByDefault':
            {'SSEAlgorithm':'aws:kms','KMSMasterKeyID':ctx['cloudtrail_keyarn']},'BucketKeyEnabled':False}]}},
        'sink-versioning':{'Status':'Enabled'},'sink-ownership':{'OwnershipControls':{'Rules':[{'ObjectOwnership':'BucketOwnerEnforced'}]}},
        'sink-lifecycle':{'Rules':[{'ID':'project1-audit-retention','Status':'Enabled','Filter':{},
            'Expiration':{'Days':30},'NoncurrentVersionExpiration':{'NoncurrentDays':30},
            'AbortIncompleteMultipartUpload':{'DaysAfterInitiation':7}}]},
        'sink-tags':{'TagSet':tags},'sink-logging':{},
        'key':{'KeyMetadata':{'KeyId':ctx['cloudtrail_kid'],'Arn':ctx['cloudtrail_keyarn'],'AWSAccountId':ctx['account'],
            'KeyManager':'CUSTOMER','Enabled':True,'KeyState':'Enabled','KeyUsage':'ENCRYPT_DECRYPT','Origin':'AWS_KMS',
            'KeySpec':'SYMMETRIC_DEFAULT','Description':expected['aws_kms_key.'+r.cp.NAME]['description'],'MultiRegion':False}},
        'key-rotation':{'KeyId':ctx['cloudtrail_keyarn'],'KeyRotationEnabled':True},
        'key-policy':{'Policy':expected['aws_kms_key.'+r.cp.NAME]['policy']},
        'key-tags':{'Tags':[{'TagKey':k,'TagValue':v} for k,v in r.cp.TAGS.items()],'Truncated':False}}

class CloudTrailLiveTests(unittest.TestCase):
    def test_exact_tracked_source(self):
        root=Path(__file__).resolve().parents[2]
        raw=(json.dumps(r.cp.candidate(),indent=2)+'\n').encode()
        self.assertEqual((root/r.REL).read_bytes(),runpy.run_path(str(Path(__file__).resolve().parents[1]/"verify/stage7-audit-notification-plan.py"))["candidate_source"](runpy.run_path(str(Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-cloudwatch-plan.py"))["candidate_source"](runpy.run_path(str(Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-multiregion-corrected-plan.py"))["candidate_source"](raw.replace(b'"enable_logging": false',b'"enable_logging": true')))))

    def test_exact_live_controls(self):
        *_,ctx,_=context_fixture();rows=live_rows(ctx)
        r.verify_trail(ctx,rows);r.verify_sink(ctx,rows);r.verify_key(ctx,rows)
        for label,key,val in [('sink-policy-status','PolicyStatus',{'IsPublic':True}),
                              ('sink-versioning','Status','Suspended'),('sink-logging','LoggingEnabled',{'TargetBucket':'other'}),
                              ('sink-ownership','OwnershipControls',{'Rules':[{'ObjectOwnership':'ObjectWriter'}]})]:
            bad=deepcopy(rows);bad[label][key]=val
            with self.assertRaises(ValueError):r.verify_sink(ctx,bad)
        bad=deepcopy(rows);bad['sink-lifecycle']['Rules'][0]['Expiration']['Days']=31
        with self.assertRaises(ValueError):r.verify_sink(ctx,bad)
        bad=deepcopy(rows);bad['key-rotation']['KeyRotationEnabled']=False
        with self.assertRaises(ValueError):r.verify_key(ctx,bad)
        bad=deepcopy(rows);bad['trail-status']['IsLogging']=True
        with self.assertRaises(ValueError):r.verify_trail(ctx,bad)

    def test_exact_90_noop(self):
        _,_,show,ctx,canonical=context_fixture()
        values=r.ca.canonical_values(canonical)
        for row in show['resource_changes']:
            if row['address'] in r.cp.NEW:
                val=values[row['address']]
                row['change']={'actions':['no-op'],'before':deepcopy(val),'after':deepcopy(val),'after_unknown':{}}
        self.assertEqual(r.verify_noop(show,ctx),[])
        bad=deepcopy(show);r.w.managed(bad)['aws_cloudtrail.'+r.cp.TRAIL_NAME]['after']['enable_logging']=True
        with self.assertRaises(ValueError):r.verify_noop(bad,ctx)
        bad=deepcopy(show);r.w.managed(bad)['aws_s3_bucket.'+r.cp.NAME]['actions']=['update']
        with self.assertRaises(ValueError):r.verify_noop(bad,ctx)
        bad=deepcopy(show);bad['variables'][r.cp.VAR]['value']='unrelated'
        with self.assertRaises(ValueError):r.verify_noop(bad,ctx)

    def test_completed_apply_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);before,after,show,ctx,canonical,kid,key,arn=applied_fixture()
            ctx.update(state=before,head=HEAD,key=KEY,owner={**OWNER,'Account':ACCOUNT})
            planfolder=root/r.ca.PLAN_NAME;planfolder.mkdir()
            approved=r.a.a.utc(r.ca.DEADLINE)-timedelta(minutes=35)
            planned=approved-timedelta(minutes=10);observed=planned+timedelta(minutes=1);stamp=approved+timedelta(minutes=3)
            show['timestamp']=planned.isoformat();version={'terraform_version':'1.17.2','provider_selections':{r.cp.PROVIDER:'6.75.0'}}
            write(planfolder,'version.stdout',version);raw=(json.dumps(r.cp.candidate(),indent=2)+'\n').encode()
            saved=planfolder/'cloudtrail.tfplan';saved.write_bytes(b'synthetic exact plan')
            import os
            os.utime(saved,(planned.timestamp(),planned.timestamp()))
            manifest(planfolder);pm=r.p.m.native.complete_manifest(planfolder)
            pj={'observed_at_utc':observed.isoformat()};plan=(planfolder,pm,pj,show,raw,{**ctx['inputs'],r.cp.VAR:BUCKET})
            folder=root/r.APPLY_NAME;folder.mkdir();(root/r.ca.MARKER).write_text(folder.name+'\n')
            for label in r.LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            (folder/'candidate-cloudtrail.tf.json').write_bytes(raw);(folder/'approved-cloudtrail.tfplan').write_bytes(saved.read_bytes())
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'workspace.stdout').write_text('default\n');(folder/'apply.stdout').write_text('Apply complete! Resources: 10 added, 0 changed, 0 destroyed.\n')
            head={**HEAD,'VersionId':'new-cloudtrail-protected-version'}
            trail,status,selectors,_,_,_,_=live_fixture()
            for name,obj in {'version.stdout':version,'canonical-before.stdout':ctx['canonical'],'show-approved.stdout':show,
                'identity.stdout':ctx['owner'],'state-head-before.stdout':HEAD,'state-before.stdout':before,
                'trails.stdout':{'trailList':[]},'state-bucket.stdout':{'BucketRegion':'us-east-1'},
                'access-log-bucket.stdout':{'BucketRegion':'us-east-1'},'sink-absence.stderr':{'Error':{'Code':'404','Message':'absent'}},
                'alias-absence.stderr':{'Error':{'Code':'NotFoundException','Message':'absent'}},
                'state-after.stdout':after,'canonical-after.stdout':canonical,'state-head-after.stdout':head,'state-old-version.stdout':HEAD,
                'trail.stdout':trail,'trail-status.stdout':status,'trail-selectors.stdout':selectors,'approved-workload.tfvars.json':plan[5]}.items():
                write(folder,name,obj)
            j={'source_commit':r.APPLY_COMMIT,'scope':r.ca.SCOPE,'owner_approved':True,'plan_evidence':planfolder.name,
                'plan_manifest_sha256':r.p.digest((planfolder/'checksums.txt').read_bytes()),'plan_sha256':pm['cloudtrail.tfplan'],
                'candidate_sha256':r.p.digest(raw),'approved_at_utc':approved.isoformat(),'observed_at_utc':stamp.isoformat(),
                'aws_reads':12,'state_pulls':2,'managed':90,'existing_noops':80,'create_count':10,
                **{k:True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','trail_disabled_verified')},
                **{k:False for k in ('source_reconciled','final_noop','logging_enabled','formal_acceptance','data_event_test')}}
            write(folder,'results.json',j);manifest(folder)
            self.assertEqual(r.applied_archive(folder,root,ctx,plan,LOG,stamp)[2],j)
            for label,val in [('apply_succeeded',False),('state_verified',False),('logging_enabled',True),('managed',89)]:
                write(folder,'results.json',{**j,label:val});manifest(folder)
                with self.assertRaises(ValueError):r.applied_archive(folder,root,ctx,plan,LOG,stamp)

    def test_review_scope_and_expiry(self):
        end=r.a.a.utc(r.DEADLINE)
        r.time_gate(end-timedelta(minutes=11),start=True)
        with self.assertRaises(ValueError):r.time_gate(end-timedelta(minutes=9),start=True)
        self.assertEqual((r.MAX_READS,r.SCOPE['state_pulls'],r.SCOPE['managed_noops']),(21,2,90))
        self.assertTrue(all(r.SCOPE[k] is False for k in ('apply','logging_enabled','data_event_test','deploy_application','project2')))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);r.no_attempt(root);(root/r.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):r.no_attempt(root)
