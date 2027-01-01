"""Exact saved CloudTrail plan, scope, and disabled live post-state tests."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

from test_stage7_cloudtrail_plan import new_plan,noops,ACCOUNT,BUCKET,LOG
from test_stage7_eventbridge_enable_recovery import legacy_fixture
from test_stage7_monitoring_apply import write,manifest,HEAD,OWNER,KEY

spec=importlib.util.spec_from_file_location('cloudtrail_apply',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-apply.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def applied_fixture():
    show,ctx=new_plan()
    _,before,_,_,can=legacy_fixture()
    ctx.update(canonical=can,key=KEY)
    after=deepcopy(before);after['serial']+=1;post=deepcopy(can)
    kid='cccccccc-cccc-cccc-cccc-cccccccccccc';keyarn=f'arn:aws:kms:us-east-1:{ACCOUNT}:key/{kid}'
    trailarn=f'arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/{r.cp.TRAIL}'
    key=r.cp.NAME
    subs={'${aws_kms_key.'+key+'.arn}':keyarn,'${aws_kms_key.'+key+'.key_id}':kid}
    def fill(fields):
        result={}
        for k,val in fields.items():
            if k in ('lifecycle','depends_on'):continue
            if isinstance(val,str):result[k]=subs.get(val,val)
            elif isinstance(val,dict):result[k]=[fill(val)] if k!='tags' else val
            elif isinstance(val,list):result[k]=[fill(x) if isinstance(x,dict) else x for x in val]
            else:result[k]=val
        return result
    for addr,fields in r.cp.known_fields(ctx,LOG).items():
        values=fill(fields);typ,name=addr.split('.',1)
        if 'tags' in fields:values['tags_all']=fields['tags']
        if typ=='aws_kms_key':values.update(key_id=kid,arn=keyarn)
        if typ=='aws_kms_alias':values['arn']=f'arn:aws:kms:us-east-1:{ACCOUNT}:{r.cp.ALIAS}'
        if typ=='aws_cloudtrail':values['arn']=trailarn
        if typ=='aws_s3_bucket':values['arn']='arn:aws:s3:::'+r.cp.names(BUCKET)
        after['resources'].append({'mode':'managed','type':typ,'name':name,'instances':[{'attributes':deepcopy(values)}]})
        post['values']['root_module']['resources'].append({'mode':'managed','address':addr,'values':values})
    return before,after,show,ctx,post,kid,keyarn,trailarn

def live_fixture():
    _,_,_,ctx,_,_,key,arn=applied_fixture()
    response={'Trail':{'Name':r.cp.TRAIL,'TrailARN':arn,'HomeRegion':'us-east-1','S3BucketName':r.cp.names(BUCKET),
        'KmsKeyId':key,'LogFileValidationEnabled':True,'IsMultiRegionTrail':False,'IncludeGlobalServiceEvents':False,
        'IsOrganizationTrail':False,'HasCustomEventSelectors':True,'HasInsightSelectors':False}}
    status={'IsLogging':False}
    selectors={'TrailARN':arn,'AdvancedEventSelectors':[r.p.m.scope.selector('arn:aws:s3:::'+BUCKET,'arn:aws:s3:::'+LOG)]}
    return response,status,selectors,ctx,LOG,key,arn

class CloudTrailApplyTests(unittest.TestCase):
    def test_exact_post_state_inventory(self):
        before,after,show,ctx,post,kid,key,arn=applied_fixture()
        self.assertEqual(r.verify_post(before,after,show,ctx,post,LOG),(kid,key,arn))
        for addr,k,val in [('aws_cloudtrail.'+r.cp.TRAIL_NAME,'enable_logging',True),
                ('aws_s3_bucket.'+r.cp.NAME,'force_destroy',True),('aws_kms_key.'+r.cp.NAME,'policy','{}'),
                ('aws_cloudtrail.'+r.cp.TRAIL_NAME,'kms_key_id','other')]:
            bad=deepcopy(post);r.canonical_values(bad)[addr][k]=val
            with self.assertRaises(ValueError):r.verify_post(before,after,show,ctx,bad,LOG)
        bad=deepcopy(after);r.w.state_rows(bad)[r.eb.ep.RULE_ADDRESS]['arn']='other'
        with self.assertRaises(ValueError):r.verify_post(before,bad,show,ctx,post,LOG)

    def test_live_disabled_exact_selector(self):
        res,status,selectors,ctx,log,key,arn=live_fixture()
        r.verify_live_trail(res,status,selectors,ctx,log,key,arn)
        with self.assertRaises(ValueError):r.verify_live_trail(res,{'IsLogging':True},selectors,ctx,log,key,arn)
        for k,val in [('IsMultiRegionTrail',True),('KmsKeyId','other'),('S3BucketName','unrelated'),('HasInsightSelectors',True)]:
            bad=deepcopy(res);bad['Trail'][k]=val
            with self.assertRaises(ValueError):r.verify_live_trail(bad,status,selectors,ctx,log,key,arn)
        bad=deepcopy(selectors);bad['AdvancedEventSelectors'][0]['FieldSelectors'][-1]['StartsWith'].append('arn:aws:s3:::unrelated/')
        with self.assertRaises(ValueError):r.verify_live_trail(res,status,bad,ctx,log,key,arn)
        bad=deepcopy(selectors);bad['EventSelectors']=[{'IncludeManagementEvents':True}]
        with self.assertRaises(ValueError):r.verify_live_trail(res,status,bad,ctx,log,key,arn)

    def test_completed_exact_plan_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);show,ctx=new_plan();_,state,_,_,canonical=legacy_fixture()
            ctx.update(state=state,canonical=canonical,head=HEAD,key=KEY,owner=OWNER,hashes={},backend_raw=b'private-backend')
            # Fixture identity from the existing historical test is authoritative.
            ctx['account']=OWNER['Account']
            show,can,inputs=noops();ctx['canonical']=can
            source_plan,_=new_plan();show=source_plan
            ctx['account']=ACCOUNT
            ctx['owner']={**OWNER,'Account':ACCOUNT}
            folder=root/r.PLAN_NAME;folder.mkdir();(root/r.cp.MARKER).write_text(folder.name+'\n')
            final=root/r.cp.FINAL_NAME;final.mkdir()
            approved=r.a.a.utc(r.cp.SCOPE['review_deadline_utc'])-timedelta(minutes=25)
            planned=approved+timedelta(minutes=1);stamp=approved+timedelta(minutes=2)
            version={'terraform_version':'1.17.2','provider_selections':{r.cp.PROVIDER:'6.75.0'}}
            write(final,'version.stdout',version);write(final,'results.json',{'observed_at_utc':(approved-timedelta(seconds=1)).isoformat()});manifest(final)
            archives=((final,r.p.m.native.complete_manifest(final)),)
            for label in r.LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            raw=(json.dumps(r.cp.candidate(),indent=2)+'\n').encode()
            (folder/'candidate-cloudtrail.tf.json').write_bytes(raw)
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'workspace.stdout').write_text('default\n')
            saved=folder/'cloudtrail.tfplan';saved.write_bytes(b'synthetic cloudtrail plan')
            os.utime(saved,(planned.timestamp(),planned.timestamp()))
            show['timestamp']=planned.isoformat();write(folder,'show.stdout',show)
            for label,obj in {'version':version,'validate':{'valid':True,'error_count':0,'warning_count':0},
                'canonical-before':ctx['canonical'],'identity':ctx['owner'],'state-head-before':HEAD,'state-head-after':HEAD,
                'state-before':state,'state-after':state,'trails':{'trailList':[]},'trails-before-plan':{'trailList':[]},
                'state-bucket':{'BucketRegion':'us-east-1'},'access-log-bucket':{'BucketRegion':'us-east-1'}}.items():
                write(folder,label+'.stdout',obj)
            write(folder,'sink-absence.stderr',{'Error':{'Code':'404','Message':'not found'}})
            write(folder,'alias-absence.stderr',{'Error':{'Code':'NotFoundException','Message':'not found'}})
            write(folder,'approved-workload.tfvars.json',{**ctx['inputs'],r.cp.VAR:BUCKET})
            j={'source_commit':r.PLAN_COMMIT,'scope':r.cp.SCOPE,'owner_approved':True,
                'eventbridge_evidence':final.name,'eventbridge_manifest_sha256':r.p.digest((final/'checksums.txt').read_bytes()),
                'archives':{f.name:r.p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
                'tracked_source_hashes':ctx['hashes'],'backend_sha256':r.p.digest(ctx['backend_raw']),
                'candidate_sha256':r.p.digest(raw),'plan_sha256':r.p.digest(saved.read_bytes()),
                'aws_reads':9,'state_pulls':2,'plan_verified':True,'state_unchanged_verified':True,'apply_attempted':False,
                'aws_mutations':False,'logging_enabled':False,'formal_acceptance':False,'create_count':10,'existing_noops':80,
                'update_count':0,'delete_count':0,'replacement_count':0,'reviewed_metadata_drift':[],
                'approved_at_utc':approved.isoformat(),'observed_at_utc':stamp.isoformat()}
            write(folder,'results.json',j);manifest(folder)
            now=stamp+timedelta(minutes=1)
            self.assertEqual(r.completed_plan(folder,root,ctx,final,archives,LOG,now)[2],j)
            for k,val in [('plan_verified',False),('logging_enabled',True),('aws_reads',8),('create_count',11)]:
                write(folder,'results.json',{**j,k:val});manifest(folder)
                with self.assertRaises(ValueError):r.completed_plan(folder,root,ctx,final,archives,LOG,now)
            write(folder,'results.json',j);manifest(folder)
            with self.assertRaises(ValueError):r.completed_plan(folder,root,ctx,final,archives,LOG,now+timedelta(hours=1))

    def test_distinct_renewal_and_expiry(self):
        end=r.a.a.utc(r.DEADLINE);approved=end-timedelta(minutes=30)
        r.cost_gate(approved,approved,start=True)
        with self.assertRaises(ValueError):r.cost_gate(approved,end-timedelta(minutes=9),start=True)
        with self.assertRaises(ValueError):r.cost_gate(approved,end+timedelta(seconds=1))
        self.assertFalse(r.SCOPE['actual_headroom_verified'])
        self.assertFalse(r.SCOPE['logging_enabled']);self.assertFalse(r.SCOPE['new_plan']);self.assertFalse(r.SCOPE['project2'])
        self.assertEqual(r.MAX_READS,12)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);r.no_attempt(root);(root/r.MARKER).write_text('old')
            with self.assertRaises(ValueError):r.no_attempt(root)
