"""Offline exact CloudTrail source reconciliation; separately authorize live/no-op review."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudtrail_apply',Path(__file__).with_name('stage7-cloudtrail-apply.py'))
ca=importlib.util.module_from_spec(spec);spec.loader.exec_module(ca)
cp,eb,a,g,p,l,d,v,w,require=ca.cp,ca.eb,ca.a,ca.g,ca.p,ca.l,ca.d,ca.v,ca.w,ca.require
APPLY_NAME='stage7-cloudtrail-apply-ss9cgslp'
APPLY_COMMIT='4ea23c36c999a327ad3efc22aaa713a2acf3a44d'
REL='automation/terraform/workload/'+cp.FILE
APPROVAL='VERIFY-PROJECT1-CLOUDTRAIL-LIVE'
MARKER='stage7-cloudtrail-live-review-attempt.txt'
MAX_READS=21
DEADLINE=ca.DEADLINE
SCOPE={'scope':'one-project1-disabled-cloudtrail-full-live-and-noop-review','limit_inr':4000,'gross_proxy_inr':3850,
    'shared_reserve_inr':150,'review_deadline_utc':DEADLINE,'max_direct_reads':MAX_READS,'state_pulls':2,
    'managed_noops':90,'parallelism':4,'apply':False,'logging_enabled':False,'data_event_test':False,
    'deploy_application':False,'project2':False}
LABELS=('version','workspace','canonical-before','show-approved','identity','state-head-before','state-before',
    'trails','state-bucket','access-log-bucket','sink-absence','alias-absence',
    'apply','state-after','canonical-after','state-head-after','state-old-version','trail','trail-status','trail-selectors')

def time_gate(now,*,start=False):
    require(now<=a.a.utc(DEADLINE),'Read-only review window expired; obtain renewed approval')
    if start:require((a.a.utc(DEADLINE)-now).total_seconds()>=600,'Less than ten minutes remain; no final plan')

def applied_archive(folder,root,ctx,plan,log,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-cloudtrail-apply-')
    require(folder.name==APPLY_NAME,'Exact reported successful CloudTrail apply required')
    mf=p.m.native.complete_manifest(folder)
    require(set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','candidate-cloudtrail.tf.json','approved-cloudtrail.tfplan','results.json'}
        |{label+s for label in LABELS for s in ('.stdout','.stderr')},'Exact completed CloudTrail apply inventory differs')
    original,pm,pj,show,raw,inputs=plan
    j=json.loads((folder/'results.json').read_text());marker=root/ca.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==APPLY_COMMIT and j.get('scope')==ca.SCOPE and j.get('owner_approved') is True
        and j.get('plan_evidence')==original.name and j.get('plan_manifest_sha256')==p.digest((original/'checksums.txt').read_bytes())
        and j.get('plan_sha256')==pm['cloudtrail.tfplan']==mf['approved-cloudtrail.tfplan']
        and j.get('candidate_sha256')==p.digest(raw)==mf['candidate-cloudtrail.tf.json']
        and (folder/'candidate-cloudtrail.tf.json').read_bytes()==raw
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and (j.get('aws_reads'),j.get('state_pulls'),j.get('managed'),j.get('existing_noops'),j.get('create_count'))==(12,2,90,80,10)
        and all(j.get(k) is True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','trail_disabled_verified'))
        and all(j.get(k) is False for k in ('source_reconciled','final_noop','logging_enabled','formal_acceptance','data_event_test'))
        and b'Apply complete! Resources: 10 added, 0 changed, 0 destroyed.' in (folder/'apply.stdout').read_bytes(),
        'Completed exact CloudTrail apply journal differs')
    approved=a.a.utc(j['approved_at_utc']);stamp=a.a.utc(j['observed_at_utc'])
    require(a.a.utc(pj['observed_at_utc'])<=approved<=stamp<=now,'CloudTrail apply chronology differs')
    ca.cost_gate(approved,approved,start=True);ca.cost_gate(approved,stamp)
    ca.freshness(original,pj,show,approved,start=True)
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(original,'version')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(cp.PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and read('canonical-before')==ctx['canonical'] and read('show-approved')==show,
        'Archived tools, saved plan or baseline differs')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Archived operator differs')
    p.verify_head(ctx['head'],read('state-head-before'),ctx['key'])
    before=read('state-before');p.verify_state_same(ctx['state'],before)
    trails=read('trails');require(trails.get('trailList')==[] and not trails.get('NextToken'),'Archived trail absence differs')
    for label in ('state-bucket','access-log-bucket'):
        data=(folder/(label+'.stdout')).read_bytes().strip()
        ca.bucket_region(json.loads(data) if data else {})
    for label,codes,op in (('sink-absence',('404','NotFound','NoSuchBucket'),'HeadBucket'),('alias-absence',('NotFoundException',),'DescribeKey')):
        result=subprocess.CompletedProcess([],1,(folder/(label+'.stdout')).read_bytes(),(folder/(label+'.stderr')).read_bytes())
        require(eb.ep.m.missing(result,codes,op),'Archived candidate absence differs')
    after=read('state-after');canonical=read('canonical-after')
    kid,keyarn,trailarn=ca.verify_post(before,after,show,ctx,canonical,log)
    head=read('state-head-after');p.verify_head(head,head,ctx['key'])
    require(head['VersionId']!=ctx['head']['VersionId'],'New protected state version missing')
    p.verify_head(ctx['head'],read('state-old-version'),ctx['key'])
    ca.verify_live_trail(read('trail'),read('trail-status'),read('trail-selectors'),ctx,log,keyarn,trailarn)
    return folder,mf,j,after,canonical,head,kid,keyarn,trailarn

def context(args,root,repo,now,*,activation_reconciled=False):
    require(len(args)==19,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY DELIVERY ENABLE_PLAN ENABLE_APPLY RECOVERY EVENTBRIDGE_FINAL CLOUDTRAIL_PLAN CLOUDTRAIL_APPLY')
    raw=(json.dumps(cp.candidate(),indent=2)+'\n').encode()
    # Historical hashes always describe the disabled candidate. Only the final
    # activation reconciliation entry point accepts the exact one-flag enabled source.
    tracked=raw
    if activation_reconciled:
        require(raw.count(b'"enable_logging": false')==1,'Exact historical disabled source required')
        tracked=raw.replace(b'"enable_logging": false',b'"enable_logging": true')
    ctx=eb.context(args[:-3],root,repo,now,cloudtrail_source=tracked)
    final,fm,_=cp.completed_eventbridge(Path(args[-3]),root,ctx,now)
    history,hm,log=cp.historical_scope(ctx,root);archives=(*ctx['archives'],(final,fm),(history,hm))
    plan=ca.completed_plan(Path(args[-2]),root,ctx,final,archives,log,now,check_age=False)
    applied=applied_archive(Path(args[-1]),root,ctx,plan,log,now)
    folder,mf,j,state,canonical,head,kid,keyarn,trailarn=applied
    archives=(*archives,(plan[0],plan[1]),(folder,mf))
    require(raw==plan[4] and tracked==(repo/REL).read_bytes() and j['candidate_sha256']==p.digest(raw)
        and all(p.m.native.complete_manifest(f)==m for f,m in archives),'Exact CloudTrail source reconciliation failed')
    return {**ctx,'archives':archives,'applied':folder,'apply_manifest':mf,'base_inputs':ctx['inputs'],
        'inputs':plan[5],'state':state,'canonical':canonical,'head':head,'cloudtrail_raw':raw,'log':log,
        'cloudtrail_kid':kid,'cloudtrail_keyarn':keyarn,'trailarn':trailarn,
        'hashes':{**ctx['hashes'],cp.FILE:p.digest(raw)}}

def exact_tags(rows,key='Key',value='Value'):
    require(isinstance(rows,list) and len(rows)==len(cp.TAGS) and {r[key]:r[value] for r in rows}==cp.TAGS,'Exact project tags differ')

def verify_sink(ctx,rows):
    expected=cp.known_fields(ctx,ctx['log'])
    ca.bucket_region(rows['sink-head'])
    require(rows['sink-public']['PublicAccessBlockConfiguration']=={k:True for k in
        ('BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets')},'Bucket public access block differs')
    require(rows['sink-policy-status']['PolicyStatus']['IsPublic'] is False,'Delivery bucket policy is public')
    v.verify_policy(rows['sink-policy']['Policy'],expected['aws_s3_bucket_policy.'+cp.NAME]['policy'])
    encryption=rows['sink-encryption']['ServerSideEncryptionConfiguration']['Rules']
    require(isinstance(encryption,list) and len(encryption)==1
        and encryption[0]['ApplyServerSideEncryptionByDefault']=={'SSEAlgorithm':'aws:kms','KMSMasterKeyID':ctx['cloudtrail_keyarn']}
        and encryption[0].get('BucketKeyEnabled',False) is False,'Delivery bucket encryption differs')
    require(rows['sink-versioning'].get('Status')=='Enabled','Bucket versioning not enabled')
    require(rows['sink-ownership']['OwnershipControls']['Rules']==[{'ObjectOwnership':'BucketOwnerEnforced'}],'Bucket ownership controls differ')
    rules=rows['sink-lifecycle']['Rules']
    require(isinstance(rules,list) and len(rules)==1,'Unexpected delivery bucket lifecycle count')
    rule=rules[0]
    require(rule.get('ID')=='project1-audit-retention' and rule.get('Status')=='Enabled'
        and rule.get('Expiration',{}).get('Days')==cp.RETENTION
        and set(rule['Expiration'])<={'Days','ExpiredObjectDeleteMarker'} and not rule['Expiration'].get('ExpiredObjectDeleteMarker')
        and rule.get('NoncurrentVersionExpiration')=={'NoncurrentDays':cp.RETENTION}
        and rule.get('AbortIncompleteMultipartUpload')=={'DaysAfterInitiation':7}
        and rule.get('Filter') in ({},{'Prefix':''}) and not rule.get('Prefix')
        and not rule.get('Transitions') and not rule.get('NoncurrentVersionTransitions'),
        'Exact bucket retention or filter differs')
    exact_tags(rows['sink-tags']['TagSet'])
    require(not rows['sink-logging'].get('LoggingEnabled'),'Unexpected server-access logging destination')

def verify_key(ctx,rows):
    expected=cp.known_fields(ctx,ctx['log'])['aws_kms_key.'+cp.NAME]
    meta=rows['key']['KeyMetadata']
    require(meta['KeyId']==ctx['cloudtrail_kid'] and meta['Arn']==ctx['cloudtrail_keyarn']
        and meta['AWSAccountId']==ctx['account'] and meta['KeyManager']=='CUSTOMER' and meta['Enabled'] is True
        and meta['KeyState']=='Enabled' and meta['KeyUsage']=='ENCRYPT_DECRYPT' and meta['Origin']=='AWS_KMS'
        and meta.get('KeySpec',meta.get('CustomerMasterKeySpec'))=='SYMMETRIC_DEFAULT'
        and meta.get('Description')==expected['description'] and not meta.get('MultiRegion') and not meta.get('DeletionDate'),
        'Live dedicated KMS key and alias differs')
    rotation=rows['key-rotation']
    require(rotation.get('KeyId') in (ctx['cloudtrail_kid'],ctx['cloudtrail_keyarn'])
        and rotation.get('KeyRotationEnabled') is True and not rotation.get('OnDemandRotationStartDate'),'Live KMS rotation differs')
    v.verify_policy(rows['key-policy']['Policy'],expected['policy'])
    tags=rows['key-tags'];require(not tags.get('Truncated') and not tags.get('NextMarker'),'Incomplete key tags')
    exact_tags(tags['Tags'],'TagKey','TagValue')

def verify_trail(ctx,rows):
    ca.verify_live_trail(rows['trail'],rows['trail-status'],rows['trail-selectors'],ctx,ctx['log'],ctx['cloudtrail_keyarn'],ctx['trailarn'])
    tags=rows['trail-tags'];require(not tags.get('NextToken') and len(tags['ResourceTagList'])==1
        and tags['ResourceTagList'][0]['ResourceId']==ctx['trailarn'],'Exact trail tags not returned')
    exact_tags(tags['ResourceTagList'][0]['TagsList'])

def verify_noop(show,ctx):
    actual=ca.canonical_values(ctx['canonical']);changes=w.managed(show)
    require(show.get('complete') is True and show.get('errored') is False and not show.get('deferred_changes')
        and not show.get('action_invocations') and set(actual)==set(changes) and len(actual)==90
        and len({r['address'] for r in show['resource_changes']})==len(show['resource_changes'])
        and not any(r.get('previous_address') or r.get('deposed') for r in show['resource_changes'])
        and show['variables']=={k:{'value':val} for k,val in ctx['inputs'].items()},'Exact 90-resource no-op scope differs')
    for addr in cp.NEW:
        row=changes[addr]
        require(row['actions']==['no-op'] and row['before']==row['after']==actual[addr]
            and not row.get('replace_paths') and not row.get('importing') and not cp.unknown(row.get('after_unknown')),
            'CloudTrail resource changed: '+addr)
    require(not any(r['address'] in cp.NEW for r in show.get('resource_drift',[])),'Unexpected CloudTrail refresh drift')
    previous=deepcopy(show);previous['resource_changes']=[r for r in show['resource_changes'] if r['address'] not in cp.NEW]
    del previous['variables'][cp.VAR]
    base=deepcopy(ctx['canonical']);root=base['values']['root_module']
    root['resources']=[r for r in root['resources'] if r['address'] not in cp.NEW]
    return l.verify_noop(previous,base,ctx['base_inputs'],ctx['sub'],ctx['subscription_attributes'])

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-live-review-*')),
        'Prior or uncertain live review attempt; preserve private evidence')

def main():
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    ctx=context(sys.argv[1:],root,repo,now())
    env={k:x for k,x in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        result=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(result.returncode==0,'Git source check failed');return result.stdout.decode().strip()
    commit=git('rev-parse','HEAD')
    def guard():
        rel=tf.relative_to(repo).as_posix();backend=tf/'.terraform/terraform.tfstate'
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and git('rev-parse','HEAD')==commit and git('diff','--name-status',APPLY_COMMIT,'HEAD','--','automation/terraform')=='A\t'+REL
            and (tf/cp.FILE).read_bytes()==ctx['cloudtrail_raw'],'Only exact CloudTrail source addition permitted')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default')
            and all(p.m.native.complete_manifest(f)==m for f,m in ctx['archives']),'Source/provider/backend or evidence differs')
    guard();print('STAGE 7 CLOUDTRAIL SOURCE RECONCILIATION PASS: exact applied candidate matches Git; 90 managed.',flush=True)
    time_gate(now(),start=True);no_attempt(root);require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Read ONLY: 21 scoped metadata reads, two state pulls, pinned Terraform normal plan with refresh and temporary lock.')
    print('Exact disabled trail, scoped selectors, separate encrypted bucket policies/controls and KMS metadata; 90 no-ops expected.')
    print('Same INR 4000 estimate: 3850 + shared reserve 150; expires',DEADLINE,'UTC; not a hard cap.')
    print('No apply, enable logging, event test, deployment or Project 2.')
    require(input('Type '+APPROVAL+' to approve read-only review: ').strip()==APPROVAL,'Owner declined review')
    time_gate(now(),start=True);guard();no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-live-review-',dir=root));print('Private CloudTrail live review evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    vf=out/'approved-workload.tfvars.json';vf.write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    saved=out/'cloudtrail-disabled-noop.tfplan';reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':now().isoformat(),
        'apply_evidence':ctx['applied'].name,'apply_manifest_sha256':p.digest((ctx['applied']/'checksums.txt').read_bytes()),
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']},
        'source_candidate_sha256':p.digest(ctx['cloudtrail_raw']),'source_reconciled':True,
        'live_configuration_verified':False,'final_noop':False,'state_unchanged_verified':False,
        'apply_attempted':False,'aws_mutations':False,'logging_enabled':False,'data_event_test':False,'formal_acceptance':False}
    def call(label,args,timeout=120):
        time_gate(now());res=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(res.stdout);(out/(label+'.stderr')).write_bytes(res.stderr)
        require(res.returncode==0,label+' failed or changes detected; no apply; preserve evidence')
        return res.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {
            ('sts','get-caller-identity'),('s3api','head-object'),('s3api','head-bucket'),
            ('cloudtrail','get-trail'),('cloudtrail','get-trail-status'),('cloudtrail','get-event-selectors'),('cloudtrail','list-tags'),
            ('s3api','get-public-access-block'),('s3api','get-bucket-policy-status'),('s3api','get-bucket-policy'),
            ('s3api','get-bucket-encryption'),('s3api','get-bucket-versioning'),('s3api','get-bucket-ownership-controls'),
            ('s3api','get-bucket-lifecycle-configuration'),('s3api','get-bucket-tagging'),('s3api','get-bucket-logging'),
            ('kms','describe-key'),('kms','get-key-rotation-status'),('kms','get-key-policy'),('kms','list-resource-tags')},
            'Unexpected scoped read')
        result=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60)
        return json.loads(result) if result.strip() else {}
    def head(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',ctx['account'])
    planargs=['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-parallelism=4',
        '-var-file='+str(vf),'-out='+str(saved)]
    def terraform(label,args,timeout=120):
        nonlocal pulls
        require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
            ['show','-json',str(ctx['applied']/'state-after.stdout')],['show','-json',str(saved)],planargs),'Unexpected Terraform operation')
        if args==['state','pull']:pulls+=1;require(pulls<=2,'Excess state pulls')
        return call(label,['terraform','-chdir='+str(tf),*args],timeout)
    try:
        version=json.loads(terraform('version',['version','-json']));old=v.read_json(ctx['applied'],'version')
        require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
            and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
        valid=json.loads(terraform('validate',['validate','-json']))
        require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Pinned source validation differs')
        require(json.loads(terraform('canonical-after',['show','-json',str(ctx['applied']/'state-after.stdout')]))==ctx['canonical'],'Archived applied state redecode differs')
        guard();time_gate(now(),start=True)
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
        p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
        before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
        arn=ctx['trailarn'];key=ctx['cloudtrail_keyarn'];dest=cp.names(ctx['bucket'])
        rows={}
        for label,op,args in (('trail','get-trail',('--name',arn)),('trail-status','get-trail-status',('--name',arn)),
                             ('trail-selectors','get-event-selectors',('--trail-name',arn)),('trail-tags','list-tags',('--resource-id-list',arn))):
            rows[label]=aws(label,'cloudtrail',op,*args)
        verify_trail(ctx,rows)
        for label,op in (('sink-head','head-bucket'),('sink-public','get-public-access-block'),('sink-policy-status','get-bucket-policy-status'),
                         ('sink-policy','get-bucket-policy'),('sink-encryption','get-bucket-encryption'),('sink-versioning','get-bucket-versioning'),
                         ('sink-ownership','get-bucket-ownership-controls'),('sink-lifecycle','get-bucket-lifecycle-configuration'),
                         ('sink-tags','get-bucket-tagging'),('sink-logging','get-bucket-logging')):
            rows[label]=aws(label,'s3api',op,'--bucket',dest,'--expected-bucket-owner',ctx['account'])
        verify_sink(ctx,rows)
        for label,op,args in (('key','describe-key',('--key-id',cp.ALIAS)),('key-rotation','get-key-rotation-status',('--key-id',key)),
                             ('key-policy','get-key-policy',('--key-id',key,'--policy-name','default')),('key-tags','list-resource-tags',('--key-id',key))):
            rows[label]=aws(label,'kms',op,*args)
        verify_key(ctx,rows);report['live_configuration_verified']=True
        guard();time_gate(now(),start=True)
        terraform('plan',planargs,420)
        decoded=json.loads(terraform('show',['show','-json',str(saved)]))
        report['reviewed_metadata_drift']=verify_noop(decoded,ctx)
        p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
        p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
        guard();time_gate(now());require(reads==MAX_READS and pulls==2,'Unexpected direct read/pull count')
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=90)
        print('STAGE 7 CLOUDTRAIL LIVE REVIEW PASS: exact disabled two-bucket trail, encrypted bucket and key, 90 managed no-ops; protected state unchanged.')
        print('Logging activation, bounded real delivery, remaining Stage 7 controls and formal acceptance pending.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
