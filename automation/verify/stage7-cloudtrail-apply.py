"""Apply only the exact fresh verified 10-create CloudTrail plan, logging disabled."""
from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudtrail_plan',Path(__file__).with_name('stage7-cloudtrail-plan.py'))
cp=importlib.util.module_from_spec(spec);spec.loader.exec_module(cp)
eb,a,g,p,l,d,v,w,require=cp.eb,cp.a,cp.g,cp.p,cp.l,cp.d,cp.v,cp.w,cp.require
PLAN_NAME='stage7-cloudtrail-plan-bq0fnxut'
PLAN_COMMIT='82d74631c9f18d9319801d976fbc8ae78b530b22'
APPROVAL='APPLY-PROJECT1-CLOUDTRAIL-DISABLED'
MARKER='stage7-cloudtrail-apply-attempt.txt'
# Renewal is specifically approved at the interactive prompt. The old plan
# window is historical evidence, not a new authorization. The original saved
# plan timestamp, observation and mtime still impose the strict 60-min limit.
DEADLINE='2027-01-01T16:29:00+00:00'
MAX_READS=12
SCOPE={'scope':'one-exact-project1-cloudtrail-disabled-saved-plan-apply','plan_evidence':PLAN_NAME,
       'plan_source_commit':PLAN_COMMIT,'limit_inr':4000,'gross_proxy_inr':3850,'shared_reserve_inr':150,
       'actual_headroom_verified':False,'new_kms_key_monthly_usd':1,'review_deadline_utc':DEADLINE,
       'max_direct_reads':MAX_READS,'state_pulls':2,'creates':10,'existing_noops':80,
       'logging_enabled':False,'data_event_test':False,'new_plan':False,'deploy_application':False,
       'project2':False}
LABELS=('version','workspace','validate','canonical-before','identity','state-head-before','state-before',
    'trails','state-bucket','access-log-bucket','sink-absence','alias-absence','trails-before-plan',
    'plan','show','state-after','state-head-after')

def cost_gate(approved,now,*,start=False):
    end=a.a.utc(DEADLINE)
    require(approved<=now<=end and 0<(end-approved).total_seconds()<=3600,'Renewed apply review invalid/expired')
    if start:require((end-now).total_seconds()>=600,'Less than ten minutes remain; no apply')

def freshness(folder,j,show,now,*,start=False):
    a.a.fresh(folder/'cloudtrail.tfplan',show,j['observed_at_utc'],now)
    if start:
        times=[a.a.utc(j['observed_at_utc']),a.a.utc(show['timestamp']),
            datetime.fromtimestamp((folder/'cloudtrail.tfplan').stat().st_mtime,timezone.utc)]
        require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,
            'Less than ten minutes of original saved-plan freshness remain; no apply')

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-apply-*')),
        'Prior or uncertain CloudTrail apply attempt; preserve evidence, never retry')

def bucket_region(response):
    require(response.get('BucketRegion',p.REGION)==p.REGION,'Source bucket region differs')

def completed_plan(folder,root,ctx,final,archives,log,now,*,check_age=True):
    folder=p.m.scope.checked_folder(folder,root,'stage7-cloudtrail-plan-')
    require(folder.name==PLAN_NAME,'Exact reported successful CloudTrail plan required')
    mf=p.m.native.complete_manifest(folder)
    require(set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','candidate-cloudtrail.tf.json','cloudtrail.tfplan','results.json'}
        |{label+s for label in LABELS for s in ('.stdout','.stderr')},'Exact completed CloudTrail plan inventory differs')
    marker=root/cp.MARKER;j=json.loads((folder/'results.json').read_text())
    raw=(json.dumps(cp.candidate(),indent=2)+'\n').encode()
    inputs={**ctx['inputs'],cp.VAR:ctx['bucket']}
    saved=folder/'cloudtrail.tfplan'
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==PLAN_COMMIT and j.get('scope')==cp.SCOPE and j.get('owner_approved') is True
        and j.get('eventbridge_evidence')==final.name and j.get('eventbridge_manifest_sha256')==p.digest((final/'checksums.txt').read_bytes())
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives}
        and j.get('tracked_source_hashes')==ctx['hashes'] and j.get('backend_sha256')==p.digest(ctx['backend_raw'])
        and j.get('candidate_sha256')==p.digest(raw)==mf['candidate-cloudtrail.tf.json']
        and (folder/'candidate-cloudtrail.tf.json').read_bytes()==raw
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and saved.stat().st_size>0 and j.get('plan_sha256')==mf[saved.name]
        and (j.get('aws_reads'),j.get('state_pulls'))==(cp.MAX_READS,2)
        and all(j.get(k) is True for k in ('plan_verified','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('apply_attempted','aws_mutations','logging_enabled','formal_acceptance'))
        and all(j.get(k)==val for k,val in {'create_count':10,'existing_noops':80,'update_count':0,'delete_count':0,'replacement_count':0}.items()),
        'Exact completed CloudTrail plan journal or candidate differs')
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(final,'version');valid=read('validate')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(cp.PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0
        and read('canonical-before')==ctx['canonical'],'Archived tools, validation or canonical baseline differs')
    identity=read('identity');require(identity['Account']==ctx['account'] and identity['Arn']==ctx['owner']['Arn'],'Archived operator differs')
    for suffix in ('before','after'):
        p.verify_head(ctx['head'],read('state-head-'+suffix),ctx['key'])
        p.verify_state_same(ctx['state'],read('state-'+suffix))
    for label in ('trails','trails-before-plan'):
        trails=read(label);require(trails.get('trailList')==[] and not trails.get('NextToken'),'Archived regional trail absence differs')
    for label in ('state-bucket','access-log-bucket'):
        data=(folder/(label+'.stdout')).read_bytes().strip()
        bucket_region(json.loads(data) if data else {})
    for label,codes,op in (('sink-absence',('404','NotFound','NoSuchBucket'),'HeadBucket'),('alias-absence',('NotFoundException',),'DescribeKey')):
        result=subprocess.CompletedProcess([],1,(folder/(label+'.stdout')).read_bytes(),(folder/(label+'.stderr')).read_bytes())
        require(eb.ep.m.missing(result,codes,op),'Archived candidate absence differs')
    show=read('show');approved=a.a.utc(j['approved_at_utc']);observed=a.a.utc(j['observed_at_utc']);planned=a.a.utc(show['timestamp'])
    require(a.a.utc(json.loads((final/'results.json').read_text())['observed_at_utc'])<=approved<=planned<=observed<=now,
        'Plan chronology differs')
    cp.time_gate(approved,start=True);cp.time_gate(planned);cp.time_gate(observed)
    require(j.get('reviewed_metadata_drift')==cp.verify_plan(show,ctx,log),'Archived exact 90-resource plan differs')
    if check_age:freshness(folder,j,show,now,start=True)
    return folder,mf,j,show,raw,inputs

def canonical_values(canonical):
    root=canonical['values']['root_module'];require(not root.get('child_modules'),'Unexpected nested state')
    items=[row for row in root['resources'] if row['mode']=='managed'];vals={row['address']:row['values'] for row in items}
    require(len(items)==len(vals)==90 and cp.NEW<=set(vals),'Exact 90-resource canonical workload state differs')
    return vals

def verify_post(before,after,show,ctx,canonical,log):
    require(before['lineage']==after['lineage'] and after['serial']>before['serial'],'Applied state lineage/serial differs')
    old,new=w.state_rows(before),w.state_rows(after);oldcanon=l.state_values(ctx['canonical'])
    actual=canonical_values(canonical);planned=w.managed(show)
    require(len(old)==len(oldcanon)==80 and set(old)==set(oldcanon)
        and set(new)==set(actual)==set(planned)==set(old)|cp.NEW,'Exact applied managed inventory differs')
    for addr in old:
        require(planned[addr]['actions']==['no-op'] and all(new[addr].get(k)==old[addr][k] for k in ('id','arn') if k in old[addr]),
            'Existing identity changed: '+addr)
        observed=actual[addr];expected=planned[addr]['after']
        if observed not in (expected,oldcanon[addr]):
            require(addr==eb.ea.e.TOPIC_ADDRESS and eb.ea.e.changed(observed,expected)=={'policy'},'Existing attributes differ: '+addr)
            v.verify_policy(observed['policy'],expected['policy'])
    key=actual['aws_kms_key.'+cp.NAME];kid=key.get('key_id');arn=key.get('arn')
    require(isinstance(kid,str) and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',kid)
        and arn==f'arn:aws:kms:{p.REGION}:{ctx["account"]}:key/{kid}'
        and arn!=ctx['key'] and arn not in {x.get('arn') for x in old.values()},'Dedicated new KMS identity differs')
    dest=cp.names(ctx['bucket']);trailarn=f'arn:aws:cloudtrail:{p.REGION}:{ctx["account"]}:trail/{cp.TRAIL}'
    subs={'${aws_kms_key.'+cp.NAME+'.key_id}':kid,'${aws_kms_key.'+cp.NAME+'.arn}':arn}
    def visit(x):
        if isinstance(x,str):return subs.get(x,x)
        if isinstance(x,list):return [visit(z) for z in x]
        if isinstance(x,dict):return {k:visit(z) for k,z in x.items()}
        return x
    for addr,fields in cp.known_fields(ctx,log).items():
        require(planned[addr]['actions']==['create'],'Unexpected new resource action')
        observed=deepcopy(actual[addr]);expected=visit(fields)
        if 'policy' in fields:
            v.verify_policy(observed['policy'],expected['policy']);observed['policy']=expected['policy']
        cp.verify_fields(expected,observed,{},addr)
        if 'tags' in fields:require(observed.get('tags_all')==cp.TAGS,'Effective tags differ')
    require(actual['aws_s3_bucket.'+cp.NAME]['arn']=='arn:aws:s3:::'+dest
        and actual['aws_cloudtrail.'+cp.TRAIL_NAME]['arn']==trailarn
        and actual['aws_kms_alias.'+cp.NAME]['arn']==f'arn:aws:kms:{p.REGION}:{ctx["account"]}:{cp.ALIAS}',
        'Exact new bucket, alias or trail identity differs')
    t=actual['aws_cloudtrail.'+cp.TRAIL_NAME]
    require(all(t.get(k) in (None,'',[],{}) for k in ('event_selector','insight_selector','cloud_watch_logs_group_arn',
        'cloud_watch_logs_role_arn','sns_topic_name','s3_key_prefix')),'Unexpected CloudTrail configuration')
    return kid,arn,trailarn

def verify_live_trail(trail,status,selectors,ctx,log,keyarn,trailarn):
    t=trail['Trail'];require(t.get('TrailARN')==trailarn and t.get('Name')==cp.TRAIL
        and t.get('HomeRegion')==p.REGION and t.get('S3BucketName')==cp.names(ctx['bucket'])
        and t.get('KmsKeyId')==keyarn and t.get('LogFileValidationEnabled') is True
        and all(t.get(k) is False for k in ('IsMultiRegionTrail','IncludeGlobalServiceEvents','IsOrganizationTrail'))
        and t.get('HasCustomEventSelectors') is True and not t.get('HasInsightSelectors')
        and all(not t.get(k) for k in ('S3KeyPrefix','SnsTopicName','SnsTopicARN','CloudWatchLogsLogGroupArn','CloudWatchLogsRoleArn')),
        'Live CloudTrail configuration differs')
    require(status.get('IsLogging') is False,'New trail must remain disabled')
    require(selectors.get('TrailARN')==trailarn and not selectors.get('EventSelectors'),'Unexpected ordinary event selectors')
    rows=selectors.get('AdvancedEventSelectors')
    require(isinstance(rows,list) and len(rows)==1 and rows[0].get('Name')=='Project1S3ObjectAccess','Unexpected advanced selector inventory')
    fields=rows[0]['FieldSelectors'];byfield={x['Field']:x for x in fields}
    expected=p.m.scope.selector('arn:aws:s3:::'+ctx['bucket'],'arn:aws:s3:::'+log)
    require(len(fields)==len(byfield)==3 and set(byfield)=={x['Field'] for x in expected['FieldSelectors']},'Live selector field inventory differs')
    for row in expected['FieldSelectors']:
        actual=byfield[row['Field']]
        for k in ('Equals','StartsWith','NotEquals','NotStartsWith','EndsWith','NotEndsWith'):
            require(sorted(actual.get(k) or [])==sorted(row.get(k) or []),'Live selector value or operator differs')

def main():
    require(len(sys.argv)==19,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY DELIVERY ENABLE_PLAN ENABLE_APPLY RECOVERY EVENTBRIDGE_FINAL CLOUDTRAIL_PLAN')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    no_attempt(root)
    ctx=eb.context(sys.argv[1:-2],root,repo,now());final,fm,_=cp.completed_eventbridge(Path(sys.argv[-2]),root,ctx,now())
    history,hm,log=cp.historical_scope(ctx,root);archives=(*ctx['archives'],(final,fm),(history,hm))
    folder,mf,j,show,raw,inputs=completed_plan(Path(sys.argv[-1]),root,ctx,final,archives,log,now())
    archives=(*archives,(folder,mf))
    dest=cp.names(ctx['bucket']);account=ctx['account'];source=ctx['raw']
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
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',PLAN_COMMIT,'HEAD','--','automation/terraform')
            and (tf/g.FILE).read_bytes()==source,'Tracked workload differs')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and cp.FILE not in actual and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default')
            and all(p.m.native.complete_manifest(f)==m for f,m in archives),'Source/provider/backend or historical evidence differs')
    guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    cost_gate(now(),now(),start=True)
    print('Apply ONLY exact fresh saved plan: ten CloudTrail/sink/KMS creates, 80 unchanged. Trail stays DISABLED.')
    print('No updates/deletes/replacements, enable logging, data-event testing, new plan, deployment or Project 2.')
    print('Fresh scoped cost review: INR 4000 estimated allowance, gross proxy 3850 + shared reserve 150. Actual current bill/headroom NOT verified; NOT a hard cap.')
    print('New KMS key USD 1/month prorated plus applicable usage/rotation and S3 costs. This may exceed estimate; approval accepts that uncertainty. No new allowance.')
    print('12 scoped direct reads, two state pulls, one exact saved-plan apply and temporary lock. Renewed deadline',DEADLINE,'UTC; original 60-minute plan age still enforced.')
    require(input('Type '+APPROVAL+' to approve exact saved-plan creates and recurring key cost: ').strip()==APPROVAL,'Owner declined apply')
    approved=now();cost_gate(approved,now(),start=True);freshness(folder,j,show,now(),start=True);guard();no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-apply-',dir=root));print('Private CloudTrail apply evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    (out/'approved-workload.tfvars.json').write_text(json.dumps(inputs,indent=2)+'\n')
    (out/'candidate-cloudtrail.tf.json').write_bytes(raw)
    saved=out/'approved-cloudtrail.tfplan';saved.write_bytes((folder/'cloudtrail.tfplan').read_bytes())
    require(p.digest(saved.read_bytes())==mf['cloudtrail.tfplan'],'Copied saved plan differs')
    reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':approved.isoformat(),
        'plan_evidence':folder.name,'plan_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_sha256':mf['cloudtrail.tfplan'],'candidate_sha256':p.digest(raw),
        'apply_attempted':False,'apply_returned_zero':False,'apply_succeeded':False,'state_verified':False,
        'trail_disabled_verified':False,'source_reconciled':False,'final_noop':False,
        'logging_enabled':False,'formal_acceptance':False,'data_event_test':False}
    def save():
        with (out/'results.json').open('w') as f:
            f.write(json.dumps(report,indent=2)+'\n');f.flush();os.fsync(f.fileno())
    def call(label,args,timeout=120,*,absence=None):
        if not report['apply_attempted']:cost_gate(approved,now())
        res=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(res.stdout);(out/(label+'.stderr')).write_bytes(res.stderr)
        if absence:require(eb.ep.m.missing(res,*absence),label+' absence not verified')
        else:require(res.returncode==0,label+' failed; preserve evidence, never retry apply')
        return res.stdout
    def aws(label,service,op,*args,absence=None):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('s3api','head-bucket'),('kms','describe-key'),('cloudtrail','describe-trails'),('cloudtrail','get-trail'),
            ('cloudtrail','get-trail-status'),('cloudtrail','get-event-selectors')},'Unexpected scoped read')
        result=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60,absence=absence)
        return json.loads(result) if result.strip() else {}
    def head(label,*args):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    save()
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-cloudtrail-apply-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in ctx['hashes']:(work/name).write_bytes((tf/name).read_bytes())
            (work/cp.FILE).write_bytes(raw);(data/'terraform.tfstate').write_bytes(ctx['backend_raw'])
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                guard()
                require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}=={**ctx['hashes'],cp.FILE:p.digest(raw)}
                    and (data/'terraform.tfstate').read_bytes()==ctx['backend_raw']
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate changed')
            applyargs=['apply','-input=false','-no-color','-lock-timeout=60s','-parallelism=4',str(saved)]
            def terraform(label,args,timeout=120):
                nonlocal pulls
                require(args in (['version','-json'],['workspace','show'],['state','pull'],
                    ['show','-json',str(folder/'state-before.stdout')],['show','-json',str(saved)],
                    ['show','-json',str(out/'state-after.stdout')],applyargs),'Unexpected Terraform operation')
                if args==['state','pull']:pulls+=1;require(pulls<=2,'Excess state pulls')
                return call(label,['terraform','-chdir='+str(work),*args],timeout)
            candidate_guard();version=json.loads(terraform('version',['version','-json']));old=v.read_json(folder,'version')
            require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differs')
            require(json.loads(terraform('canonical-before',['show','-json',str(folder/'state-before.stdout')]))==ctx['canonical'],'Archived baseline redecode differs')
            approved_plan=json.loads(terraform('show-approved',['show','-json',str(saved)]))
            require(approved_plan==show,'Exact saved plan redecode differs');cp.verify_plan(approved_plan,ctx,log)
            candidate_guard();cost_gate(approved,now(),start=True);freshness(folder,j,show,now(),start=True)
            identity=aws('identity','sts','get-caller-identity')
            require(identity['Account']==account and identity['Arn']==ctx['owner']['Arn'],'Operator differs')
            p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
            before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
            trails=aws('trails','cloudtrail','describe-trails','--include-shadow-trails')
            require(trails.get('trailList')==[] and not trails.get('NextToken'),'New associated trail detected; review overlap')
            for label,bucket in (('state-bucket',ctx['bucket']),('access-log-bucket',log)):
                bucket_region(aws(label,'s3api','head-bucket','--bucket',bucket,'--expected-bucket-owner',account))
            aws('sink-absence','s3api','head-bucket','--bucket',dest,'--expected-bucket-owner',account,absence=(('404','NotFound','NoSuchBucket'),'HeadBucket'))
            aws('alias-absence','kms','describe-key','--key-id',cp.ALIAS,absence=(('NotFoundException',),'DescribeKey'))
            candidate_guard();cost_gate(approved,now(),start=True);freshness(folder,j,show,now(),start=True)
            require(p.digest(saved.read_bytes())==mf['cloudtrail.tfplan'],'Saved plan changed')
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            report['apply_attempted']=True;save()
            print('Exact plan, current state, scoped absence and reviewed cost gates PASS.',flush=True)
            result=terraform('apply',applyargs,540);report['apply_returned_zero']=True;save()
            require(b'Apply complete! Resources: 10 added, 0 changed, 0 destroyed.' in result,'Apply summary differs; never retry')
            report['apply_succeeded']=True;save()
            after=json.loads(terraform('state-after',['state','pull']))
            canonical=json.loads(terraform('canonical-after',['show','-json',str(out/'state-after.stdout')]))
            kid,keyarn,trailarn=verify_post(before,after,show,ctx,canonical,log)
            newhead=head('state-head-after');p.verify_head(newhead,newhead,ctx['key'])
            require(newhead['VersionId']!=ctx['head']['VersionId'],'New protected state version missing')
            p.verify_head(ctx['head'],head('state-old-version','--version-id',ctx['head']['VersionId']),ctx['key'])
            report['state_verified']=True;save()
            trail=aws('trail','cloudtrail','get-trail','--name',trailarn)
            status=aws('trail-status','cloudtrail','get-trail-status','--name',trailarn)
            selectors=aws('trail-selectors','cloudtrail','get-event-selectors','--trail-name',trailarn)
            verify_live_trail(trail,status,selectors,ctx,log,keyarn,trailarn)
            candidate_guard();require(reads==MAX_READS and pulls==2,'Unexpected scoped read count')
            report.update(trail_disabled_verified=True,managed=90,existing_noops=80,create_count=10)
            print('STAGE 7 CLOUDTRAIL APPLY PASS: ten creates, 80 existing identities unchanged, 90 managed; exact two-bucket trail logging DISABLED.')
            print('Source reconciliation, final no-op, independent full live configuration, logging activation/delivery and formal acceptance pending.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)
        if not report['trail_disabled_verified']:
            print('Journal: attempted',report['apply_attempted'],'| succeeded',report['apply_succeeded'],'| state verified',report['state_verified'])
            print('Preserve evidence; never retry an attempted apply.')

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve private evidence, never retry apply.',file=sys.stderr);sys.exit(1)
