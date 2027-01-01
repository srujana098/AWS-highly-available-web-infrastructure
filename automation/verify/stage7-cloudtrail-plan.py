"""One private plan-only review of two-bucket CloudTrail and isolated encrypted sink."""
from copy import deepcopy
from datetime import datetime,timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('eventbridge_final',Path(__file__).with_name('stage7-eventbridge-enable-final-review.py'))
eb=importlib.util.module_from_spec(spec);spec.loader.exec_module(eb)
a,g,p,l,d,v,w,require=eb.a,eb.g,eb.p,eb.l,eb.d,eb.v,eb.w,eb.require
FINAL_NAME='stage7-eventbridge-enable-final-review-6boi069y'
FINAL_COMMIT='1ac02d787f23109e95b786efa1b5bde79f6fdbff'
HISTORICAL_DISCOVERY='stage7-cloudtrail-discovery-acawf42h'
HISTORICAL_BOOTSTRAP='final-drift-aXDSRo'
FILE='project1-cloudtrail-object-audit.tf.json'
NAME='stage7_cloudtrail'
TRAIL='project1-object-audit'
TRAIL_NAME='stage7_object_audit'
ALIAS='alias/project1-cloudtrail-object-audit'
VAR='stage7_cloudtrail_state_bucket'
RETENTION=30
TAGS={'Project':'secure-container-infrastructure','ManagedBy':'Terraform'}
APPROVAL='PLAN-PROJECT1-CLOUDTRAIL'
MARKER='stage7-cloudtrail-plan-attempt.txt'
TYPES=('aws_kms_key','aws_kms_alias','aws_s3_bucket','aws_s3_bucket_public_access_block',
       'aws_s3_bucket_ownership_controls','aws_s3_bucket_server_side_encryption_configuration',
       'aws_s3_bucket_versioning','aws_s3_bucket_lifecycle_configuration','aws_s3_bucket_policy')
NEW={t+'.'+NAME for t in TYPES}|{'aws_cloudtrail.'+TRAIL_NAME}
MAX_READS=9
SCOPE={'scope':'one-project1-two-bucket-cloudtrail-disabled-plan-only',
       'limit_inr':4000,'gross_proxy_inr':3850,'shared_reserve_inr':150,
       'review_deadline_utc':eb.SCOPE['review_deadline_utc'],'direct_reads':MAX_READS,'state_pulls':2,
       'creates':10,'existing_noops':80,'parallelism':4,'retention_days':RETENTION,
       'apply':False,'enable_logging':False,'data_event_test':False,'deploy_application':False,'project2':False}
FINAL_LABELS=('version','workspace','validate','canonical-enabled','identity','state-head-before',
    'state-before','plan','show','state-after','state-head-after')
PROVIDER='registry.terraform.io/hashicorp/aws'

def time_gate(now,*,start=False):
    eb.time_gate(now,start=start)

def completed_eventbridge(folder,root,ctx,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-enable-final-review-')
    require(folder.name==FINAL_NAME,'Exact successful EventBridge final review required')
    mf=p.m.native.complete_manifest(folder)
    require(set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','eventbridge-enabled-noop.tfplan','results.json'}
        |{label+s for label in FINAL_LABELS for s in ('.stdout','.stderr')},'Exact final review archive inventory differs')
    j=json.loads((folder/'results.json').read_text());marker=root/eb.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==FINAL_COMMIT and j.get('scope')==eb.SCOPE and j.get('owner_approved') is True
        and j.get('source_candidate_sha256')==p.digest(ctx['raw'])
        and j.get('recovery_evidence')==ctx['recovery'].name
        and j.get('recovery_manifest_sha256')==p.digest((ctx['recovery']/'checksums.txt').read_bytes())
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']}
        and all(j.get(k) is True for k in ('source_reconciled','archived_live_activation_verified','final_noop','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('apply_attempted','aws_mutations','event_published','formal_acceptance'))
        and (j.get('managed_noops'),j.get('aws_reads'),j.get('state_pulls'))==(80,3,2)
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and (folder/'eventbridge-enabled-noop.tfplan').stat().st_size>0,'Completed activation final review differs')
    approved=a.a.utc(j['approved_at_utc']);stamp=a.a.utc(j['observed_at_utc'])
    require(a.a.utc(json.loads((ctx['recovery']/'results.json').read_text())['observed_at_utc'])<=approved<=stamp<=now,'Final review chronology differs')
    eb.time_gate(approved,start=True);eb.time_gate(stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(ctx['recovery'],'version');valid=read('validate')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0
        and read('canonical-enabled')==ctx['canonical'],'Final review tools or canonical evidence differs')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Final reviewer identity differs')
    for suffix in ('before','after'):
        p.verify_head(ctx['head'],read('state-head-'+suffix),ctx['key'])
        p.verify_state_same(ctx['state'],read('state-'+suffix))
    require(j.get('reviewed_metadata_drift')==l.verify_noop(read('show'),ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes']),
        'Final 80-resource no-op differs')
    return folder,mf,j

def historical_scope(ctx,root):
    scope=p.m.scope
    folder=scope.checked_folder(root/HISTORICAL_DISCOVERY,root,'stage7-cloudtrail-discovery-')
    mf=p.m.native.complete_manifest(folder);require(set(mf)=={'results.json'},'Historical discovery inventory differs')
    scope.discovery_evidence(scope.digest_entry(folder,'results.json','checksums.txt'))
    drift=scope.checked_folder(root/HISTORICAL_BOOTSTRAP,root,'final-drift-')
    bucket,state_arn=scope.state_identity(scope.digest_entry(drift,'bootstrap-before.tfstate','state-checksums.txt'))
    require(bucket==ctx['bucket'],'Archived exact state-bucket identity differs')
    scope.backend_identity(json.loads(ctx['backend_raw']),bucket)
    log=l.state_values(ctx['canonical'])['aws_s3_bucket.access_logs']
    require(log['force_destroy'] is False and log['bucket'].startswith('project1-web-logs-')
        and log['arn']=='arn:aws:s3:::'+log['bucket'],'Exact existing access-log bucket differs')
    event=scope.selector(state_arn,log['arn']);require(scope.fixtures(event,state_arn,log['arn'])==(2,7),'Scoped selector fixtures differ')
    return folder,mf,log['bucket']

def names(state_bucket):
    require(re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]',state_bucket) is not None,'Invalid state bucket name')
    return 'project1-cloudtrail-'+hashlib.sha256(state_bucket.encode()).hexdigest()[:16]

def candidate():
    account='${var.expected_account_id}';bucket='${local.stage7_cloudtrail_delivery_bucket}'
    bucketarn='arn:aws:s3:::'+bucket;trailarn='arn:aws:cloudtrail:us-east-1:'+account+':trail/'+TRAIL
    key='aws_kms_key.'+NAME;keyarn='${'+key+'.arn}'
    source={'StringEquals':{'aws:SourceArn':trailarn}};principal={'Service':'cloudtrail.amazonaws.com'}
    def policy(*statements):return json.dumps({'Version':'2012-10-17','Statement':statements},separators=(',',':'))
    kms=policy(
        {'Sid':'EnableAccountIAM','Effect':'Allow','Principal':{'AWS':'arn:aws:iam::'+account+':root'},'Action':'kms:*','Resource':'*'},
        {'Sid':'CloudTrailEncrypt','Effect':'Allow','Principal':principal,'Action':'kms:GenerateDataKey*','Resource':'*',
          'Condition':{'StringEquals':{'aws:SourceArn':trailarn,'kms:EncryptionContext:aws:cloudtrail:arn':trailarn}}},
        {'Sid':'CloudTrailDescribe','Effect':'Allow','Principal':principal,'Action':'kms:DescribeKey','Resource':'*','Condition':source})
    sink=policy(
        {'Sid':'CloudTrailBucketAcl','Effect':'Allow','Principal':principal,'Action':'s3:GetBucketAcl','Resource':bucketarn,'Condition':source},
        {'Sid':'CloudTrailWrite','Effect':'Allow','Principal':principal,'Action':'s3:PutObject','Resource':bucketarn+'/AWSLogs/'+account+'/*',
         'Condition':{'StringEquals':{'aws:SourceArn':trailarn,'s3:x-amz-acl':'bucket-owner-full-control'}}},
        {'Sid':'DenyInsecureTransport','Effect':'Deny','Principal':'*','Action':'s3:*','Resource':[bucketarn,bucketarn+'/*'],
         'Condition':{'Bool':{'aws:SecureTransport':'false','aws:PrincipalIsAWSService':'false'}}})
    bucket_dep=['aws_s3_bucket.'+NAME]
    config={
        'aws_kms_key':{'description':'Project1 CloudTrail object audit encryption','enable_key_rotation':True,
            'deletion_window_in_days':7,'key_usage':'ENCRYPT_DECRYPT','customer_master_key_spec':'SYMMETRIC_DEFAULT',
            'lifecycle':{'prevent_destroy':True},'policy':kms,'tags':TAGS},
        'aws_kms_alias':{'name':ALIAS,'target_key_id':'${'+key+'.key_id}'},
        'aws_s3_bucket':{'bucket':bucket,'force_destroy':False,'lifecycle':{'prevent_destroy':True},'tags':TAGS},
        'aws_s3_bucket_public_access_block':{'bucket':bucket,'block_public_acls':True,'block_public_policy':True,
            'ignore_public_acls':True,'restrict_public_buckets':True,'depends_on':bucket_dep},
        'aws_s3_bucket_ownership_controls':{'bucket':bucket,'rule':{'object_ownership':'BucketOwnerEnforced'},'depends_on':bucket_dep},
        'aws_s3_bucket_server_side_encryption_configuration':{'bucket':bucket,
            'rule':{'bucket_key_enabled':False,'apply_server_side_encryption_by_default':{'sse_algorithm':'aws:kms','kms_master_key_id':keyarn}},
            'depends_on':bucket_dep},
        'aws_s3_bucket_versioning':{'bucket':bucket,'versioning_configuration':{'status':'Enabled'},'depends_on':bucket_dep},
        'aws_s3_bucket_lifecycle_configuration':{'bucket':bucket,'rule':[{'id':'project1-audit-retention','status':'Enabled','filter':{},
            'expiration':{'days':RETENTION},'noncurrent_version_expiration':{'noncurrent_days':RETENTION},
            'abort_incomplete_multipart_upload':{'days_after_initiation':7}}],
            'depends_on':['aws_s3_bucket_versioning.'+NAME]},
        'aws_s3_bucket_policy':{'bucket':bucket,'policy':sink,'depends_on':['aws_s3_bucket_public_access_block.'+NAME,'aws_s3_bucket_ownership_controls.'+NAME]}}
    trail={'name':TRAIL,'s3_bucket_name':bucket,'enable_logging':False,'enable_log_file_validation':True,
        'is_multi_region_trail':False,'include_global_service_events':False,'is_organization_trail':False,'kms_key_id':keyarn,'tags':TAGS,
        'advanced_event_selector':[{'name':'Project1S3ObjectAccess','field_selector':[
            {'field':'eventCategory','equals':['Data']},{'field':'resources.type','equals':['AWS::S3::Object']},
            {'field':'resources.ARN','starts_with':['arn:aws:s3:::${var.'+VAR+'}/','${aws_s3_bucket.access_logs.arn}/']}]}],
        'depends_on':[t+'.'+NAME for t in ('aws_s3_bucket_policy','aws_s3_bucket_server_side_encryption_configuration',
                   'aws_s3_bucket_lifecycle_configuration','aws_s3_bucket_versioning')]}
    resources={t:{NAME:fields} for t,fields in config.items()};resources['aws_cloudtrail']={TRAIL_NAME:trail}
    return {'variable':{VAR:{'type':'string','nullable':False,'sensitive':True,
        'description':'Exact Project1 protected workload backend bucket; no default',
        'validation':{'condition':'${can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.'+VAR+'))}',
        'error_message':'Provide the exact approved state bucket name.'}}},
        'locals':{'stage7_cloudtrail_delivery_bucket':'project1-cloudtrail-${substr(sha256(var.'+VAR+'), 0, 16)}'},
        'resource':resources}

def known_fields(ctx,log):
    bucket=names(ctx['bucket'])
    require(len({bucket,ctx['bucket'],log})==3,'Delivery bucket must be outside both monitored buckets')
    replacements={'${var.expected_account_id}':ctx['account'],'${local.stage7_cloudtrail_delivery_bucket}':bucket,
        '${var.'+VAR+'}':ctx['bucket'],'${aws_s3_bucket.access_logs.arn}':'arn:aws:s3:::'+log}
    def visit(x):
        if isinstance(x,str):
            for k,vv in replacements.items():x=x.replace(k,vv)
            return x
        if isinstance(x,dict):return {k:visit(vv) for k,vv in x.items()}
        if isinstance(x,list):return [visit(vv) for vv in x]
        return x
    return {t+'.'+n:visit(fields) for t,rs in candidate()['resource'].items() for n,fields in rs.items()}

def unknown(x):
    if isinstance(x,dict):return any(unknown(vv) for vv in x.values())
    if isinstance(x,list):return any(unknown(vv) for vv in x)
    return x is True

def verify_fields(expected,actual,unk,path):
    # All configured arguments must match. The only uncomputed configured
    # values allowed are explicit new KMS key references. Terraform represents
    # singleton nested blocks as one-element lists and sets in arbitrary order.
    if isinstance(expected,str) and expected.startswith('${aws_kms_key.') and expected.endswith(('arn}','key_id}')):
        require(actual is None and unknown(unk),'Unverified future KMS reference: '+path);return
    if isinstance(expected,dict):
        if isinstance(actual,list):
            require(len(actual)==1,'Unexpected nested block count: '+path)
            actual=actual[0];unk=unk[0] if isinstance(unk,list) and len(unk)==1 else {}
        require(isinstance(actual,dict),'Expected configured block: '+path)
        for k,x in expected.items():
            if k in ('lifecycle','depends_on'):continue
            verify_fields(x,actual.get(k),unk.get(k) if isinstance(unk,dict) else None,path+'.'+k)
        return
    if isinstance(expected,list):
        require(isinstance(actual,list) and len(expected)==len(actual),'Unexpected configured list size: '+path)
        if all(isinstance(x,str) for x in expected):
            require(sorted(actual)==sorted(expected) and not unknown(unk),'Configured set differs: '+path);return
        if expected and isinstance(expected[0],dict) and 'field' in expected[0]:
            require(all(isinstance(x,dict) for x in actual),'Invalid selector block')
            byfield={x['field']:x for x in actual};require(set(byfield)=={x['field'] for x in expected},'Selector fields differ')
            for x in expected:
                row=byfield[x['field']]
                verify_fields(x,row,{},path+'.'+x['field'])
                require(all(not row.get(k) for k in ('equals','not_equals','starts_with','not_starts_with','ends_with','not_ends_with') if k not in x),
                    'Unexpected selector operator')
            require(not unknown(unk),'Unknown selector field');return
        for i,x in enumerate(expected):
            verify_fields(x,actual[i],unk[i] if isinstance(unk,list) and i<len(unk) else None,path)
        return
    if path.endswith('.policy'):
        require(isinstance(actual,str) and json.loads(expected)==json.loads(actual) and not unknown(unk),'Exact policy differs: '+path);return
    require(type(actual) is type(expected) and actual==expected and not unknown(unk),'Configured value differs: '+path)

def verify_plan(show,ctx,log):
    require(show.get('complete') is True and show.get('errored') is False and show.get('applyable') is True
        and not show.get('deferred_changes') and not show.get('action_invocations'),'CloudTrail plan incomplete or errored')
    expected=known_fields(ctx,log);rows=w.managed(show);old=l.state_values(ctx['canonical'])
    require(set(expected)==NEW and len(old)==80 and not (set(old)&NEW) and set(rows)==set(old)|NEW
        and len({r['address'] for r in show['resource_changes']})==len(show['resource_changes'])
        and not any(r.get('previous_address') or r.get('deposed') for r in show['resource_changes']),'Exact 90-resource inventory differs')
    require(show['variables']=={k:{'value':val} for k,val in {**ctx['inputs'],VAR:ctx['bucket']}.items()},'Plan variables differ')
    for addr,fields in expected.items():
        c=rows[addr];row=next(x for x in show['resource_changes'] if x['address']==addr)
        require(row.get('provider_name')==PROVIDER and c['actions']==['create'] and c['before'] is None
            and not c.get('replace_paths') and not c.get('importing'),'Not exact new create: '+addr)
        after=c['after'];unk=c.get('after_unknown') or {}
        verify_fields(fields,after,unk,addr)
        if 'tags' in fields:require(after.get('tags_all')==TAGS,'Effective project tags differ')
        if addr=='aws_kms_key.'+NAME:
            for k in ('multi_region','bypass_policy_lockout_safety_check'):
                require(after.get(k) in (None,False), 'Unapproved KMS setting: '+k)
        if addr=='aws_s3_bucket.'+NAME:
            require(after.get('object_lock_enabled') in (None,False),
                'Unexpected bucket object-lock configuration')
        if addr=='aws_cloudtrail.'+TRAIL_NAME:
            for k in ('event_selector','insight_selector','cloud_watch_logs_group_arn','cloud_watch_logs_role_arn','sns_topic_name','s3_key_prefix'):
                require(after.get(k) in (None,'',[],{}) and not unknown(unk.get(k)),'Unapproved CloudTrail setting: '+k)
        if addr=='aws_s3_bucket_lifecycle_configuration.'+NAME:
            rule=after['rule'][0]
            for k in ('transition','noncurrent_version_transition','prefix'):
                require(rule.get(k) in (None,'',[],{}),'Unexpected lifecycle property')
            f=rule.get('filter')
            if f:require(len(f)==1 and not any(f[0].get(k) for k in ('and','prefix','tag','object_size_greater_than','object_size_less_than')),'Unexpected retention filter')
    require(not any(r['address'] in NEW for r in show.get('resource_drift',[])),'Unexpected candidate drift')
    existing=deepcopy(show);existing['resource_changes']=[r for r in show['resource_changes'] if r['address'] not in NEW]
    del existing['variables'][VAR]
    return l.verify_noop(existing,ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes'])

def main():
    require(len(sys.argv)==18,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY DELIVERY ENABLE_PLAN ENABLE_APPLY RECOVERY EVENTBRIDGE_FINAL')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    time_gate(now(),start=True)
    ctx=eb.context(sys.argv[1:-1],root,repo,now())
    final,fm,fj=completed_eventbridge(Path(sys.argv[-1]),root,ctx,now())
    history,hm,log=historical_scope(ctx,root);archives=(*ctx['archives'],(final,fm),(history,hm))
    dest=names(ctx['bucket']);require(dest not in (ctx['bucket'],log),'Delivery bucket collides')
    raw=(json.dumps(candidate(),indent=2)+'\n').encode();inputs={**ctx['inputs'],VAR:ctx['bucket']}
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
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',FINAL_COMMIT,'HEAD','--','automation/terraform'),
            'Tracked workload differs from exact final EventBridge source')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and FILE not in actual and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default')
            and all(p.m.native.complete_manifest(f)==m for f,m in archives),'Source/provider/backend or previous evidence differs')
    def no_attempt():
        marker=root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-plan-*')),
            'Prior or uncertain CloudTrail plan attempt; preserve evidence')
    guard();no_attempt();require(sys.stdin.isatty(),'Use your interactive terminal')
    print('EventBridge completed final 80-noop archive and historical two-bucket scope PASS.')
    print('Plan ONLY: ten creates (disabled CloudTrail, separate encrypted audit bucket and controls, dedicated rotating KMS key/alias); 80 no-ops.')
    print('Both read/write S3 object events on exact two Project 1 bucket prefixes; no management events, no audit sink loop.')
    print('Proposed current and noncurrent 30-day expiry; bucket versioning, public blocks, TLS policy, log file validation. Existing access logs unchanged.')
    print('Up to nine scoped direct metadata reads, two state pulls, pinned provider refresh and temporary lock. No apply, logging activation, event test, deployment or Project 2.')
    print('Same INR 4000 proxy review, 3850 plus reserve 150; expires',SCOPE['review_deadline_utc'],'UTC. Not a hard cap.')
    print('If later applied: new KMS key USD 1/month plus applicable usage/rotation; data events USD 0.10 per 100000 when logging active plus S3 charges. No new recurring costs authorized here.')
    require(input('Type '+APPROVAL+' to approve scoped plan ONLY: ').strip()==APPROVAL,'Owner declined plan')
    time_gate(now(),start=True);guard();no_attempt()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-plan-',dir=root));print('Private CloudTrail plan evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    vf=out/'approved-workload.tfvars.json';vf.write_text(json.dumps(inputs,indent=2)+'\n')
    (out/'candidate-cloudtrail.tf.json').write_bytes(raw)
    saved=out/'cloudtrail.tfplan';reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':now().isoformat(),
        'eventbridge_evidence':final.name,'eventbridge_manifest_sha256':p.digest((final/'checksums.txt').read_bytes()),
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},'tracked_source_hashes':ctx['hashes'],
        'candidate_sha256':p.digest(raw),'backend_sha256':p.digest(ctx['backend_raw']),
        'plan_verified':False,'state_unchanged_verified':False,'apply_attempted':False,'aws_mutations':False,
        'logging_enabled':False,'formal_acceptance':False}
    def call(label,args,timeout=120,*,exitcode=0,absence=None):
        time_gate(now());res=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(res.stdout);(out/(label+'.stderr')).write_bytes(res.stderr)
        if absence:require(eb.ep.m.missing(res,*absence),label+' absence not verified; stop')
        else:require(res.returncode==exitcode,label+' failed or unexpected changes; preserve evidence')
        return res.stdout
    def aws(label,service,op,*args,absence=None):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('s3api','head-bucket'),('cloudtrail','describe-trails'),('kms','describe-key')},'Unexpected scoped AWS read')
        result=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60,absence=absence)
        return json.loads(result) if result.strip() else {}
    def head(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',ctx['account'])
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-cloudtrail-private-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in ctx['hashes']:(work/name).write_bytes((tf/name).read_bytes())
            (work/FILE).write_bytes(raw);(data/'terraform.tfstate').write_bytes(ctx['backend_raw'])
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                guard()
                require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}=={**ctx['hashes'],FILE:p.digest(raw)}
                    and (data/'terraform.tfstate').read_bytes()==ctx['backend_raw']
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate changed')
            planargs=['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-parallelism=4',
                '-var-file='+str(vf),'-out='+str(saved)]
            def terraform(label,args,timeout=120,*,exitcode=0):
                nonlocal pulls
                require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
                    ['show','-json',str(final/'state-after.stdout')],['show','-json',str(saved)],planargs),'Unexpected Terraform operation')
                if args==['state','pull']:pulls+=1;require(pulls<=2,'Excess state pulls')
                return call(label,['terraform','-chdir='+str(work),*args],timeout,exitcode=exitcode)
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']));old=v.read_json(final,'version')
            require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differs')
            valid=json.loads(terraform('validate',['validate','-json']))
            require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Pinned candidate validation differs')
            require(json.loads(terraform('canonical-before',['show','-json',str(final/'state-after.stdout')]))==ctx['canonical'],'Archived final state redecode differs')
            candidate_guard();time_gate(now(),start=True)
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            identity=aws('identity','sts','get-caller-identity')
            require(identity['Account']==ctx['account'] and identity['Arn']==ctx['owner']['Arn'],'Operator differs')
            p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
            before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
            trails=aws('trails','cloudtrail','describe-trails','--include-shadow-trails')
            require(trails.get('trailList')==[] and not trails.get('NextToken'),'Associated CloudTrail present; review overlap first')
            for label,bucket in (('state-bucket',ctx['bucket']),('access-log-bucket',log)):
                response=aws(label,'s3api','head-bucket','--bucket',bucket,'--expected-bucket-owner',ctx['account'])
                require(response.get('BucketRegion',p.REGION)==p.REGION,'Source bucket region differs')
            aws('sink-absence','s3api','head-bucket','--bucket',dest,'--expected-bucket-owner',ctx['account'],absence=(('404','NotFound','NoSuchBucket'),'HeadBucket'))
            aws('alias-absence','kms','describe-key','--key-id',ALIAS,absence=(('NotFoundException',),'DescribeKey'))
            # Recheck associated trails immediately before the plan.
            require(aws('trails-before-plan','cloudtrail','describe-trails','--include-shadow-trails').get('trailList')==[],'New associated trail detected')
            candidate_guard();time_gate(now(),start=True)
            terraform('plan',planargs,420,exitcode=2)
            decoded=json.loads(terraform('show',['show','-json',str(saved)]))
            report['reviewed_metadata_drift']=verify_plan(decoded,ctx,log)
            p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
            p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
            candidate_guard();time_gate(now());require(reads==MAX_READS and pulls==2,'Unexpected read/pull count')
            report.update(plan_verified=True,state_unchanged_verified=True,create_count=10,existing_noops=80,
                update_count=0,delete_count=0,replacement_count=0,plan_sha256=p.digest(saved.read_bytes()))
            print('STAGE 7 CLOUDTRAIL PLAN PASS: ten exact proposed creates, 80 existing no-ops, protected state unchanged; logging DISABLED.')
            print('No apply or new resources. Separately approve exact saved plan after cost and security review.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
