"""Apply exactly one independently approved EventBridge saved plan, rule disabled."""
from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('eventplan',Path(__file__).with_name('stage7-eventbridge-plan.py'))
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
p,m,e,a,d,v,x,w,require=g.p,g.m,g.e,g.a,g.d,g.v,g.x,g.w,g.require
PLAN_NAME='stage7-eventbridge-plan-bcapt3ot'
PLAN_COMMIT='2a7226480393e2cd9f595721f491e79964f6dad4'
APPROVAL='APPLY-PROJECT1-EVENTBRIDGE'
MARKER='stage7-eventbridge-apply-attempt.lock'
MAX_READS=12
APPLY_AUTHORIZATION=None  # Independent approval required before AWS access.

FRESH_PLAN_NAME='stage7-eventbridge-plan-d2c72xif'
FRESH_PLAN_COMMIT='ed0361781a81b50fa45c2937678ac168d43864af'
FRESH_PLAN_OBSERVED='2027-01-01T11:18:06.362753+00:00'
FRESH_APPLY_APPROVAL='APPLY-FRESH-PROJECT1-EVENTBRIDGE'
# Owner separately approved the exact six-create apply on Jan 1, under
# the same INR 4,000 allowance (not an additional reserve). This authorization
# cannot extend the saved plan's original 60-minute freshness limit.
FRESH_APPLY_AUTHORIZATION={
    'owner_approved':True,'scope':'one-exact-fresh-project1-disabled-eventbridge-saved-plan-apply',
    'plan_evidence':FRESH_PLAN_NAME,'plan_commit':FRESH_PLAN_COMMIT,
    'plan_observed_at_utc':FRESH_PLAN_OBSERVED,'limit_inr':4000,'plan_cost_review':g.FRESH_AUTHORIZATION,
    'account_december_proxy_inr':3500,'uncertainty_inr':350,'shared_reserve_inr':150,
    'creates':6,'unchanged':74,'max_direct_reads':MAX_READS,
    'approved_at_utc':'2027-01-01T11:52:59+00:00',
    'review_deadline_utc':'2027-01-01T12:52:59+00:00',
    'activate_rule':False,'publish_event':False,'deploy_application':False,
    'project2':False,'update_delete_replace':False,
}

def fresh_apply_cost_gate(gate,now,*,start=False):
    require(FRESH_APPLY_AUTHORIZATION is not None and gate==FRESH_APPLY_AUTHORIZATION,
        'Exact independent renewed EventBridge apply approval required')
    require(gate['owner_approved'] is True and gate['scope']=='one-exact-fresh-project1-disabled-eventbridge-saved-plan-apply'
        and gate['plan_evidence']==FRESH_PLAN_NAME and gate['plan_commit']==FRESH_PLAN_COMMIT
        and gate['plan_observed_at_utc']==FRESH_PLAN_OBSERVED
        and gate['limit_inr']==4000 and gate['plan_cost_review']==g.FRESH_AUTHORIZATION
        and (gate['account_december_proxy_inr'],gate['uncertainty_inr'],gate['shared_reserve_inr'])==(3500,350,150)
        and (gate['creates'],gate['unchanged'],gate['max_direct_reads'])==(6,74,MAX_READS)
        and all(gate[k] is False for k in ('activate_rule','publish_event','deploy_application','project2','update_delete_replace')),
        'Independent fresh saved-plan authorization differs')
    reviewed=a.utc(gate['approved_at_utc']);deadline=a.utc(gate['review_deadline_utc'])
    require(a.utc(FRESH_PLAN_OBSERVED)<=reviewed<=now<=deadline and 0<(deadline-reviewed).total_seconds()<=3600,
        'Renewed apply approval window expired or invalid')
    if start:require((deadline-now).total_seconds()>=600,'Less than ten minutes remain; no apply')
    # Historical approval is not a live cost gate. The saved binary has its own
    # stricter 60-minute age guard using actual plan timestamp and mtime.
    g.fresh_cost_gate(g.FRESH_AUTHORIZATION,a.utc(FRESH_PLAN_OBSERVED))
    return gate['account_december_proxy_inr']+gate['uncertainty_inr'],gate['shared_reserve_inr']


def cost_gate(gate,now,*,start=False):
    require(APPLY_AUTHORIZATION is not None and gate==APPLY_AUTHORIZATION,
        'Exact independent EventBridge saved-plan apply approval required')
    require(gate['owner_approved'] is True and gate['scope']=='one-exact-project1-disabled-eventbridge-saved-plan-apply'
        and gate['plan_evidence']==PLAN_NAME and gate['plan_commit']==PLAN_COMMIT
        and gate['limit_inr']==2800 and gate['plan_cost_review']==g.RETRY_AUTHORIZATION
        and gate['creates']==6 and gate['unchanged']==74
        and all(gate[k] is False for k in ('activate_rule','publish_event','deploy_application','project2','update_delete_replace')),
        'Independent saved-plan authorization differs')
    require(a.utc(gate['approved_at_utc'])<=now<=a.utc(gate['review_deadline_utc'])
        and gate['review_deadline_utc']==g.RETRY_AUTHORIZATION['review_deadline_utc'],'Apply approval window expired')
    return g.retry_cost_gate(g.RETRY_AUTHORIZATION,now,start=start)

def no_attempt(root):
    require(not (root/MARKER).exists() and not (root/MARKER).is_symlink(),
        'Prior EventBridge apply attempt exists; never retry')
    for folder in root.glob('stage7-eventbridge-apply-*'):
        require(folder.is_dir() and not folder.is_symlink(),'Unexpected apply path')
        j=folder/'results.json'
        require(j.is_file() and not j.is_symlink() and json.loads(j.read_text()).get('apply_attempted') is False,
            'Uncertain existing apply attempt; never retry')

def absent_group(logs):
    require(not logs.get('nextToken') and isinstance(logs.get('logGroups'),list)
        and all(z['logGroupName']!=g.GROUP for z in logs['logGroups']),'Exact log group absence not proved')

def archived_absence(folder,label,codes,op):
    fake=subprocess.CompletedProcess([],1,(folder/(label+'.stdout')).read_bytes(),(folder/(label+'.stderr')).read_bytes())
    require(m.missing(fake,codes,op),'Archived exact candidate absence differs: '+label)

def completed_plan(folder,root,archives,hashes,source,raw,inputs,post,canonical,latest,key,account,owner,backend_raw,rows,topic,sub,now,*,fresh_mode=False):
    plan_name=FRESH_PLAN_NAME if fresh_mode else PLAN_NAME
    plan_commit=FRESH_PLAN_COMMIT if fresh_mode else PLAN_COMMIT
    plan_authorization=g.FRESH_AUTHORIZATION if fresh_mode else g.RETRY_AUTHORIZATION
    archived_cost_gate=g.fresh_cost_gate if fresh_mode else g.retry_cost_gate
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-plan-')
    require(folder.name==plan_name,'Exact separately approved successful plan required')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show','rule-absence',
        'group-absence','alias-absence','alarms','topic','subscriptions','subscription','plan','show','state-after','state-head-after')
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','candidate-deployment-events.tf.json','eventbridge.tfplan','results.json'}
    require(set(manifest)==common|{k+s for k in labels for s in ('.stdout','.stderr')},'Complete successful plan archive inventory differs')
    marker=root/(g.FRESH_MARKER if fresh_mode else g.RETRY_MARKER)
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name,'Successful plan attempt marker differs')
    j=json.loads((folder/'results.json').read_text());saved=folder/'eventbridge.tfplan'
    require(j.get('source_commit')==plan_commit and j.get('authorization')==plan_authorization
        and j.get('tracked_source_hashes')==hashes and j.get('backend_sha256')==p.digest(backend_raw)
        and j.get('candidate_sha256')==p.digest(raw)==manifest['candidate-deployment-events.tf.json']
        and (folder/'candidate-deployment-events.tf.json').read_bytes()==raw
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives}
        and j.get('aws_reads')==g.MAX_READS
        and all(j.get(k) is True for k in ('plan_verified','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('apply_attempted','rule_enabled','event_published','aws_mutations','formal_acceptance'))
        and all(j.get(k)==n for k,n in {'create_count':6,'existing_noops':74,'update_count':0,'delete_count':0,'replacement_count':0}.items())
        and saved.stat().st_size>0 and j.get('plan_sha256')==manifest[saved.name]
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n','Exact successful plan journal differs')
    read=lambda label:v.read_json(folder,label)
    version=read('version')
    require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
        and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default','Archived versions or workspace differ')
    require(read('validate')['valid'] is True and read('validate')['error_count']==read('validate')['warning_count']==0,'Archived validation differs')
    ident=read('identity');require(ident['Account']==account and ident['Arn']==owner['Arn'],'Archived operator differs')
    before=read('state-before');p.verify_state_same(post,before);p.verify_state_same(before,read('state-after'))
    require(j['state_lineage']==before['lineage'] and j['state_serial']==before['serial'] and read('state-show')==canonical,
        'Archived state serial/lineage/canonical differs')
    p.verify_head(latest,read('state-head-before'),key);p.verify_head(latest,read('state-head-after'),key)
    archived_absence(folder,'rule-absence',('ResourceNotFoundException',),'DescribeRule')
    absent_group(read('group-absence'));archived_absence(folder,'alias-absence',('NotFoundException',),'DescribeKey')
    x.live_alarms(read('alarms'),rows,account,topic,True,require_ok=True)
    notification=read('topic');v.verify_topic(notification,rows,account,topic)
    require(v.verify_subscription(read('subscriptions'),topic,inputs[m.EMAIL],account,notification['Attributes'])==sub,'Archived subscriber differs')
    attrs=read('subscription');v.verify_subscription_attributes(attrs,sub,topic,inputs[m.EMAIL],account)
    show=read('show');stamp=a.utc(j['observed_at_utc'])
    require(a.utc(show['timestamp'])<=stamp<=now,'Successful plan chronology differs')
    if fresh_mode:require(j['observed_at_utc']==FRESH_PLAN_OBSERVED,'Reported fresh plan observation time differs')
    archived_cost_gate(plan_authorization,stamp);archived_cost_gate(plan_authorization,a.utc(show['timestamp']))
    a.fresh(saved,show,j['observed_at_utc'],now)
    require(g.verify_plan(show,canonical,inputs,source,account,sub,attrs['Attributes'])==j['reviewed_metadata_drift'],
        'Archived successful plan content differs')
    return folder,manifest,j,show,before,attrs['Attributes']

def verify_rule(response,source,account):
    fields=g.expected_fields(source,account)['aws_cloudwatch_event_rule.'+g.NAME]
    require(response['Name']==g.RULE and response['Arn']==f'arn:aws:events:{p.REGION}:{account}:rule/{g.RULE}'
        and response.get('EventBusName')=='default' and response['State']=='DISABLED'
        and response['Description']==fields['description'] and json.loads(response['EventPattern'])==json.loads(fields['event_pattern'])
        and not response.get('RoleArn') and not response.get('ScheduleExpression'),'Live rule not exactly disabled and scoped')

def verify_post(before,after,show,canonical_before,canonical_after,source,account,state_key):
    require(before['lineage']==after['lineage'] and after['serial']>before['serial'],'Applied state lineage/serial differs')
    old,new=w.state_rows(before),w.state_rows(after)
    oldcanon=e.state_values(canonical_before);planned=w.managed(show)
    root=canonical_after['values']['root_module'];require(not root.get('child_modules'),'Unexpected nested workload state')
    items=[z for z in root['resources'] if z['mode']=='managed'];actual={z['address']:z['values'] for z in items}
    require(len(old)==74 and len(new)==len(planned)==len(actual)==len(items)==80
        and set(old)==set(oldcanon) and set(new)==set(planned)==set(actual)==set(old)|g.NEW,'Exact 80 managed identities differ')
    for addr in old:
        require(planned[addr]['actions']==['no-op'] and all(new[addr].get(k)==old[addr][k] for k in ('id','arn') if k in old[addr]),
            'Existing state identity changed: '+addr)
        observed=actual[addr];expected=planned[addr]['after']
        # No-op provider metadata can persist the pre-refresh representation.
        # Permit only the two previously verified complete representations.
        if observed not in (expected,oldcanon[addr]):
            require(addr==e.TOPIC_ADDRESS and e.changed(observed,expected)=={'policy'},'Existing state attributes differ: '+addr)
            v.verify_policy(observed['policy'],expected['policy'])
    kms=new['aws_kms_key.'+g.NAME];kid=kms.get('key_id')
    require(isinstance(kid,str) and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',kid)
        and kms.get('arn')==f'arn:aws:kms:{p.REGION}:{account}:key/{kid}'
        and kms['arn'] not in (state_key,old['aws_kms_key.stage7_alerts']['arn']),'New dedicated KMS identity differs')
    substitutions={'${aws_kms_key.'+g.NAME+'.key_id}':kid,'${aws_kms_key.'+g.NAME+'.arn}':kms['arn']}
    for addr,fields in g.expected_fields(source,account).items():
        require(planned[addr]['actions']==['create'],'New state was not a planned create')
        observed=actual[addr]
        for k,val in fields.items():
            if k in ('depends_on','lifecycle'):continue
            if k in ('policy','policy_document'):v.verify_policy(observed[k],val)
            elif k=='event_pattern':require(json.loads(observed[k])==json.loads(val),'Live event pattern differs')
            else:require(observed.get(k)==substitutions.get(val,val) if isinstance(val,str) else observed.get(k)==val,
                'New state setting differs: '+addr+' '+k)
        if 'tags' in fields:require(observed.get('tags_all')==m.TAGS,'New effective tags differ')
    group=f'arn:aws:logs:{p.REGION}:{account}:log-group:{g.GROUP}'
    require(new['aws_cloudwatch_log_group.'+g.NAME]['arn']==group
        and new['aws_cloudwatch_log_resource_policy.'+g.NAME]['resource_arn']==group
        and new['aws_cloudwatch_log_resource_policy.'+g.NAME]['policy_scope']=='RESOURCE'
        and new['aws_cloudwatch_event_rule.'+g.NAME]['arn']==f'arn:aws:events:{p.REGION}:{account}:rule/{g.RULE}',
        'New resource identity or policy scope differs')
    for typ,forbidden in [('aws_cloudwatch_event_rule',('role_arn','schedule_expression')),
        ('aws_cloudwatch_event_target',('role_arn','input','input_path','input_transformer','dead_letter_config','ecs_target',
          'batch_target','kinesis_target','run_command_targets','sqs_target','http_target','redshift_target',
          'sagemaker_pipeline_target','appsync_target'))]:
        require(all(actual[typ+'.'+g.NAME].get(k) in (None,'',[],{}) for k in forbidden),'Unexpected rule/target setting')
    return kid

def main():
    fresh_mode=len(sys.argv)>1 and sys.argv[1]=='--fresh'
    args=sys.argv[2:] if fresh_mode else sys.argv[1:]
    require(len(args)==9,'Usage: stage7-eventbridge-apply.py [--fresh] STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security';repo=Path(__file__).resolve().parents[2]
    authorization=FRESH_APPLY_AUTHORIZATION if fresh_mode else APPLY_AUTHORIZATION
    gate=fresh_apply_cost_gate if fresh_mode else cost_gate
    approve=FRESH_APPLY_APPROVAL if fresh_mode else APPROVAL
    plan_commit=FRESH_PLAN_COMMIT if fresh_mode else PLAN_COMMIT
    def check(*,start=False):return gate(authorization,now(),start=start)
    gross,reserve=check(start=True);no_attempt(root)
    stage6,budget,final,test,receipt,restored,pattern,content,plan=map(Path,args)
    budget,bm,base,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(stage6,budget,root)
    archives,proposal,rows,topic=g.review_archives(stage6,budget,final,test,receipt,restored,pattern,content,root,bm,account,owner)
    post=v.read_json(final,'state-after');canonical=v.read_json(final,'canonical-after')
    latest=v.read_json(final,'state-head-after');p.verify_head(latest,latest,key)
    inputs=json.loads((final/'approved-workload.tfvars.json').read_text())
    require(p.valid_email(inputs.get(m.EMAIL)) and inputs=={**base_inputs,m.EMAIL:inputs[m.EMAIL]} and len(rows)==74
        and set(e.state_values(canonical))==set(rows),'Final approved inputs/state differ')
    response=v.read_json(final,'topic');v.verify_topic(response,rows,account,topic)
    sub=v.verify_subscription(v.read_json(final,'subscriptions'),topic,inputs[m.EMAIL],account,response['Attributes'])
    v.verify_subscription_attributes(v.read_json(final,'subscription'),sub,topic,inputs[m.EMAIL],account)
    source=g.candidate(proposal,account);raw=(json.dumps(source,indent=2)+'\n').encode()
    tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        z=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(z.returncode==0,'Git source check failed');return z.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and not git('diff','--name-only',plan_commit,'HEAD','--','automation/terraform')
            and g.q.f.historical_source((repo/m.SOURCE).read_bytes()),'Tracked infrastructure differs')
        tracked={Path(z).name for z in git('ls-files','--',rel+'/').splitlines() if str(Path(z).parent)==rel and z.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={z.name for z in tf.iterdir() if z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and g.FILE not in actual and all((tf/z).is_file() and not (tf/z).is_symlink() for z in actual)
            and not any(z.name in ('terraform.tfvars','terraform.tfvars.json') or z.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for z in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Source, provider, private inputs or backend differs')
        return {z:p.digest((tf/z).read_bytes()) for z in actual}
    hashes=guard()
    previous,pm=g.failed_archive(root/g.FAILED,root,source,inputs,post,canonical,latest,key,account,owner,backend_raw,archives,hashes)
    archives=(*archives,(previous,pm))
    if fresh_mode:
        prior,prior_manifest=g.historical_plan(root/g.EXPIRED_PLAN,root,archives,hashes,source,raw,inputs,post,canonical,
            latest,key,account,owner,backend_raw,rows,topic,sub,now())
        archives=(*archives,(prior,prior_manifest))
    folder,manifest,j,show,before,attrs=completed_plan(plan,root,archives,hashes,source,raw,inputs,post,canonical,latest,key,
        account,owner,backend_raw,rows,topic,sub,now(),fresh_mode=fresh_mode)
    require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Apply ONLY: exact six approved creates, 74 existing no-ops; rule remains disabled. No update/delete/replace, publish, deployment or Project 2.')
    print('INR',authorization['limit_inr'],'estimate: gross including uncertainty',gross,'plus combined reserve',reserve,
        '; not a hard cap. Dedicated KMS key approximately USD 1/month plus log usage.')
    print('Up to 12 scoped direct metadata reads, state pulls, exact saved-plan apply and temporary lock. No new plan.')
    print('Cost window expires',authorization['review_deadline_utc'],'UTC. Tracked source still lacks candidate until reconciliation.')
    require(input('Type '+approve+' to authorize exact saved-plan creates: ').strip()==approve,'Owner declined apply')
    check(start=True);guard();no_attempt(root);os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-apply-',dir=root));print('Private apply evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    (out/'approved-workload.tfvars.json').write_text(json.dumps(inputs,indent=2)+'\n')
    (out/'candidate-deployment-events.tf.json').write_bytes(raw)
    original=folder/'eventbridge.tfplan';saved=out/'approved-eventbridge.tfplan';saved.write_bytes(original.read_bytes())
    require(p.digest(saved.read_bytes())==manifest[original.name],'Copied approved plan differs')
    calls=0
    report={'source_commit':git('rev-parse','HEAD'),'plan_evidence':folder.name,'plan_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_sha256':manifest[original.name],'candidate_sha256':p.digest(raw),'authorization':authorization,
        'apply_attempted':False,'apply_returned_zero':False,'apply_succeeded':False,'state_verified':False,
        'rule_disabled_verified':False,'delivery_verified':False,'source_reconciled':False,'formal_acceptance':False,'event_published':False}
    def save(): (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    def call(label,args,timeout=60):
        z=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(z.stdout);(out/(label+'.stderr')).write_bytes(z.stderr);return z
    def aws(label,service,op,*args,missing=None):
        nonlocal calls
        calls+=1;require(calls<=MAX_READS and (service,op) in g.OPS,'Unexpected AWS operation')
        z=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate','--color','off',
            '--cli-connect-timeout','10','--cli-read-timeout','20'])
        if missing:
            require(m.missing(z,missing[0],missing[1]),label+' absence not proved');return None
        require(z.returncode==0,label+' failed; preserve evidence');return json.loads(z.stdout)
    def h(label,*args):return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    save()
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-eventbridge-apply-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in hashes:(work/name).write_bytes((tf/name).read_bytes())
            (work/g.FILE).write_bytes(raw);(data/'terraform.tfstate').write_bytes(backend_raw)
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                require(guard()==hashes and {z.name:p.digest(z.read_bytes()) for z in work.iterdir() if z.is_file()}=={**hashes,g.FILE:p.digest(raw)}
                    and (data/'terraform.tfstate').read_bytes()==backend_raw
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate/source changed')
            def terraform(label,args,timeout=120):
                require(args in (['version','-json'],['workspace','show'],['state','pull'],['show','-json',str(saved)],
                    ['show','-json',str(folder/'state-before.stdout')],['show','-json',str(out/'state-after.stdout')],
                    ['apply','-input=false','-no-color','-lock-timeout=60s',str(saved)]),'Unexpected Terraform operation')
                z=call(label,['terraform','-chdir='+str(work),*args],timeout)
                require(z.returncode==0,label+' failed; preserve evidence, never retry apply');return z.stdout
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']));oldver=v.read_json(folder,'version')
            require(version['terraform_version']==oldver['terraform_version'] and version['provider_selections']==oldver['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
            require(json.loads(terraform('canonical-before',['show','-json',str(folder/'state-before.stdout')]))==canonical,
                'Canonical archived state redecode differs')
            decoded=json.loads(terraform('show-approved',['show','-json',str(saved)]));require(decoded==show,'Approved saved-plan redecode differs')
            g.verify_plan(decoded,canonical,inputs,source,account,sub,attrs)
            check(start=True);a.fresh(original,show,j['observed_at_utc'],now())
            ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
            p.verify_head(latest,h('state-head-before'),key)
            current=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(before,current)
            aws('rule-absence','events','describe-rule','--name',g.RULE,'--event-bus-name','default',
                missing=(('ResourceNotFoundException',),'DescribeRule'))
            absent_group(aws('group-absence','logs','describe-log-groups','--log-group-name-prefix',g.GROUP,'--limit','10'))
            aws('alias-absence','kms','describe-key','--key-id',g.ALIAS,missing=(('NotFoundException',),'DescribeKey'))
            x.live_alarms(aws('alarms','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,
                '--alarm-types','MetricAlarm','CompositeAlarm'),rows,account,topic,True,require_ok=True)
            info=aws('topic','sns','get-topic-attributes','--topic-arn',topic);v.verify_topic(info,rows,account,topic)
            require(v.verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),
                topic,inputs[m.EMAIL],account,info['Attributes'])==sub,'Confirmed subscriber differs')
            fresh=aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub)
            v.verify_subscription_attributes(fresh,sub,topic,inputs[m.EMAIL],account)
            g.verify_plan(decoded,canonical,inputs,source,account,sub,fresh['Attributes'])
            candidate_guard();check(start=True);a.fresh(original,show,j['observed_at_utc'],now())
            require(p.m.native.complete_manifest(folder)==manifest and all(p.m.native.complete_manifest(f)==mf for f,mf in archives)
                and p.digest(saved.read_bytes())==manifest[original.name],'Approved plan or prior evidence changed')
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            report['apply_attempted']=True;save()
            print('Exact saved plan, fresh state, candidate absence, alarm/subscriber and cost gates PASS.',flush=True)
            result=terraform('apply',['apply','-input=false','-no-color','-lock-timeout=60s',str(saved)],420)
            report['apply_returned_zero']=True;save()
            require(b'Apply complete! Resources: 6 added, 0 changed, 0 destroyed.' in result,'Apply summary differs; never retry')
            report['apply_succeeded']=True;save()
            after=json.loads(terraform('state-after',['state','pull']))
            aftercanonical=json.loads(terraform('canonical-after',['show','-json',str(out/'state-after.stdout')]))
            verify_post(current,after,show,canonical,aftercanonical,source,account,key)
            newhead=h('state-head-after');p.verify_head(newhead,newhead,key)
            require(newhead['VersionId']!=latest['VersionId'],'New protected state version missing')
            p.verify_head(latest,h('state-old-version','--version-id',latest['VersionId']),key)
            report['state_verified']=True;save()
            verify_rule(aws('rule-after','events','describe-rule','--name',g.RULE,'--event-bus-name','default'),source,account)
            candidate_guard();require(calls==MAX_READS,'Unexpected direct read count');report['rule_disabled_verified']=True
            print('STAGE 7 EVENTBRIDGE APPLY PASS: six creates, 74 existing identities unchanged, 80 managed; rule DISABLED.')
            print('Full live configuration/delivery, activation, exact source reconciliation/final no-op remain pending. Do not run other Terraform operations.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)
        if not report['rule_disabled_verified']:
            print('Journal: attempted',report['apply_attempted'],'| succeeded',report['apply_succeeded'],'| state verified',report['state_verified'])
            print('Do not retry an attempted apply; preserve private evidence.')

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve evidence; never retry an attempted apply.',file=sys.stderr);sys.exit(1)
