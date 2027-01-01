"""One isolated synthetic EventBridge-to-existing-encrypted-log delivery probe."""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

spec=importlib.util.spec_from_file_location('retry',Path(__file__).with_name('stage7-eventbridge-live-retry.py'))
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
l,r,a,g,p,m,e,d,v,w,require=q.l,q.r,q.a,q.g,q.p,q.m,q.e,q.d,q.v,q.w,q.require
RETRY_NAME='stage7-eventbridge-live-retry-6_u2euso'
RETRY_COMMIT='867712dfc07d5afabd129d2e8d846220953b4a80'
MARKER='stage7-eventbridge-delivery-test-attempt.txt'
APPROVAL='TEST-PROJECT1-EVENTBRIDGE-DELIVERY'
MAX_READS=40
WRITES=('create-event-bus','put-rule','put-targets','put-events','remove-targets','delete-rule','delete-event-bus')
SOURCE='project1.stage7.delivery-test'
DETAIL_TYPE='Project1 isolated synthetic delivery test'
DESCRIPTION='Project1 stage7 temporary synthetic delivery test only'
TARGET='project1-stage7-test-log'
AUTHORIZATION={
    'owner_approved':True,'scope':'one-isolated-project1-eventbridge-log-delivery-test',
    'retry_evidence':RETRY_NAME,'retry_commit':RETRY_COMMIT,'prior_review':q.RETRY_AUTHORIZATION,
    'limit_inr':4000,'max_direct_reads':MAX_READS,'max_write_calls':7,'synthetic_events':1,
    'approved_at_utc':'2027-01-01T13:22:28+00:00',
    'review_deadline_utc':q.RETRY_AUTHORIZATION['review_deadline_utc'],
    'temporary_bus_rule_target':True,'cleanup_exact_test_resources':True,
    'production_rule_change':False,'terraform_apply':False,'deploy_application':False,'project2':False,
}
READS={('sts','get-caller-identity'),('s3api','head-object'),('events','describe-rule'),
    ('events','list-targets-by-rule'),('events','describe-event-bus'),('events','list-tags-for-resource'),
    ('events','list-rules'),('kms','describe-key'),('kms','get-key-rotation-status'),
    ('kms','get-key-policy'),('logs','describe-log-groups'),('logs','describe-resource-policies'),
    ('logs','describe-subscription-filters'),('logs','describe-metric-filters'),
    ('logs','describe-account-policies'),('logs','filter-log-events')}

def cost_gate(gate,now,*,start=False):
    require(gate==AUTHORIZATION and gate['owner_approved'] is True
        and gate['scope']=='one-isolated-project1-eventbridge-log-delivery-test'
        and gate['retry_evidence']==RETRY_NAME and gate['retry_commit']==RETRY_COMMIT
        and gate['prior_review']==q.RETRY_AUTHORIZATION and gate['limit_inr']==4000
        and (gate['max_direct_reads'],gate['max_write_calls'],gate['synthetic_events'])==(MAX_READS,7,1)
        and gate['temporary_bus_rule_target'] is True and gate['cleanup_exact_test_resources'] is True
        and all(gate[k] is False for k in ('production_rule_change','terraform_apply','deploy_application','project2')),
        'Exact isolated test authorization required')
    reviewed=a.a.utc(gate['approved_at_utc']);deadline=a.a.utc(gate['review_deadline_utc'])
    require(a.a.utc(q.RETRY_AUTHORIZATION['approved_at_utc'])<=reviewed<=now<=deadline
        and deadline==a.a.utc(q.RETRY_AUTHORIZATION['review_deadline_utc']),'Test review expired or invalid')
    if start:require((deadline-now).total_seconds()>=900,'Less than fifteen minutes remain; no test starts')
    return 3850,150

def retry_archive(folder,root,ctx,prior,prior_manifest,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-live-retry-')
    require(folder.name==RETRY_NAME,'Exact completed retry archive required')
    mf=p.m.native.complete_manifest(folder)
    labels=('version','workspace','validate','canonical-after','identity','state-head-before','state-before',
        'plan','show','state-after','state-head-after')
    require(set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','eventbridge-noop.tfplan','results.json'}
        |{z+s for z in labels for s in ('.stdout','.stderr')},'Complete successful retry inventory differs')
    marker=root/q.MARKER;j=json.loads((folder/'results.json').read_text())
    archives=(*ctx['archives'],(prior,prior_manifest))
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==RETRY_COMMIT and j.get('source_candidate_sha256')==p.digest(ctx['raw'])
        and j.get('authorization')==q.RETRY_AUTHORIZATION and j.get('apply_evidence')==ctx['folder'].name
        and j.get('interrupted_evidence')==prior.name
        and j.get('interrupted_manifest_sha256')==p.digest((prior/'checksums.txt').read_bytes())
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives}
        and (j.get('archived_direct_reads'),j.get('aws_reads'),j.get('managed_noops'))==(9,3,80)
        and all(j.get(k) is True for k in ('archived_live_configuration_verified','source_reconciled','final_noop','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('rule_enabled','delivery_verified','event_published','aws_mutations','formal_acceptance'))
        and (folder/'eventbridge-noop.tfplan').stat().st_size>0
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n','Exact successful retry journal differs')
    stamp=a.a.utc(j['observed_at_utc']);require(a.a.utc(json.loads((prior/'results.json').read_text())['observed_at_utc'])<=stamp<=now,
        'Retry observation chronology differs')
    q.cost_gate(q.RETRY_AUTHORIZATION,stamp)
    read=lambda name:v.read_json(folder,name)
    version=read('version');old=v.read_json(prior,'version');valid=read('validate');ident=read('identity')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0
        and read('canonical-after')==ctx['canonical'] and ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],
        'Retry tools or state identity differs')
    for name in ('state-before','state-after'):p.verify_state_same(ctx['state'],read(name))
    for name in ('state-head-before','state-head-after'):p.verify_head(ctx['head'],read(name),ctx['key'])
    require(j.get('reviewed_metadata_drift')==l.verify_noop(read('show'),ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes']),
        'Archived 80-resource no-op differs')
    return folder,mf

def page(response,key):
    require(isinstance(response,dict) and not response.get('NextToken') and not response.get('nextToken')
        and isinstance(response.get(key),list),'Incomplete '+key+' inventory')
    return response[key]

def exact_filters(subscription,metric,account,account_metric):
    require(page(subscription,'subscriptionFilters')==[] and page(metric,'metricFilters')==[]
        and page(account,'accountPolicies')==[] and page(account_metric,'accountPolicies')==[],
        'Existing log forwarding/metric or account subscription/metric policy; no test')

def verify_default_rules(response):
    for row in page(response,'Rules'):
        state=row.get('State');require(state in ('DISABLED','ENABLED','ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS'),'Unknown default-bus rule state')
        if state=='DISABLED':continue
        raw=row.get('EventPattern')
        if not raw:
            require(bool(row.get('ScheduleExpression')),'Unknown enabled default-bus rule');continue
        def unique(pairs):
            result={}
            for k,z in pairs:
                require(k not in result,'Duplicate default-bus rule key');result[k]=z
            return result
        pattern=json.loads(raw,object_pairs_hook=unique)
        require(isinstance(pattern,dict),'Malformed default-bus rule')
        def excludes(key,possible):
            vals=pattern.get(key)
            return isinstance(vals,list) and bool(vals) and all(isinstance(x,str) for x in vals) and not set(vals)&possible
        # Test event is isolated; API calls may produce management events on default bus.
        require(excludes('source',{'aws.events','aws.eventbridge','aws.logs','aws.cloudtrail','aws.kms','aws.sts','aws.s3'})
            or excludes('detail-type',{'AWS API Call via CloudTrail','AWS Service Event via CloudTrail'}),
            'Enabled default-bus rule might match test API management events')

def design(account,nonce,group_arn):
    require(re.fullmatch(r'[0-9a-f]{24}',nonce) and re.fullmatch(r'[0-9]{12}',account)
        and group_arn==f'arn:aws:logs:{p.REGION}:{account}:log-group:{g.GROUP}','Invalid isolated test identity')
    name='project1-stage7-test-'+nonce
    bus=f'arn:aws:events:{p.REGION}:{account}:event-bus/{name}'
    rule=f'arn:aws:events:{p.REGION}:{account}:rule/{name}/{name}'
    detail={'testId':nonce,'purpose':'synthetic delivery verification only','synthetic':True}
    pattern={'source':[SOURCE],'detail-type':[DETAIL_TYPE],'account':[account],'region':[p.REGION],
        'detail':{'testId':[nonce],'synthetic':[True]}}
    tags=[{'Key':'Project','Value':'secure-container-infrastructure'},{'Key':'Purpose','Value':'stage7-synthetic-delivery-test'},
        {'Key':'TestId','Value':nonce}]
    target={'Id':TARGET,'Arn':group_arn,'RetryPolicy':{'MaximumEventAgeInSeconds':60,'MaximumRetryAttempts':0}}
    requests={
        'create-event-bus':{'Name':name,'Description':DESCRIPTION,'Tags':tags},
        'put-rule':{'Name':name,'EventBusName':bus,'State':'ENABLED','EventPattern':json.dumps(pattern,separators=(',',':')),
            'Description':DESCRIPTION,'Tags':tags},
        'put-targets':{'Rule':name,'EventBusName':bus,'Targets':[target]},
        'put-events':{'Entries':[{'Source':SOURCE,'DetailType':DETAIL_TYPE,'Detail':json.dumps(detail,separators=(',',':')),'EventBusName':bus}]},
        'remove-targets':{'Rule':name,'EventBusName':bus,'Ids':[TARGET]},
        'delete-rule':{'Name':name,'EventBusName':bus},
        'delete-event-bus':{'Name':name}}
    return {'name':name,'bus':bus,'rule':rule,'detail':detail,'pattern':pattern,'target':target,'tags':tags,'requests':requests}

def verify_bus(response,tags,design):
    require(response.get('Name')==design['name'] and response.get('Arn')==design['bus']
        and response.get('Description')==DESCRIPTION and not response.get('Policy') and not response.get('DeadLetterConfig')
        and not response.get('KmsKeyIdentifier') and not response.get('ManagedBy') and (response.get('LogConfig') or {}).get('Level','OFF')=='OFF',
        'Temporary bus identity, permissions or settings differ')
    actual=page(tags,'Tags')
    require(sorted(actual,key=lambda x:x['Key'])==sorted(design['tags'],key=lambda x:x['Key']),'Temporary bus ownership tags differ')

def verify_test_rule(response,design):
    rows=page(response,'Rules');require(len(rows)==1,'Temporary bus does not contain exactly one test rule')
    z=rows[0]
    require(z['Name']==design['name'] and z['Arn']==design['rule'] and z.get('EventBusName') in (design['name'],design['bus'])
        and z['State']=='ENABLED' and z['Description']==DESCRIPTION and json.loads(z['EventPattern'])==design['pattern']
        and not z.get('RoleArn') and not z.get('ScheduleExpression') and not z.get('ManagedBy'),'Temporary rule differs')

def verify_test_target(response,design):
    require(page(response,'Targets')==[design['target']],'Temporary target differs')

def published_id(response):
    require(response.get('FailedEntryCount')==0 and isinstance(response.get('Entries'),list) and len(response['Entries'])==1,
        'Single event publication not confirmed; never resend')
    row=response['Entries'][0];event_id=row.get('EventId','')
    require(set(row)=={'EventId'} and re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}',event_id),'Single event ID not confirmed; never resend')
    return event_id

def verify_log(response,event_id,design,account,start_ms):
    # Bounded presence check, not proof of complete log enumeration. AWS can
    # return a partial/empty page with a next token. Never follow extra pages
    # or infer a delivery failure from an empty sample.
    require(isinstance(response,dict) and isinstance(response.get('events'),list)
        and (not response.get('nextToken') or isinstance(response.get('nextToken'),str)), 'Malformed log sample')
    rows=response['events']
    require(len(rows)<=20,'Too many test log entries')
    for row in rows:
        require(isinstance(row,dict),'Malformed log entry')
        message=json.loads(row['message'])
        require(isinstance(message,dict) and isinstance(row.get('timestamp'),int) and row['timestamp']>=start_ms
            and message.get('id')==event_id and message.get('source')==SOURCE and message.get('detail-type')==DETAIL_TYPE
            and message.get('account')==account and message.get('region')==p.REGION and message.get('detail')==design['detail']
            and message.get('resources')==[],'Log entry does not match exact published synthetic event')
    return len(rows)

def main():
    require(len(sys.argv)==13,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    def check(start=False):return cost_gate(AUTHORIZATION,now(),start=start)
    gross,reserve=check(True)
    _,ctx=r.reconcile(sys.argv[1:-2],root,repo,now(),with_context=True)
    interrupted,im=q.interrupted_archive(Path(sys.argv[-2]),root,ctx,now())
    retry,rm=retry_archive(Path(sys.argv[-1]),root,ctx,interrupted,im,now())
    archives=(*ctx['archives'],(interrupted,im),(retry,rm))
    account=ctx['account'];group_arn=l.state_values(ctx['canonical'])['aws_cloudwatch_log_group.'+g.NAME]['arn']
    test=design(account,secrets.token_hex(12),group_arn)
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        z=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(z.returncode==0,'Git verification failed');return z.stdout.decode().strip()
    commit=git('rev-parse','HEAD')
    def guard():
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',RETRY_COMMIT,'HEAD','--','automation/terraform')
            and (tf/g.FILE).read_bytes()==ctx['raw']
            and (tf/'.terraform/terraform.tfstate').read_bytes()==ctx['backend_raw']
            and all((tf/z).is_file() and not (tf/z).is_symlink() and p.digest((tf/z).read_bytes())==h for z,h in ctx['hashes'].items()),
            'Source/backend changed')
    guard();marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-eventbridge-delivery-test-*')),
        'Previous or uncertain delivery test; preserve evidence')
    require(sys.stdin.isatty(),'Use interactive terminal')
    print('One synthetic event on one temporary private custom bus and rule, single target to existing encrypted Project 1 log group.')
    print('Remove only the test target/rule/bus; log retained for seven days. Production rule stays disabled. No apply/deployment/Project 2.')
    print('Up to',MAX_READS,'scoped direct reads, two state pulls and seven exact write calls including cleanup. No repeat publication.')
    print('Same INR 4000 estimate:',gross,'plus reserve',reserve,'; expires',AUTHORIZATION['review_deadline_utc'],'UTC. Not a hard cap.')
    require(input('Type '+APPROVAL+' to approve isolated test: ').strip()==APPROVAL,'Owner declined')
    check(True);guard();os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-delivery-test-',dir=root));print('Private delivery evidence directory:',out,flush=True)
    with marker.open('x') as lock:
        lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
    (out/'test-design.json').write_text(json.dumps(test,indent=2)+'\n')
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    reads=0;writes=[]
    report={'source_commit':commit,'retry_evidence':retry.name,'retry_manifest_sha256':p.digest((retry/'checksums.txt').read_bytes()),
        'authorization':AUTHORIZATION,'test_id':test['detail']['testId'],'production_rule_enabled':False,'formal_acceptance':False,
        'production_rule_unchanged_verified':False,'state_unchanged_verified':False,'synthetic_delivery_verified':False,
        'event_published':False,'cleanup_verified':False,'temporary_resources_possible':False,'aws_mutations':False}
    def call(label,args,timeout=45,*,cleanup=False):
        # Cleanup of exactly owned temporary resources is independently authorized
        # by the same approval even if the test window expires mid-flight.
        if not cleanup:check()
        require(not (out/(label+'.stdout')).exists(),'Duplicate evidence command')
        z=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(z.stdout);(out/(label+'.stderr')).write_bytes(z.stderr)
        return z
    def api(label,service,op,*args,cleanup=False,missing=False,write=False):
        nonlocal reads
        if write:
            require(service=='events' and op in WRITES and op not in writes and
                ((op in WRITES[4:])==cleanup),'Unexpected or repeated mutation')
            require(args==('--cli-input-json',json.dumps(test['requests'][op],separators=(',',':'))),'Mutation scope differs')
            writes.append(op);report['aws_mutations']=True
            # Persist attempt before contacting AWS (also if process is interrupted).
            with (out/'mutation-attempts.txt').open('a') as f:
                f.write(op+'\n');f.flush();os.fsync(f.fileno())
        else:
            reads+=1;require(reads<=MAX_READS and (service,op) in READS,'Unexpected direct read')
        z=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],cleanup=cleanup)
        if missing:
            require(service=='events' and op=='describe-event-bus' and m.missing(z,('ResourceNotFoundException',),'DescribeEventBus'),
                'Exact temporary bus absence not proved')
            return None
        require(z.returncode==0,label+' failed; preserve evidence')
        return json.loads(z.stdout) if z.stdout.strip() else {}
    def mutate(op,cleanup=False):
        return api(op,'events',op,'--cli-input-json',json.dumps(test['requests'][op],separators=(',',':')),cleanup=cleanup,write=True)
    def head(label):return api(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    def pull(label):
        z=call(label,['terraform','-chdir='+str(tf),'state','pull'],120)
        require(z.returncode==0,'Terraform state read failed');return json.loads(z.stdout)
    def production(suffix):
        a.verify_rule(api('rule-'+suffix,'events','describe-rule','--name',g.RULE,'--event-bus-name','default'),ctx['source'],account)
        l.verify_target(api('targets-'+suffix,'events','list-targets-by-rule','--rule',g.RULE,'--event-bus-name','default'),ctx['source'],account)
    def bus(suffix,cleanup=False):
        verify_bus(api('bus-'+suffix,'events','describe-event-bus','--name',test['name'],cleanup=cleanup),
            api('bus-tags-'+suffix,'events','list-tags-for-resource','--resource-arn',test['bus'],cleanup=cleanup),test)
    def rules(suffix,cleanup=False):
        return api('rules-'+suffix,'events','list-rules','--event-bus-name',test['bus'],'--limit','100',cleanup=cleanup)
    def targets(suffix,cleanup=False):
        return api('targets-test-'+suffix,'events','list-targets-by-rule','--rule',test['name'],'--event-bus-name',test['bus'],cleanup=cleanup)
    def cleanup():
        # Never delete based on the name alone. Recheck exact unique owned bus,
        # complete contents and sole target; unexpected or uncertain state stops.
        bus('cleanup',True);rule_inventory=rules('cleanup',True)
        if page(rule_inventory,'Rules'):
            verify_test_rule(rule_inventory,test)
            target_inventory=targets('cleanup',True)
            if page(target_inventory,'Targets'):
                verify_test_target(target_inventory,test)
                result=mutate('remove-targets',True);require(result.get('FailedEntryCount')==0 and result.get('FailedEntries')==[],'Test target removal not confirmed')
                time.sleep(5);require(page(targets('removed',True),'Targets')==[],'Test target not removed')
            mutate('delete-rule',True);time.sleep(5);require(page(rules('removed',True),'Rules')==[],'Test rule not removed')
        mutate('delete-event-bus',True);time.sleep(5)
        api('bus-removed','events','describe-event-bus','--name',test['name'],cleanup=True,missing=True)
        report.update(cleanup_verified=True,temporary_resources_possible=False)
    try:
        ident=api('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
        p.verify_head(ctx['head'],head('state-head-before'),ctx['key']);current=pull('state-before');p.verify_state_same(ctx['state'],current)
        production('before')
        meta=api('key-alias','kms','describe-key','--key-id',g.ALIAS)
        rotation=api('key-rotation','kms','get-key-rotation-status','--key-id',ctx['kid'])
        policy=api('key-policy','kms','get-key-policy','--key-id',ctx['kid'],'--policy-name','default')
        l.verify_key(meta,rotation,policy,ctx['canonical'],ctx['source'],account,ctx['kid'])
        groups=api('log-group','logs','describe-log-groups','--log-group-name-prefix',g.GROUP,'--limit','10')
        policies=api('log-policy','logs','describe-resource-policies','--resource-arn',group_arn,'--policy-scope','RESOURCE')
        l.verify_logs(groups,policies,ctx['canonical'],ctx['source'],account)
        exact_filters(api('subscription-filters','logs','describe-subscription-filters','--log-group-name',g.GROUP),
            api('metric-filters','logs','describe-metric-filters','--log-group-name',g.GROUP),
            api('account-subscriptions','logs','describe-account-policies','--policy-type','SUBSCRIPTION_FILTER_POLICY'),
            api('account-metrics','logs','describe-account-policies','--policy-type','METRIC_EXTRACTION_POLICY'))
        verify_default_rules(api('default-rules','events','list-rules','--event-bus-name','default','--limit','100'))
        api('bus-absence','events','describe-event-bus','--name',test['name'],missing=True)
        guard();check(True)
        # The one-attempt marker survives any interruption. If creation/response
        # is uncertain, do not delete potentially unknown resources or retry.
        report['temporary_resources_possible']=True
        require(mutate('create-event-bus').get('EventBusArn')==test['bus'],'Temporary bus creation not confirmed')
        try:
            time.sleep(5);bus('created');require(page(rules('empty'),'Rules')==[],'New bus not empty')
            require(mutate('put-rule').get('RuleArn')==test['rule'],'Temporary rule creation not confirmed')
            z=mutate('put-targets');require(z.get('FailedEntryCount')==0 and z.get('FailedEntries')==[],'Test target creation not confirmed')
            # EventBridge target changes need propagation time. No retry publish.
            time.sleep(60);bus('ready');verify_test_rule(rules('ready'),test);verify_test_target(targets('ready'),test)
            guard();check()
            start_ms=int(now().timestamp()*1000)-1000
            event_id=published_id(mutate('put-events'));report.update(event_published=True,event_id=event_id)
            for i in range(3):
                time.sleep(30)
                result=api('test-log-'+str(i),'logs','filter-log-events','--log-group-name',g.GROUP,
                    '--start-time',str(start_ms),'--filter-pattern','"'+test['detail']['testId']+'"','--limit','20')
                count=verify_log(result,event_id,test,account,start_ms)
                if count:
                    report.update(synthetic_delivery_verified=True,matched_log_entries=count);break
        finally:
            cleanup()
        production('after')
        p.verify_state_same(current,pull('state-after'));p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
        guard();require(all(p.m.native.complete_manifest(f)==mf for f,mf in archives),'Prior evidence changed')
        report.update(production_rule_unchanged_verified=True,state_unchanged_verified=True)
        require(reads<=MAX_READS and writes==list(WRITES) and report['cleanup_verified'] is True,'Test write/cleanup inventory differs')
        if report['synthetic_delivery_verified']:
            print('STAGE 7 EVENTBRIDGE SYNTHETIC DELIVERY PASS: one custom event delivered to the existing encrypted log group.')
            print('Temporary target, rule and bus removed; production rule DISABLED; protected state unchanged.')
        else:
            print('PENDING: no exact test event observed in bounded log reads; temporary resources removed. Do not resend.')
        print('Production ECS-origin delivery not induced/tested; activation and formal acceptance remain pending.')
    finally:
        report.update(aws_reads=reads,write_attempts=writes,observed_at_utc=now().isoformat())
        d.seal(out,report)
        if report['temporary_resources_possible']:print('STOP: temporary test resources may remain; preserve evidence and request exact cleanup review.',file=sys.stderr)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve private evidence; do not rerun.',file=sys.stderr);sys.exit(1)
