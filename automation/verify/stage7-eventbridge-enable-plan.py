"""Private, read-only saved plan: exactly one existing EventBridge rule state update."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('event_delivery',Path(__file__).with_name('stage7-eventbridge-delivery-test.py'))
z=importlib.util.module_from_spec(spec);spec.loader.exec_module(z)
q,l,r,a,g,p,m,e,d,v,w,require=z.q,z.l,z.r,z.a,z.g,z.p,z.m,z.e,z.d,z.v,z.w,z.require
DELIVERY_NAME='stage7-eventbridge-delivery-test-q23tftli'
DELIVERY_COMMIT='3556d8b2863840be4bba3920351c854658099ac0'
MARKER='stage7-eventbridge-enable-plan-attempt.txt'
APPROVAL='PLAN-PROJECT1-EVENTBRIDGE-ENABLE'
RULE_ADDRESS='aws_cloudwatch_event_rule.'+g.NAME
MAX_READS=5
PARALLELISM=4
EXPIRED_AUTHORIZATION={
    'owner_approved':True,'scope':'one-project1-eventbridge-enable-plan-only','limit_inr':4000,
    'delivery_evidence':DELIVERY_NAME,'delivery_commit':DELIVERY_COMMIT,'prior_review':z.AUTHORIZATION,
    'max_direct_reads':MAX_READS,'parallelism':PARALLELISM,'updates':1,'noops':79,
    'approved_at_utc':'2027-01-01T13:41:51+00:00',
    'review_deadline_utc':'2027-01-01T14:41:51+00:00',
    'apply_authorized':False,'activate_rule':False,'publish_event':False,
    'deploy_application':False,'project2':False,
}
# Owner terminal stopped before the first AWS read/attempt marker because the
# original window expired. Never reuse the expired authorization or erase
# any prior evidence; the same plan retains a one-attempt guard.
AUTHORIZATION={
    **EXPIRED_AUTHORIZATION,
    'previous_plan_review':EXPIRED_AUTHORIZATION,
    'approved_at_utc':'2027-01-01T14:51:51+00:00',
    'review_deadline_utc':'2027-01-01T15:51:51+00:00',
}


def cost_gate(gate,now,*,start=False):
    require(AUTHORIZATION is not None and gate==AUTHORIZATION and gate['owner_approved'] is True
        and gate['scope']=='one-project1-eventbridge-enable-plan-only' and gate['limit_inr']==4000
        and gate['delivery_evidence']==DELIVERY_NAME and gate['delivery_commit']==DELIVERY_COMMIT
        and gate['prior_review']==z.AUTHORIZATION and gate['previous_plan_review']==EXPIRED_AUTHORIZATION
        and (gate['max_direct_reads'],gate['parallelism'],gate['updates'],gate['noops'])==(MAX_READS,PARALLELISM,1,79)
        and all(gate[k] is False for k in ('apply_authorized','activate_rule','publish_event','deploy_application','project2')),
        'Exact independent enablement plan-only approval required')
    reviewed=a.a.utc(gate['approved_at_utc']);deadline=a.a.utc(gate['review_deadline_utc'])
    require(a.a.utc(EXPIRED_AUTHORIZATION['review_deadline_utc'])<reviewed<=now<=deadline
        and 0<(deadline-reviewed).total_seconds()<=3600,'Activation plan-only review expired or invalid')
    if start:require((deadline-now).total_seconds()>=600,'Less than ten minutes remain; no plan')
    return 3850,150

def candidate_source(raw):
    old=json.loads(raw);expected=deepcopy(old)
    rule=expected['resource']['aws_cloudwatch_event_rule']
    require(set(rule)=={g.NAME} and rule[g.NAME]['state']=='DISABLED'
        and raw.count(b'"state": "DISABLED"')==1,'Exact disabled production rule required')
    rule[g.NAME]['state']='ENABLED'
    result=raw.replace(b'"state": "DISABLED"',b'"state": "ENABLED"')
    require(json.loads(result)==expected,'Only rule state may change')
    return result

def verify_plan(plan,canonical,inputs,sub,attrs):
    require(plan.get('applyable') is True and plan.get('complete') is True and plan.get('errored') is False
        and not plan.get('deferred_changes') and not plan.get('action_invocations'),'Enablement plan not complete and applyable')
    original=l.state_values(canonical);rows=w.managed(plan)
    require(len(rows)==len(original)==80 and set(rows)==set(original),'Exact 80-resource plan inventory differs')
    change=rows[RULE_ADDRESS];before=change['before'];after=change['after']
    require(before==original[RULE_ADDRESS] and before['state']=='DISABLED'
        and after=={**before,'state':'ENABLED'} and change['actions']==['update']
        and not change.get('replace_paths') and not change.get('importing') and not e.any_unknown(change.get('after_unknown')),
        'Only exact DISABLED to ENABLED rule state update permitted')
    require(not any(row['address']==RULE_ADDRESS for row in plan.get('resource_drift',[])),'Unexpected rule refresh drift')
    # The existing trusted 80-resource verifier proves every other row and all
    # permitted historical metadata refresh representations. Neutralize only the
    # independently verified exact state update in an in-memory copy.
    copy=deepcopy(plan);rule=w.managed(copy)[RULE_ADDRESS]
    rule['actions']=['no-op'];rule['after']=deepcopy(rule['before'])
    return l.verify_noop(copy,canonical,inputs,sub,attrs)

def delivery_archive(folder,root,ctx,retry,rm,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-delivery-test-')
    require(folder.name==DELIVERY_NAME,'Exact reported completed delivery test required')
    mf=p.m.native.complete_manifest(folder);j=json.loads((folder/'results.json').read_text())
    labels=('identity','state-head-before','state-before','rule-before','targets-before','key-alias','key-rotation','key-policy',
        'log-group','log-policy','subscription-filters','metric-filters','account-subscriptions','account-metrics','default-rules',
        'bus-absence','create-event-bus','bus-created','bus-tags-created','rules-empty','put-rule','put-targets','bus-ready',
        'bus-tags-ready','rules-ready','targets-test-ready','put-events','bus-cleanup','bus-tags-cleanup','rules-cleanup',
        'targets-test-cleanup','remove-targets','targets-test-removed','delete-rule','rules-removed','delete-event-bus','bus-removed',
        'rule-after','targets-after','state-after','state-head-after')
    samples=[f'test-log-{i}' for i in range(3) if (folder/f'test-log-{i}.stdout').is_file()]
    require(1<=len(samples)<=3 and samples==[f'test-log-{i}' for i in range(len(samples))]
        and set(mf)=={'test-design.json','mutation-attempts.txt','terraform-cli.tfrc','results.json'}
        |{label+suffix for label in (*labels,*samples) for suffix in ('.stdout','.stderr')},
        'Exact successful test archive inventory differs')
    marker=root/z.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==DELIVERY_COMMIT and j.get('retry_evidence')==retry.name
        and j.get('retry_manifest_sha256')==p.digest((retry/'checksums.txt').read_bytes())
        and j.get('authorization')==z.AUTHORIZATION and j.get('write_attempts')==list(z.WRITES)
        and (folder/'mutation-attempts.txt').read_text()==''.join(op+'\n' for op in z.WRITES)
        and j.get('aws_reads')==len(labels)+len(samples)-len(z.WRITES)-2<=z.MAX_READS
        and all(j.get(k) is True for k in ('production_rule_unchanged_verified','state_unchanged_verified','synthetic_delivery_verified',
            'event_published','cleanup_verified','aws_mutations'))
        and all(j.get(k) is False for k in ('production_rule_enabled','formal_acceptance','temporary_resources_possible'))
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n','Successful delivery journal differs')
    stamp=a.a.utc(j['observed_at_utc']);require(a.a.utc(json.loads((retry/'results.json').read_text())['observed_at_utc'])<=stamp<=now,
        'Delivery observation chronology differs')
    z.cost_gate(z.AUTHORIZATION,stamp)
    account=ctx['account'];group_arn=l.state_values(ctx['canonical'])['aws_cloudwatch_log_group.'+g.NAME]['arn']
    test=z.design(account,j['test_id'],group_arn)
    require(json.loads((folder/'test-design.json').read_text())==test,'Isolated test design differs')
    read=lambda label:v.read_json(folder,label)
    ident=read('identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Archived delivery identity differs')
    for suffix in ('before','after'):
        p.verify_head(ctx['head'],read('state-head-'+suffix),ctx['key'])
        p.verify_state_same(ctx['state'],read('state-'+suffix))
        a.verify_rule(read('rule-'+suffix),ctx['source'],account);l.verify_target(read('targets-'+suffix),ctx['source'],account)
    l.verify_key(read('key-alias'),read('key-rotation'),read('key-policy'),ctx['canonical'],ctx['source'],account,ctx['kid'])
    l.verify_logs(read('log-group'),read('log-policy'),ctx['canonical'],ctx['source'],account)
    z.exact_filters(read('subscription-filters'),read('metric-filters'),read('account-subscriptions'),read('account-metrics'))
    z.verify_default_rules(read('default-rules'))
    for label in ('bus-absence','bus-removed'):a.archived_absence(folder,label,('ResourceNotFoundException',),'DescribeEventBus')
    require(read('create-event-bus').get('EventBusArn')==test['bus'] and read('put-rule').get('RuleArn')==test['rule']
        and z.page(read('rules-empty'),'Rules')==[],'Archived temporary creation differs')
    for label in ('put-targets','remove-targets'):
        response=read(label);require(response.get('FailedEntryCount')==0 and response.get('FailedEntries')==[],'Archived target write differs')
    for suffix in ('created','ready','cleanup'):z.verify_bus(read('bus-'+suffix),read('bus-tags-'+suffix),test)
    for suffix in ('ready','cleanup'):
        z.verify_test_rule(read('rules-'+suffix),test);z.verify_test_target(read('targets-test-'+suffix),test)
    require(z.page(read('targets-test-removed'),'Targets')==[] and z.page(read('rules-removed'),'Rules')==[],
        'Archived temporary target/rule cleanup differs')
    for label in ('delete-rule','delete-event-bus'):
        raw=(folder/(label+'.stdout')).read_bytes().strip()
        require(not raw or json.loads(raw)=={},'Unexpected delete response')
    event_id=z.published_id(read('put-events'));require(event_id==j['event_id'],'Archived published event ID differs')
    counts=[z.verify_log(read(label),event_id,test,account,int(a.a.utc(z.AUTHORIZATION['approved_at_utc']).timestamp()*1000)-1000)
        for label in samples]
    require(counts[:-1]==[0]*(len(counts)-1) and counts[-1]==j.get('matched_log_entries') and counts[-1]>0,
        'Exact synthetic event receipt differs')
    return folder,mf

def context(args,root,repo,now,*,activation_reconciled=False,cloudtrail_source=None):
    require(len(args)==13,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY DELIVERY')
    _,ctx=r.reconcile(args[:-3],root,repo,now,with_context=True,activation_reconciled=activation_reconciled,cloudtrail_source=cloudtrail_source)
    interrupted,im=q.interrupted_archive(Path(args[-3]),root,ctx,now)
    retry,rm=z.retry_archive(Path(args[-2]),root,ctx,interrupted,im,now)
    delivery,dm=delivery_archive(Path(args[-1]),root,ctx,retry,rm,now)
    ctx['archives']=(*ctx['archives'],(interrupted,im),(retry,rm),(delivery,dm))
    ctx['delivery']=delivery;ctx['delivery_manifest']=dm
    return ctx

def main():
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    def check(start=False):return cost_gate(AUTHORIZATION,now(),start=start)
    gross,reserve=check(True);ctx=context(sys.argv[1:],root,repo,now())
    account=ctx['account'];source=ctx['source'];candidate=candidate_source(ctx['raw']);archives=ctx['archives']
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
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',DELIVERY_COMMIT,'HEAD','--','automation/terraform')
            and (tf/g.FILE).read_bytes()==ctx['raw'],'Tracked disabled source differs')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Source/provider/backend or private overrides differ')
    guard();marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-eventbridge-enable-plan-*')),
        'Prior or uncertain enablement plan attempt; preserve evidence')
    require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Plan ONLY: exact existing Project 1 EventBridge rule DISABLED to ENABLED; 79 unchanged; no create/delete/replace.')
    print('Temporary private candidate; tracked source and live rule remain disabled. No apply, event publication, deployment or Project 2.')
    print('Five scoped direct reads, state pulls, pinned-provider refresh/temporary lock; parallelism 4.')
    print('Same INR 4000 estimate:',gross,'plus reserve',reserve,'; expires',AUTHORIZATION['review_deadline_utc'],'UTC. Not a hard cap.')
    require(input('Type '+APPROVAL+' to approve plan only: ').strip()==APPROVAL,'Owner declined plan')
    check(True);guard();os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-enable-plan-',dir=root));print('Private activation plan evidence directory:',out,flush=True)
    with marker.open('x') as lock:
        lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    (out/'candidate-deployment-events.tf.json').write_bytes(candidate)
    saved=out/'eventbridge-enablement.tfplan';reads=0
    report={'source_commit':commit,'tracked_source_hashes':ctx['hashes'],'backend_sha256':p.digest(ctx['backend_raw']),
        'disabled_source_sha256':p.digest(ctx['raw']),'candidate_sha256':p.digest(candidate),
        'delivery_evidence':ctx['delivery'].name,'delivery_manifest_sha256':p.digest((ctx['delivery']/'checksums.txt').read_bytes()),
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
        'authorization':AUTHORIZATION,'plan_verified':False,'state_unchanged_verified':False,'apply_attempted':False,
        'rule_enabled':False,'event_published':False,'aws_mutations':False,'formal_acceptance':False}
    def call(label,args,timeout=60,code=0):
        check();result=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(result.stdout);(out/(label+'.stderr')).write_bytes(result.stderr)
        require(result.returncode==code,label+' failed or unexpected changes; preserve private evidence; no apply')
        return result.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('events','describe-rule'),('events','list-targets-by-rule')},'Unexpected direct metadata read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20']))
    def head(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-eventbridge-enable-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in ctx['hashes']:(work/name).write_bytes(candidate if name==g.FILE else (tf/name).read_bytes())
            (data/'terraform.tfstate').write_bytes(ctx['backend_raw'])
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                guard()
                require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**ctx['hashes'],g.FILE:p.digest(candidate)}
                    and (data/'terraform.tfstate').read_bytes()==ctx['backend_raw']
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate/backend changed')
            planargs=['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-parallelism=4',
                '-var-file='+str(varfile),'-out='+str(saved)]
            def terraform(label,args,timeout=120,code=0):
                require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
                    ['show','-json',str(out/'state-before.stdout')],['show','-json',str(saved)],planargs),'Unexpected Terraform operation')
                return call(label,['terraform','-chdir='+str(work),*args],timeout,code)
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']));old=v.read_json(ctx['folder'],'version')
            require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
            valid=json.loads(terraform('validate',['validate','-json']))
            require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Candidate validation failed or warned')
            ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
            p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
            before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
            require(json.loads(terraform('state-show',['show','-json',str(out/'state-before.stdout')]))==ctx['canonical'],'Canonical state differs')
            a.verify_rule(aws('rule','events','describe-rule','--name',g.RULE,'--event-bus-name','default'),source,account)
            l.verify_target(aws('targets','events','list-targets-by-rule','--rule',g.RULE,'--event-bus-name','default'),source,account)
            candidate_guard();check(True)
            terraform('plan',planargs,420,2)
            show=json.loads(terraform('show',['show','-json',str(saved)]))
            drift=verify_plan(show,ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes'])
            p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
            p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
            candidate_guard();require(reads==MAX_READS and all(p.m.native.complete_manifest(f)==mf for f,mf in archives),
                'Read count or historical evidence differs')
            check();report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before['lineage'],state_serial=before['serial'],create_count=0,existing_noops=79,update_count=1,
                delete_count=0,replacement_count=0,reviewed_metadata_drift=drift)
            print('STAGE 7 EVENTBRIDGE ACTIVATION PLAN PASS: exact one rule-state update, 79 no-ops, zero creates/deletes/replacements.')
            print('Nothing applied; production rule remains DISABLED, protected state unchanged. Separate saved-plan apply approval required.')
    finally:
        report.update(aws_reads=reads,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
