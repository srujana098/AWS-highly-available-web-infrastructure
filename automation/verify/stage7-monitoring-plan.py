"""Create a saved Project 1 monitoring-only Terraform plan. Never applies."""
import getpass
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

p=load('stage7-budget-plan')
m=load('stage7-monitoring-draft')
w,require=p.w,p.require
SOURCE='automation/terraform/workload/project1-monitoring.tf.json'
SOURCE_SHA='ff5a1d1fcd039a75eee92e8b90f0e0d95d9ffb38'
TOPIC='project1-monitoring-alerts'
ALIAS='alias/'+TOPIC
DASH='project1-monitoring-dashboard'
EMAIL='stage7_alert_email'
NEW={
    'aws_kms_key.stage7_alerts','aws_kms_alias.stage7_alerts',
    'aws_sns_topic.stage7_alerts','aws_sns_topic_policy.stage7_alerts','aws_sns_topic_subscription.stage7_email',
    'aws_cloudwatch_metric_alarm.stage7_healthy_targets','aws_cloudwatch_metric_alarm.stage7_memory',
    'aws_cloudwatch_metric_alarm.stage7_target_5xx','aws_cloudwatch_dashboard.stage7_project'
}
APPROVAL='PLAN-PROJECT1-MONITORING'
TAGS={'Project':p.PROJECT,'ManagedBy':'Terraform'}


def read_final(stage6,folder,root):
    folder=p.m.scope.checked_folder(folder,root,'stage7-budget-final-review-')
    manifest=p.m.native.complete_manifest(folder)
    j=json.loads((folder/'results.json').read_text())
    require(all(j.get(k) is True for k in ('previous_apply_verified','archived_final_noop','subscribers_verified',
        'actions_absent','state_unchanged_verified','notification_config_verified','final_noop'))
        and all(j.get(k) is False for k in ('new_apply_attempted','aws_mutations','formal_acceptance'))
        and j.get('reviewed_budget_metadata')=={'metrics_before':'NULL','metrics_after':'EMPTY','tags_before':'NULL','tags_after':'EXPECTED_TAG_COUNT_0'}
        and j.get('aws_reads')==2,'Successful exact budget final review required')
    name=j.get('stage6_workload_evidence','')
    require(re.fullmatch(r'stage6-s3-workload-remediation-[A-Za-z0-9_-]+',name),'Invalid workload evidence path')
    work,old,account,alb,sink,backend,bucket,key,_,owner,_,variables,_,_=p.load_baseline(stage6,root/name,root)
    plan=json.loads((folder/'final-show.stdout').read_text())
    inputs=json.loads((folder/'approved-workload.tfvars.json').read_text())
    require(p.valid_email(inputs.get(p.EMAIL)) and inputs=={**variables,p.EMAIL:inputs[p.EMAIL]}
        and plan.get('variables')=={k:{'value':v} for k,v in inputs.items()},'Final budget approved inputs differ')
    base=w.managed(plan);prior=w.managed(old)
    require(len(base)==65 and set(base)==set(prior)|{p.ADD} and not (NEW&set(base))
        and plan.get('complete') is True and plan.get('errored') is False and not plan.get('deferred_changes')
        and all(c['actions']==['no-op'] and c['before']==c['after'] for c in base.values())
        and all(base[k]['after']==prior[k]['after'] for k in prior),'65-resource verified baseline differs')
    p.verify_budget({**base[p.ADD]['after'],'metrics':[]},account,inputs[p.EMAIL])
    drift=plan.get('resource_drift')
    require(isinstance(drift,list) and len(drift)==1 and drift[0]['address']==p.ADD
        and drift[0]['change']['before'].get('metrics') is None and drift[0]['change']['after'].get('metrics')==[]
        and drift[0]['change']['before'].get('tags') is None and drift[0]['change']['after'].get('tags')=={}
        and {k for k in drift[0]['change']['before'].keys()|drift[0]['change']['after'].keys()
             if drift[0]['change']['before'].get(k)!=drift[0]['change']['after'].get(k)}=={'metrics','tags'}
        and drift[0]['change']['after']==base[p.ADD]['after'],'Reviewed budget representation differs')
    state=json.loads((folder/'state-final.stdout').read_text())
    require(set(w.state_rows(state))==set(base),'Final state inventory differs')
    head=json.loads((folder/'state-head-final.stdout').read_text());p.verify_head(head,head,key)
    caller=json.loads((folder/'identity.stdout').read_text())
    require(caller['Account']==account and caller['Arn']==owner['Arn'],'Archived operator differs')
    return folder,manifest,plan,inputs,state,head,backend,bucket,key,account,owner


def rendered_source(src,baseline,account,email):
    """Resolve only known input and resource values; leave future references unknown."""
    rows=w.managed(baseline)
    lb=rows['aws_lb.app']['after']['arn'];tg=rows['aws_lb_target_group.app']['after']['arn']
    cluster=rows['aws_ecs_cluster.app']['after']['name'];service=rows['aws_ecs_service.app']['after']['name']
    require(cluster=='project1-container-cluster' and service=='project1-secure-apache'
        and re.fullmatch(r'arn:aws:elasticloadbalancing:us-east-1:'+account+r':loadbalancer/app/project1-container-web/[0-9a-f]+',lb)
        and re.fullmatch(r'arn:aws:elasticloadbalancing:us-east-1:'+account+r':targetgroup/project1-container-web/[0-9a-f]+',tg),
        'Project 1 metric identities differ')
    values={'var.expected_account_id':account,'var.stage7_alert_email':email,
        'aws_ecs_cluster.app.name':cluster,'aws_ecs_service.app.name':service,
        'aws_lb.app.arn_suffix':lb.split(':loadbalancer/')[1],'aws_lb_target_group.app.arn_suffix':tg.split(':')[5]}
    def visit(v):
        if isinstance(v,str):
            for k,x in values.items():v=v.replace('${'+k+'}',x)
            return v
        if isinstance(v,dict):return {k:visit(x) for k,x in v.items()}
        if isinstance(v,list):return [visit(x) for x in v]
        return v
    out={f'{t}.{n}':visit(v) for t,objs in src['resource'].items() for n,v in objs.items()}
    require(set(out)==NEW,'Monitoring source scope differs')
    return out


def unknown(value):
    return value is True or isinstance(value,(list,dict)) and bool(value) and all(
        unknown(x) for x in (value.values() if isinstance(value,dict) else value))


def verify_new(plan,expected,account):
    rows=w.managed(plan)
    for addr,fields in expected.items():
        c=rows[addr];actual=c['after'];u=c.get('after_unknown') or {}
        require(c['actions']==['create'] and c['before'] is None and isinstance(actual,dict)
            and not c.get('importing') and not c.get('replace_paths'),'Expected new resource only')
        for k,v in fields.items():
            if k in ('lifecycle','depends_on'):continue
            observed=actual.get(k)
            if k in ('policy','dashboard_body'):
                require(isinstance(observed,str) and json.loads(observed)==json.loads(v),'Planned policy/dashboard differs: '+addr)
            elif k in ('kms_master_key_id','target_key_id','topic_arn','arn','alarm_actions') and '${aws_' in str(v):
                # These are exact source references to resources not created yet.
                require(unknown(u.get(k)) and (observed is None or observed==[] or observed==[None]),
                    'Future resource reference is unexpectedly known: '+addr)
            else:
                require(observed==v,'Planned monitoring attribute differs: '+addr+' '+k)
        if 'tags' in fields:
            require(actual.get('tags_all')==TAGS,'Effective project tags differ')
        if addr.startswith('aws_cloudwatch_metric_alarm.'):
            require(not actual.get('metric_query') and not actual.get('ok_actions') and not actual.get('insufficient_data_actions'),
                'Unexpected alarm query/action')


def verify_plan(plan,baseline,inputs,expected,account):
    require(plan.get('applyable') is True and plan.get('complete') is True and plan.get('errored') is False
        and not plan.get('deferred_changes') and plan.get('variables')=={k:{'value':v} for k,v in inputs.items()},
        'Monitoring plan incomplete or private inputs differ')
    require(not plan.get('resource_drift') or plan['resource_drift']==baseline.get('resource_drift'),
        'Unexpected drift (reviewed budget metadata only allowed)')
    old,new=w.managed(baseline),w.managed(plan)
    require(len(old)==65 and set(new)==set(old)|NEW,'Unexpected monitoring plan inventory')
    for addr,c in old.items():
        d=new[addr]
        require(c['actions']==['no-op'] and d['actions']==['no-op'] and d['before']==d['after']==c['after']
            and not d.get('replace_paths') and not d.get('importing'),'Existing infrastructure differs from verified baseline')
    verify_new(plan,expected,account)
    require(all(x['change']['actions'] in (['no-op'],['read']) for x in plan['resource_changes'] if x['mode']!='managed')
        and all(x['actions']==['no-op'] for x in plan.get('output_changes',{}).values()),'Unexpected data/output change')


def missing(result,codes,operation):
    if result.returncode==0 or result.stdout.strip():return False
    try:
        d=json.loads(result.stderr)
        if isinstance(d,dict):
            detail=d.get('Error') if isinstance(d.get('Error'),dict) else d
            return detail.get('Code') in codes and isinstance(detail.get('Message'),str)
    except (ValueError,TypeError,AttributeError):pass
    return any(re.search(rb'An error occurred \('+re.escape(code.encode())+rb'\) when calling the '+
        re.escape(operation.encode())+rb' operation(?: \(reached max retries: 0\))?:',result.stderr)
        for code in codes)


def main():
    require(len(sys.argv)==3,'Usage: stage7-monitoring-plan.py STAGE6_FINAL_AUDIT BUDGET_FINAL_REVIEW')
    root=Path.home()/'.local/share/project1-security'
    folder,manifest,baseline,inputs,state,head,backend_raw,bucket,key,account,owner=read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    env={k:v for k,v in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git source check failed');return r.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and set(git('diff','--name-only',p.BASE,'HEAD','--',rel).splitlines())=={p.SOURCE,SOURCE}
            and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA
            and p.m.blob_sha((repo/SOURCE).read_bytes())==SOURCE_SHA,'Unexpected source change')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Source, input override or KMS backend differs')
    guard()
    src=json.loads((repo/SOURCE).read_text())
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('65 verified existing resources. Plan only: three alarms, one dashboard, one SNS topic/policy/subscription, one dedicated KMS key and alias.')
    print('Existing state key, budget, scaling alarms, application and Project 2 unchanged. Alarm actions disabled until email confirmation and later delivery test.')
    print('Seven exact metadata reads plus Terraform refresh/state/temporary lock; no create, apply, notification or deployment. Requests may be metered.')
    print('Monitoring costs require a separate apply approval. Your existing AWS workload continues billing.')
    email=getpass.getpass('Monitoring alert email (hidden; Enter to reuse private budget email): ').strip()
    if not email:email=inputs[p.EMAIL]
    else:require(getpass.getpass('Confirm monitoring email (hidden): ').strip()==email,'Email confirmation differs')
    require(p.valid_email(email),'Invalid private email')
    inputs={**inputs,EMAIL:email};expected=rendered_source(src,baseline,account,email)
    require(input('Type '+APPROVAL+' to approve plan only: ').strip()==APPROVAL,'Owner declined plan')
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-plan-',dir=root))
    print('Private plan evidence directory:',out,flush=True)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(inputs,indent=2)+'\n')
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    saved=out/'monitoring.tfplan';calls=0
    report={'budget_final_evidence':folder.name,'budget_final_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_verified':False,'apply_attempted':False,'aws_mutations':False,'formal_acceptance':False,'source_commit':git('rev-parse','HEAD')}
    def call(label,args,timeout=120):
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr);return r
    def aws(label,service,op,*args,absent=None):
        nonlocal calls
        calls+=1
        require(calls<=7 and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('cloudwatch','describe-alarms'),('cloudwatch','get-dashboard'),('sns','get-topic-attributes'),('kms','describe-key')},'Unexpected AWS operation')
        r=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60)
        if absent:
            require(missing(r,*absent),label+' exists or absence not established; do not overwrite')
            return None
        require(r.returncode==0,label+' failed; keep evidence private');return json.loads(r.stdout)
    def terraform(label,args,expected_code=0,timeout=120):
        require(args[0] in ('version','workspace','validate','state','plan','show')
            and (args[0]!='state' or args==['state','pull']) and (args[0]!='workspace' or args==['workspace','show']),
            'Unexpected Terraform operation')
        r=call(label,['terraform','-chdir='+str(tf),*args],timeout)
        require(r.returncode==expected_code,label+' failed; keep evidence private');return r.stdout
    def head_now(label):
        return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==account and ident['Arn']==owner['Arn'],'Unexpected operator')
        p.verify_head(head,head_now('state-head-before'),key)
        alarm=aws('alarm-absence','cloudwatch','describe-alarms','--alarm-names',*m.alerts.ALARM_NAMES,'--alarm-types','MetricAlarm','CompositeAlarm')
        require(not alarm.get('NextToken') and alarm.get('MetricAlarms')==[] and alarm.get('CompositeAlarms')==[],
            'Candidate alarm exists or response incomplete')
        aws('dashboard-absence','cloudwatch','get-dashboard','--dashboard-name',DASH,absent=({'ResourceNotFound','ResourceNotFoundException'},'GetDashboard'))
        aws('topic-absence','sns','get-topic-attributes','--topic-arn',f'arn:aws:sns:{p.REGION}:{account}:{TOPIC}',
            absent=({'NotFound','NotFoundException'},'GetTopicAttributes'))
        aws('alias-absence','kms','describe-key','--key-id',ALIAS,absent=({'NotFoundException'},'DescribeKey'))
        print('Four exact candidate-name absence checks passed. No existing resources will be overwritten.',flush=True)
        version=json.loads(terraform('version',['version','-json']))
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
            and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0','Pinned Terraform/provider differs')
        require(terraform('workspace',['workspace','show']).strip()==b'default','Unexpected workspace')
        before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(state,before)
        valid=json.loads(terraform('validate',['validate','-json']))
        require(valid.get('valid') is True and valid.get('error_count')==0 and valid.get('warning_count')==0,'Monitoring schema validation failed or warned')
        guard()
        terraform('plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
            '-var-file='+str(varfile),'-out='+str(saved)],2,360)
        show=json.loads(terraform('show',['show','-json',str(saved)]))
        verify_plan(show,baseline,inputs,expected,account)
        p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
        p.verify_head(head,head_now('state-head-after'),key);guard()
        require(p.m.native.complete_manifest(folder)==manifest,'Budget final evidence changed')
        report.update(plan_verified=True,plan_sha256=p.digest(saved.read_bytes()),source_sha256=p.digest((repo/SOURCE).read_bytes()),
            backend_sha256=p.digest(backend_raw),state_lineage=before['lineage'],state_serial=before['serial'],create_count=9,existing_noops=65)
        print('STAGE 7 MONITORING PLAN PASS: 9 creates, 65 no-ops; no deletes/updates/replacements. Alarm actions disabled.')
        print('Nothing applied. Next: cost/owner approval and exact saved-plan apply with private email confirmation.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=datetime.now(timezone.utc).isoformat())
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
        (out/'checksums.txt').write_text(''.join(p.digest(x.read_bytes())+'  '+x.name+'\n' for x in sorted(out.iterdir()) if x.is_file() and x.name!='checksums.txt'))

if __name__=='__main__':
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,'; no apply. Keep evidence private.',file=sys.stderr)
        sys.exit(1)
