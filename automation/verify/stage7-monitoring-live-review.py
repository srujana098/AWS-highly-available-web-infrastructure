"""Verify exact Project 1 monitoring live resources after the one approved apply.
Read only: no plan, refresh, enablement, publish, subscription mutation or apply.
"""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('monitor_apply',Path(__file__).with_name('stage7-monitoring-apply.py'))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
m,p,w,require=a.m,a.p,a.w,a.require
APPROVAL='VERIFY-PROJECT1-MONITORING-LIVE'
MAX_READS=16
OPERATIONS={('sts','get-caller-identity'),('s3api','head-object'),('cloudwatch','describe-alarms'),
    ('cloudwatch','get-dashboard'),('cloudwatch','list-tags-for-resource'),('sns','get-topic-attributes'),
    ('sns','list-subscriptions-by-topic'),('sns','get-subscription-attributes'),('sns','list-tags-for-resource'),
    ('kms','describe-key'),('kms','get-key-policy'),('kms','get-key-rotation-status'),('kms','list-resource-tags')}


def read_json(folder,label):
    return json.loads((folder/(label+'.stdout')).read_text())


def deadline(cost,now):
    # The historical apply window is not a new apply authorization.
    a.verify_cost_authorization(cost,a.utc(cost['reviewed_at_utc']))
    require(a.utc(cost['reviewed_at_utc'])<=now<=a.utc(cost['test_review_deadline_utc']),
        'Bounded cost review window expired; obtain renewed cost review before AWS reads')


def archived_apply(folder,root,budget,baseline,base_inputs,state,head,backend,key,account,owner,source_raw):
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-apply-')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','show-approved','identity','state-head-before','alarm-absence','dashboard-absence',
        'topic-absence','alias-absence','state-before','apply','state-after','state-head-after','state-old-version')
    require(set(manifest)=={'approved-workload.tfvars.json','terraform-cli.tfrc','approved-monitoring.tfplan','results.json'} |
        {label+suffix for label in labels for suffix in ('.stdout','.stderr')},'Completed apply archive inventory differs')
    j=json.loads((folder/'results.json').read_text())
    require(all(j.get(k) is True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified'))
        and all(j.get(k) is False for k in ('live_monitoring_verified','subscription_confirmed','email_delivery_verified','final_noop','formal_acceptance'))
        and j.get('aws_reads')==8 and j.get('budget_final_evidence')==budget.name
        and j.get('cost_authorization')==a.COST_AUTHORIZATION
        and j.get('plan_evidence')==a.COST_AUTHORIZATION['approved_plan_evidence'],'Exact successful monitoring apply journal required')
    plan_folder=root/j['plan_evidence']
    plan_j=json.loads((plan_folder/'results.json').read_text())
    plan_time=a.utc(plan_j['observed_at_utc'])
    require(plan_time<=a.utc(j['observed_at_utc'])<=a.utc(j['cost_authorization']['test_review_deadline_utc']),'Apply archive chronology differs')
    plan,pm,pj,saved,_,_,inputs,expected,before,show=a.completed_plan(
        plan_folder,root,budget,baseline,base_inputs,state,head,backend,key,account,owner,
        json.loads(source_raw),source_raw,plan_time)
    require(j['plan_manifest_sha256']==p.digest((plan/'checksums.txt').read_bytes())
        and j['plan_sha256']==pm['monitoring.tfplan']==manifest['approved-monitoring.tfplan']
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and read_json(folder,'show-approved')==show and read_json(folder,'identity')['Account']==account
        and read_json(folder,'identity')['Arn']==owner['Arn']
        and b'Apply complete! Resources: 9 added, 0 changed, 0 destroyed.' in (folder/'apply.stdout').read_bytes(),
        'Archived apply plan, identity or summary differs')
    p.verify_state_same(before,read_json(folder,'state-before'))
    p.verify_head(head,read_json(folder,'state-head-before'),key)
    p.verify_head(head,read_json(folder,'state-old-version'),key)
    post=read_json(folder,'state-after');latest=read_json(folder,'state-head-after')
    a.verify_post_state(before,post,baseline,expected,account,key)
    p.verify_head(latest,latest,key)
    require(latest['VersionId']!=head['VersionId'],'Monitoring state version differs')
    return folder,manifest,pj,inputs,expected,post,latest,j['cost_authorization']


def canonical_policy(v):
    if isinstance(v,dict):return {k:canonical_policy(x) for k,x in v.items()}
    if isinstance(v,list):return sorted((canonical_policy(x) for x in v),key=lambda x:json.dumps(x,sort_keys=True))
    return v


def verify_policy(actual,expected):
    require(isinstance(actual,str) and canonical_policy(json.loads(actual))==canonical_policy(json.loads(expected)),
        'Live resource policy differs from approved policy')


def tags(response,key='Key',value='Value'):
    require(not response.get('NextToken') and not response.get('Truncated') and not response.get('NextMarker'),'Incomplete live tag response')
    rows=response['Tags']
    require(isinstance(rows,list) and len(rows)==len(m.TAGS) and {r[key]:r[value] for r in rows}==m.TAGS,'Live resource tags differ')


def verify_alarms(response,rows,account,topic):
    expected={v['alarm_name']:v for k,v in rows.items() if k.startswith('aws_cloudwatch_metric_alarm.stage7_')}
    alarms=response['MetricAlarms']
    require(not response.get('NextToken') and response.get('CompositeAlarms',[])==[]
        and len(alarms)==3 and set(x['AlarmName'] for x in alarms)==set(expected),'Live alarm inventory differs')
    fields={'AlarmDescription':'alarm_description','Namespace':'namespace','MetricName':'metric_name','Statistic':'statistic',
        'ComparisonOperator':'comparison_operator','Threshold':'threshold','Period':'period','DatapointsToAlarm':'datapoints_to_alarm',
        'EvaluationPeriods':'evaluation_periods','TreatMissingData':'treat_missing_data'}
    result={}
    for x in alarms:
        name=x['AlarmName'];e=expected[name]
        require(x['AlarmArn']==f'arn:aws:cloudwatch:{p.REGION}:{account}:alarm:{name}' and x.get('ActionsEnabled') is False
            and x.get('AlarmActions')==[topic] and x.get('OKActions',[])==[] and x.get('InsufficientDataActions',[])==[]
            and not x.get('Metrics') and not x.get('ExtendedStatistic'),'Live alarm action or metric mode differs: '+name)
        require(all(x.get(k)==e[v] for k,v in fields.items()),'Live alarm threshold/metric differs: '+name)
        d=x['Dimensions']
        require(len(d)==len(e['dimensions']) and {v['Name']:v['Value'] for v in d}==e['dimensions'],'Live alarm dimensions differ: '+name)
        require(x.get('StateValue') in ('OK','ALARM','INSUFFICIENT_DATA'),'Unexpected live alarm state')
        result[name]=x['StateValue']
    return result


def verify_dashboard(d,rows,account):
    require(d['DashboardName']==m.DASH and d['DashboardArn']==f'arn:aws:cloudwatch::{account}:dashboard/{m.DASH}'
        and json.loads(d['DashboardBody'])==json.loads(rows['aws_cloudwatch_dashboard.stage7_project']['dashboard_body']),
        'Live dashboard differs from approved widgets')


def verify_topic(response,rows,account,topic):
    d=response['Attributes']
    require(d['TopicArn']==topic and d['Owner']==account and d['KmsMasterKeyId']==rows['aws_kms_key.stage7_alerts']['arn']
        and d.get('FifoTopic','false')=='false','Live monitoring topic identity/encryption differs')
    verify_policy(d['Policy'],rows['aws_sns_topic_policy.stage7_alerts']['policy'])
    require(d.get('SubscriptionsDeleted','0')=='0','Unexpected deleted subscription count')


def verify_subscription(response,topic,email,account,attrs):
    subs=response['Subscriptions']
    require(not response.get('NextToken') and len(subs)==1,'Expected exactly one monitoring email subscription')
    s=subs[0]
    require(s['TopicArn']==topic and s['Owner']==account and s['Endpoint']==email and s['Protocol']=='email',
        'Live subscriber differs from privately approved subscription')
    arn=s['SubscriptionArn']
    pending=arn=='PendingConfirmation'
    require(pending or re.fullmatch(re.escape(topic)+r':[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',arn) is not None,
        'Subscription status or identity differs')
    require(attrs['SubscriptionsPending']==('1' if pending else '0') and attrs['SubscriptionsConfirmed']==('0' if pending else '1'),
        'Subscription counts differ; eventual consistency or unexpected subscription, review before continuing')
    return None if pending else arn


def verify_subscription_attributes(response,arn,topic,email,account):
    d=response['Attributes']
    require(d['SubscriptionArn']==arn and d['TopicArn']==topic and d['Owner']==account and d['Endpoint']==email
        and d['Protocol']=='email' and d.get('PendingConfirmation','false')=='false' and d.get('RawMessageDelivery','false')=='false'
        and not d.get('FilterPolicy') and not d.get('RedrivePolicy'),'Confirmed subscription attributes differ')


def verify_key(response,rows,account):
    d=response['KeyMetadata'];e=rows['aws_kms_key.stage7_alerts']
    require(d['KeyId']==e['key_id'] and d['Arn']==e['arn'] and d['AWSAccountId']==account
        and d['Enabled'] is True and d['KeyState']=='Enabled' and d['KeyManager']=='CUSTOMER'
        and d['KeyUsage']=='ENCRYPT_DECRYPT' and d.get('KeySpec',d.get('CustomerMasterKeySpec'))=='SYMMETRIC_DEFAULT'
        and d['MultiRegion'] is False and d['Origin']=='AWS_KMS' and d['Description']==e['description'],
        'Live dedicated KMS key or alias differs')


def main():
    require(len(sys.argv)==4,'Usage: stage7-monitoring-live-review.py STAGE6_FINAL_AUDIT BUDGET_FINAL_REVIEW MONITORING_APPLY')
    now=lambda:datetime.now(timezone.utc)
    root=Path.home()/'.local/share/project1-security'
    budget,bm,baseline,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    source_raw=(repo/m.SOURCE).read_bytes()
    folder,manifest,pj,inputs,expected,post,latest,cost=archived_apply(
        Path(sys.argv[3]),root,budget,baseline,base_inputs,state,head,backend_raw,key,account,owner,source_raw)
    deadline(cost,now())
    rows=w.state_rows(post);topic=rows['aws_sns_topic.stage7_alerts']['arn'];kid=rows['aws_kms_key.stage7_alerts']['key_id']
    email=inputs[m.EMAIL]
    env={k:v for k,v in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git source check failed');return r.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and set(git('diff','--name-only',p.BASE,'HEAD','--',rel).splitlines())=={p.SOURCE,m.SOURCE}
            and not git('diff','--name-only',pj['source_commit'],'HEAD','--',rel)
            and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA
            and p.m.blob_sha((repo/m.SOURCE).read_bytes())==m.SOURCE_SHA,'Exact workload source changed')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Source, input override or backend differs')
    guard()
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('One successful archived monitoring apply: 74 state resources; no retry.')
    print('Up to 16 exact read-only metadata calls plus Terraform state pull. No plan, refresh, apply, email publish, alarm enablement or Project 2.')
    print('Requests may be metered; monitor cost by',cost['test_review_deadline_utc'],'UTC. Existing resources continue billing. This is not a hard cap.')
    require(input('Type '+APPROVAL+' to approve these read-only checks: ').strip()==APPROVAL,'Owner declined verification')
    deadline(cost,now())
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-live-review-',dir=root))
    print('Private evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    report={'apply_evidence':folder.name,'apply_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'live_monitoring_verified':False,'subscription_confirmed':False,'email_delivery_verified':False,
        'alarm_actions_enabled':False,'state_unchanged_verified':False,'final_noop':False,'formal_acceptance':False,'aws_mutations':False}
    calls=0
    def call(label,args,timeout=120):
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        require(r.returncode==0,label+' failed; keep evidence private');return r.stdout
    def aws(label,service,op,*args):
        nonlocal calls
        deadline(cost,now());calls+=1
        require(calls<=MAX_READS and (service,op) in OPERATIONS,'Unexpected AWS operation')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def h(label):
        return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    def terraform(label,*args):
        require(args in (('version','-json'),('workspace','show'),('state','pull')),'Unexpected Terraform operation')
        return call(label,['terraform','-chdir='+str(tf),*args])
    try:
        version=json.loads(terraform('version','version','-json'))
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
            and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0','Pinned Terraform/provider differs')
        require(terraform('workspace','workspace','show').strip()==b'default','Workspace differs')
        identity=aws('identity','sts','get-caller-identity')
        require(identity['Account']==account and identity['Arn']==owner['Arn'],'Current operator differs')
        p.verify_head(latest,h('state-head-before'),key)
        p.verify_state_same(post,json.loads(terraform('state','state','pull')))
        alarm=aws('alarms','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,'--alarm-types','MetricAlarm','CompositeAlarm')
        report['alarm_states']=verify_alarms(alarm,rows,account,topic)
        verify_dashboard(aws('dashboard','cloudwatch','get-dashboard','--dashboard-name',m.DASH),rows,account)
        response=aws('topic','sns','get-topic-attributes','--topic-arn',topic)
        verify_topic(response,rows,account,topic)
        sub=verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),topic,email,account,response['Attributes'])
        if sub:
            verify_subscription_attributes(aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub),sub,topic,email,account)
        tags(aws('topic-tags','sns','list-tags-for-resource','--resource-arn',topic))
        verify_key(aws('key-alias','kms','describe-key','--key-id',m.ALIAS),rows,account)
        verify_policy(aws('key-policy','kms','get-key-policy','--key-id',kid,'--policy-name','default')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
        rotation=aws('key-rotation','kms','get-key-rotation-status','--key-id',kid)
        require(rotation['KeyRotationEnabled'] is True,'Dedicated KMS rotation disabled')
        tags(aws('key-tags','kms','list-resource-tags','--key-id',kid),'TagKey','TagValue')
        for i,x in enumerate(sorted(alarm['MetricAlarms'],key=lambda x:x['AlarmName'])):
            tags(aws('alarm-tags-'+str(i),'cloudwatch','list-tags-for-resource','--resource-arn',x['AlarmArn']))
        p.verify_head(latest,h('state-head-after'),key)
        guard()
        require(p.m.native.complete_manifest(folder)==manifest and p.m.native.complete_manifest(budget)==bm,'Archived evidence changed')
        report.update(live_monitoring_verified=True,subscription_confirmed=bool(sub),state_unchanged_verified=True)
        print('STAGE 7 MONITORING LIVE CONFIGURATION PASS: three alarms (actions disabled), dashboard, encrypted SNS topic/policy, subscription, dedicated rotating KMS key/alias; exact state unchanged.')
        print('SNS subscription:', 'CONFIRMED' if sub else 'PENDING — confirm the exact Project 1 topic in your inbox.')
        print('Alarm states:',', '.join(k+'='+v for k,v in report['alarm_states'].items()))
        print('No notification sent. Delivery test, enablement, final no-op and formal acceptance remain pending.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat())
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
        (out/'checksums.txt').write_text(''.join(p.digest(f.read_bytes())+'  '+f.name+'\n' for f in sorted(out.iterdir()) if f.is_file() and f.name!='checksums.txt'))


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,'; keep evidence private; do not reapply.',file=sys.stderr)
        sys.exit(1)
