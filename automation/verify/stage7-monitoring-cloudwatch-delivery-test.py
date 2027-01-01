"""One approved CloudWatch-origin alarm test, no application fault or Terraform apply.

Check direct actions and conservative default-bus rule disjointness before the
single SetAlarmState. Never force a reset or retry an attempted state change.
"""
from datetime import datetime, timedelta, timezone
import getpass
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

spec=importlib.util.spec_from_file_location('final_review',Path(__file__).with_name('stage7-monitoring-enable-final-review.py'))
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
x,e,d,v,a,m,p,w,require=f.x,f.e,f.d,f.v,f.a,f.m,f.p,f.w,f.require
FINAL_NAME='stage7-monitoring-enable-final-review-0f5p2125'
FINAL_COMMIT='b5e3142556d9dcdba93d22e68858d8ae991ba0d7'
ALARM='project1-target-5xx'
ALARM_ADDR='aws_cloudwatch_metric_alarm.stage7_target_5xx'
APPROVAL='TEST-PROJECT1-CLOUDWATCH-ALARM-EMAIL'
MARKER='stage7-monitoring-cloudwatch-delivery-attempt.lock'
MAX_READS=13
REASON_PREFIX='PROJECT1 CONTROLLED DELIVERY TEST ONLY - NOT A REAL INCIDENT - CODE '
RULE_QUERY='{Rules:Rules[].{State:State,EventPattern:EventPattern,ScheduleExpression:ScheduleExpression},NextToken:NextToken}'
AUTHORIZATION={
    'owner_approved':True,'scope':'one-project1-target-5xx-temporary-alarm-notification-test',
    'limit_inr':2800,'final_review_evidence':FINAL_NAME,'cost_review':e.RENEWED_PLAN_AUTHORIZATION,
    'apply_authorized':False,'direct_publish_authorized':False,'forced_reset_authorized':False,
    'project2_authorized':False,'one_default_bus_rule_metadata_read':True,'one_exact_alarm_parent_metadata_read':True,
    'review_deadline_utc':e.RENEWED_PLAN_AUTHORIZATION['review_deadline_utc'],
}
LABELS=('identity','state-head-before','state-before','alarms-before','key-alias','key-policy','topic',
    'subscriptions','subscription','alarm-parents','default-bus-rules','set-alarm-state','state-after','state-head-after',
    'alarms-after','state-history')


def cost_gate(gate,now,applied,live,cost,*,start=False):
    require(gate==AUTHORIZATION and all(gate[k] is False for k in ('apply_authorized','direct_publish_authorized',
        'forced_reset_authorized','project2_authorized')),'Separate one-test cost scope differs')
    gross,reserve=e.renewed_deadline(gate['cost_review'],now,applied,live,cost)
    if start:
        require((a.utc(gate['review_deadline_utc'])-now).total_seconds()>=300,'Less than five minutes remain; no test')
    return gross,reserve


def strict_json(s):
    def unique(pairs):
        result={}
        for k,z in pairs:
            require(k not in result,'Duplicate event pattern key; cannot prove disjointness');result[k]=z
        return result
    return json.loads(s,object_pairs_hook=unique)


def excludes(values,possibles):
    # Only mandatory exact literal comparisons prove exclusion. Wildcards,
    # anything-but, prefix, numeric, exists and other operators remain unknown.
    return isinstance(values,list) and bool(values) and all(isinstance(z,str) for z in values) and not set(values)&set(possibles)


def rule_disjoint(pattern,alarm_arn):
    require(isinstance(pattern,dict),'Malformed event pattern')
    sources={'aws.cloudwatch','aws.monitoring','aws.cloudtrail'}
    if excludes(pattern.get('source'),sources):return True
    # Treat unknown/dotted paths conservatively. Only top-level exact fields
    # are used; no inference from detail properties or compound operators.
    # Both ALARM and subsequent metric recovery events, including the
    # CloudTrail management API event, must be excluded. Never infer from a
    # guessed reason, timestamp or state. Unknown/nested operators fail closed.
    state_disjoint=(excludes(pattern.get('detail-type'),{'CloudWatch Alarm State Change'})
        or excludes(pattern.get('resources'),{alarm_arn}))
    api_disjoint=excludes(pattern.get('detail-type'),{'AWS API Call via CloudTrail'})
    return state_disjoint and api_disjoint


def verify_rules(response,alarm_arn):
    require(isinstance(response,dict) and not response.get('NextToken') and isinstance(response.get('Rules'),list)
        and len(response['Rules'])<=100,'Default bus rule inventory incomplete; no forced test')
    enabled=0
    for rule in response['Rules']:
        require(rule.get('State') in ('DISABLED','ENABLED','ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS'),
            'Unknown EventBridge rule state; no forced test')
        if rule['State']=='DISABLED':continue
        enabled+=1
        pattern=rule.get('EventPattern')
        if not pattern:
            require(bool(rule.get('ScheduleExpression')),'Enabled rule has no recognized pattern or schedule; no test')
            continue
        require(rule_disjoint(strict_json(pattern),alarm_arn),
            'Enabled default-bus rule could match test or recovery event; no forced alarm test')
    return enabled


def verify_no_parents(response):
    require(isinstance(response,dict) and not response.get('NextToken')
        and response.get('CompositeAlarms')==[] and response.get('MetricAlarms',[])==[]
        and response.get('LogAlarms',[])==[],
        'Composite alarm dependency or incomplete parent check; no forced test')


def no_attempt(root):
    require(not (root/MARKER).exists() and not (root/MARKER).is_symlink(),'Prior CloudWatch test attempt exists; never re-trigger')
    for folder in root.glob('stage7-monitoring-cloudwatch-delivery-test-*'):
        require(folder.is_dir() and not folder.is_symlink(),'Ambiguous CloudWatch test evidence')
        j=folder/'results.json'
        require(j.is_file() and not j.is_symlink() and json.loads(j.read_text()).get('test_attempted') is False,
            'Prior or uncertain CloudWatch test attempt; never re-trigger')


def verify_final(folder,root,act,actm,after,canonical,newhead,sub,inputs,key,account,owner,candidate,plan,applied,live,cost):
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-enable-final-review-')
    require(folder.name==FINAL_NAME,'Exact successful final no-op evidence required')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','canonical-after','identity','state-head-before','state-before','alarms','key-alias','key-policy',
        'topic','subscriptions','subscription','plan','show','state-after','state-head-after')
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','final-noop.tfplan','results.json'}
    require(set(manifest)==common|{k+s for k in labels for s in ('.stdout','.stderr')},'Final no-op evidence inventory differs')
    j=json.loads((folder/'results.json').read_text())
    require(j.get('source_commit')==FINAL_COMMIT and j.get('source_sha256')==p.digest(candidate)
        and j.get('apply_evidence')==act.name and j.get('apply_manifest_sha256')==p.digest((act/'checksums.txt').read_bytes())
        and j.get('plan_evidence')==plan.name and j.get('review_authorization')==f.REVIEW_AUTHORIZATION
        and j.get('aws_reads')==9 and j.get('publish_calls')==0 and j.get('managed_noops')==74
        and all(j.get(k) is True for k in ('source_reconciled','final_noop','state_unchanged_verified','live_alarms_enabled'))
        and all(j.get(k) is False for k in ('cloudwatch_delivery_verified','formal_acceptance','aws_mutations'))
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and (folder/'final-noop.tfplan').stat().st_size>0,'Completed final no-op journal differs')
    stamp=a.utc(j['observed_at_utc'])
    require(a.utc(json.loads((act/'results.json').read_text())['observed_at_utc'])<=stamp,'Final no-op chronology differs')
    f.cost_gate(f.REVIEW_AUTHORIZATION,stamp,applied.name,live.name,cost)
    read=lambda label:v.read_json(folder,label)
    version=read('version');oldversion=v.read_json(act,'version');ident=read('identity')
    require(version['terraform_version']==oldversion['terraform_version']
        and version['provider_selections']==oldversion['provider_selections']
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and ident['Account']==account and ident['Arn']==owner['Arn'] and read('canonical-after')==canonical,
        'Final tools, operator or canonical state differs')
    p.verify_state_same(after,read('state-before'));p.verify_state_same(after,read('state-after'))
    p.verify_head(newhead,read('state-head-before'),key);p.verify_head(newhead,read('state-head-after'),key)
    rows=w.state_rows(after);topic=rows[e.TOPIC_ADDRESS]['arn']
    require(j.get('alarm_states')==x.live_alarms(read('alarms'),rows,account,topic,True),'Final live alarm evidence differs')
    v.verify_key(read('key-alias'),rows,account)
    v.verify_policy(read('key-policy')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
    response=read('topic');v.verify_topic(response,rows,account,topic)
    require(v.verify_subscription(read('subscriptions'),topic,inputs[m.EMAIL],account,response['Attributes'])==sub,'Final subscriber differs')
    attrs=read('subscription');v.verify_subscription_attributes(attrs,sub,topic,inputs[m.EMAIL],account)
    require(j.get('reviewed_metadata_drift')==f.verify_noop(read('show'),canonical,inputs,sub,attrs['Attributes']),
        'Final exact no-op plan differs')
    return folder,manifest


def history_verified(response,reason,start,end):
    require(isinstance(response,dict) and not response.get('NextToken') and isinstance(response.get('AlarmHistoryItems'),list)
        and len(response['AlarmHistoryItems'])<=100,'Alarm history incomplete')
    matches=[]
    for row in response['AlarmHistoryItems']:
        require(row.get('AlarmName')==ALARM and row.get('HistoryItemType')=='StateUpdate','Unexpected alarm history row')
        stamp=a.utc(row['Timestamp'])
        require(start<=stamp<=end,'Unexpected alarm history timestamp')
        z=json.loads(row['HistoryData']);new=z.get('newState',{});old=z.get('oldState',{})
        if new.get('stateReason')==reason:
            require(new.get('stateValue')=='ALARM' and old.get('stateValue')=='OK','Exact test history transition differs')
            matches.append(row)
    require(len(matches)<=1,'Ambiguous duplicate test transition')
    return bool(matches)


def receipt(folder,root):
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-cloudwatch-delivery-test-')
    manifest=p.m.native.complete_manifest(folder);j=json.loads((folder/'results.json').read_text());marker=root/MARKER
    require(set(manifest)=={'terraform-cli.tfrc','results.json'}|{k+s for k in LABELS for s in ('.stdout','.stderr')}
        and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('alarm_name')==ALARM and j.get('cost_authorization')==AUTHORIZATION
        and j.get('aws_reads')==MAX_READS and j.get('set_alarm_state_calls')==1 and j.get('direct_publish_calls')==0
        and all(j.get(k) is True for k in ('test_attempted','test_accepted','state_unchanged_verified','default_bus_disjointness_verified','no_composite_parents_verified'))
        and all(j.get(k) is False for k in ('cloudwatch_delivery_verified','formal_acceptance','forced_reset_attempted'))
        and isinstance(j.get('history_verified'),bool) and isinstance(j.get('returned_to_ok'),bool)
        and re.fullmatch(r'[0-9a-f]{64}',j.get('receipt_code_sha256','')),'Complete successful one-test evidence required')
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('Check your confirmed monitoring email/spam for ALARM: project1-target-5xx and PROJECT1 CONTROLLED DELIVERY TEST ONLY.')
    print('Paste only the 16-character CODE from the REASON in that email; not a link or token. Enter to defer. Never repeat test.')
    code=getpass.getpass('CloudWatch email code (hidden): ').strip()
    if not code:
        print('Receipt pending. Run this script --receipt with the private test evidence path when email arrives. Do not re-trigger.');return
    require(d.match_code(code,j['receipt_code_sha256']),'Email code mismatch; no receipt verified, never re-trigger')
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-cloudwatch-delivery-receipt-',dir=root))
    d.seal(out,{'test_evidence':folder.name,'test_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'receipt_code_sha256':j['receipt_code_sha256'],'private_owner_code_match':True,'cloudwatch_delivery_verified':True,
        'history_verified':j['history_verified'],'returned_to_ok':j['returned_to_ok'],'formal_acceptance':False,
        'aws_reads':0,'set_alarm_state_calls':0,'observed_at_utc':datetime.now(timezone.utc).isoformat()})
    print('Private receipt evidence directory:',out)
    print('STAGE 7 CLOUDWATCH-ORIGIN EMAIL DELIVERY PASS: exact owner code verified.')
    print('Test state history observed:',j['history_verified'],'| sampled return to OK:',j['returned_to_ok'])
    if not j['history_verified'] or not j['returned_to_ok']:
        print('History or natural restoration remains pending; read-only follow-up only, never re-trigger or force reset.')


def main():
    root=Path.home()/'.local/share/project1-security'
    if len(sys.argv)==3 and sys.argv[1]=='--receipt':receipt(Path(sys.argv[2]),root);return
    require(len(sys.argv)==10,'Usage: stage7-monitoring-cloudwatch-delivery-test.py STAGE6 BUDGET APPLY LIVE DELIVERY RECEIPT ENABLE_PLAN ENABLE_APPLY FINAL_REVIEW')
    now=lambda:datetime.now(timezone.utc);no_attempt(root)
    budget,bm,baseline,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    candidate=(repo/m.SOURCE).read_bytes();old=f.historical_source(candidate)
    applied,am,_,inputs,expected,post,latest,cost=v.archived_apply(Path(sys.argv[3]),root,budget,baseline,base_inputs,state,head,
        backend_raw,key,account,owner,old)
    live,lm,archived_sub=d.verify_live_archive(Path(sys.argv[4]),root,applied,post,latest,account,owner,key,inputs[m.EMAIL])
    delivery,dm,receipt_folder,rm=e.archive_delivery(Path(sys.argv[5]),Path(sys.argv[6]),root,applied,live,post,latest,key,account,owner,inputs,archived_sub,cost)
    def check(*,start=False):return cost_gate(AUTHORIZATION,now(),applied.name,live.name,cost,start=start)
    gross,reserve=check(start=True)
    archives=((budget,bm),(applied,am),(live,lm),(delivery,dm),(receipt_folder,rm))
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git source check failed');return r.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and not git('diff','--name-only',FINAL_COMMIT,'HEAD','--',rel)
            and (repo/m.SOURCE).read_bytes()==candidate and f.historical_source(candidate)==old
            and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA,'Exact reconciled workload source differs')
        tracked={Path(z).name for z in git('ls-files','--',rel+'/').splitlines() if str(Path(z).parent)==rel and z.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={z.name for z in tf.iterdir() if z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/z).is_file() and not (tf/z).is_symlink() for z in actual)
            and not any(z.name in ('terraform.tfvars','terraform.tfvars.json') or z.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for z in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Source/input/backend differs')
        return {z:p.digest((tf/z).read_bytes()) for z in actual}
    hashes=guard();historical_hashes={**hashes,Path(m.SOURCE).name:p.digest(old)}
    plan_folder=p.m.scope.checked_folder(Path(sys.argv[7]),root,'stage7-monitoring-enable-plan-')
    plan_stamp=a.utc(json.loads((plan_folder/'results.json').read_text())['observed_at_utc'])
    plan,pm,pj,show,canonical,before,sub,attrs=x.check_completed(plan_folder,root,archives,historical_hashes,candidate,backend_raw,
        baseline,inputs,post,latest,key,account,owner,archived_sub,applied,live,cost,plan_stamp)
    act,actm,after,aftercanonical,newhead,sub=f.archived_activation(Path(sys.argv[8]),root,plan,pm,pj,show,canonical,before,sub,attrs,
        candidate,post,latest,key,account,owner,inputs,baseline,applied,live,cost)
    final,finalm=verify_final(Path(sys.argv[9]),root,act,actm,after,aftercanonical,newhead,sub,inputs,key,account,owner,candidate,plan,applied,live,cost)
    rows=w.state_rows(after);topic=rows[e.TOPIC_ADDRESS]['arn'];kid=rows['aws_kms_key.stage7_alerts']['key_id']
    require(rows[ALARM_ADDR]['alarm_name']==ALARM and rows[ALARM_ADDR]['actions_enabled'] is True
        and rows[ALARM_ADDR]['alarm_actions']==[topic],'Exact test alarm state/action differs')
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('ONE temporary Project 1 target-5xx alarm test; no real target failures, direct SNS publish, forced reset, Terraform apply or Project 2 change.')
    print('One default EventBridge bus metadata read and one exact alarm parent read. No rule targets read or changed.')
    print('If a possible rule matches, any alarm is not OK, or preflight differs, STOP before test.')
    print('Up to 13 direct metadata reads and two state pulls plus one SetAlarmState; notification/KMS/API usage may be metered.')
    print('INR 2800 allowance: gross including uncertainty',gross,'plus reserve',reserve,'; expires',AUTHORIZATION['review_deadline_utc'],'UTC.')
    require(input('Type '+APPROVAL+' to authorize one temporary alarm test: ').strip()==APPROVAL,'Owner declined test')
    check(start=True);guard();no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-cloudwatch-delivery-test-',dir=root));print('Private alarm test evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    code=secrets.token_hex(8);reason=REASON_PREFIX+code
    report={'source_commit':git('rev-parse','HEAD'),'final_review_evidence':final.name,
        'final_review_manifest_sha256':p.digest((final/'checksums.txt').read_bytes()),'alarm_name':ALARM,
        'cost_authorization':AUTHORIZATION,'receipt_code_sha256':p.digest(code.encode()),
        'test_attempted':False,'test_accepted':False,'default_bus_disjointness_verified':False,'no_composite_parents_verified':False,'state_unchanged_verified':False,
        'cloudwatch_delivery_verified':False,'history_verified':False,'returned_to_ok':False,'forced_reset_attempted':False,
        'formal_acceptance':False,'set_alarm_state_calls':0,'direct_publish_calls':0}
    calls=0
    def save():(out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    def call(label,args,timeout=120):
        check()
        result=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(result.stdout);(out/(label+'.stderr')).write_bytes(result.stderr)
        require(result.returncode==0,label+' failed; preserve evidence, never repeat attempted test')
        return result.stdout
    flags=['--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate','--color','off','--cli-connect-timeout','10','--cli-read-timeout','20']
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1
        require(calls<=MAX_READS and (service,op) in d.OPERATIONS|{('events','list-rules'),('cloudwatch','describe-alarm-history')},'Unexpected AWS read')
        return json.loads(call(label,['aws',service,op,*args,*flags],60))
    def h(label):return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    def state_pull(label):return json.loads(call(label,['terraform','-chdir='+str(tf),'state','pull']))
    def alarms(label,ok=False):return x.live_alarms(aws(label,'cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,
        '--alarm-types','MetricAlarm','CompositeAlarm'),rows,account,topic,True,require_ok=ok)
    save()
    try:
        check(start=True)
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
        p.verify_head(newhead,h('state-head-before'),key);current=state_pull('state-before');p.verify_state_same(after,current)
        v.verify_key(aws('key-alias','kms','describe-key','--key-id',m.ALIAS),rows,account)
        v.verify_policy(aws('key-policy','kms','get-key-policy','--key-id',kid,'--policy-name','default')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
        response=aws('topic','sns','get-topic-attributes','--topic-arn',topic);v.verify_topic(response,rows,account,topic)
        require(v.verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),
            topic,inputs[m.EMAIL],account,response['Attributes'])==sub,'Confirmed subscriber differs')
        v.verify_subscription_attributes(aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub),sub,topic,inputs[m.EMAIL],account)
        arn=f'arn:aws:cloudwatch:{p.REGION}:{account}:alarm:{ALARM}'
        verify_no_parents(aws('alarm-parents','cloudwatch','describe-alarms','--parents-of-alarm-name',ALARM))
        report['no_composite_parents_verified']=True
        report['enabled_default_bus_rules_reviewed']=verify_rules(aws('default-bus-rules','events','list-rules','--event-bus-name','default',
            '--query',RULE_QUERY),arn)
        report['default_bus_disjointness_verified']=True
        require(guard()==hashes and p.m.native.complete_manifest(final)==finalm
            and p.m.native.complete_manifest(act)==actm and p.m.native.complete_manifest(plan)==pm
            and all(p.m.native.complete_manifest(z)==mf for z,mf in archives),'Source or prior evidence changed')
        alarms('alarms-before',True)
        check(start=True);start=now()-timedelta(seconds=5)
        with os.fdopen(os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as lock:
            lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
        report.update(test_attempted=True,set_alarm_state_calls=1,test_start_utc=start.isoformat());save()
        print('Preflight PASS. Requesting one temporary test alarm state; never retry.',flush=True)
        result=call('set-alarm-state',['aws','cloudwatch','set-alarm-state','--alarm-name',ALARM,'--state-value','ALARM',
            '--state-reason',reason,*flags],60)
        require(result.strip() in (b'',b'{}'),'Unexpected state command output; never retry')
        report['test_accepted']=True;save()
        p.verify_state_same(current,state_pull('state-after'));p.verify_head(newhead,h('state-head-after'),key)
        report['state_unchanged_verified']=True;save()
        # One fixed delay and one sample only; no automatic polling/reset.
        print('Test request accepted; waiting 30 seconds for normal metric evaluation and history.',flush=True)
        time.sleep(30)
        report['alarm_states_after']=alarms('alarms-after')
        report['returned_to_ok']=report['alarm_states_after'][ALARM]=='OK'
        end=now()
        history=aws('state-history','cloudwatch','describe-alarm-history','--alarm-name',ALARM,'--alarm-types','MetricAlarm',
            '--history-item-type','StateUpdate','--start-date',start.isoformat(),'--end-date',end.isoformat())
        report['history_verified']=history_verified(history,reason,start,end)
        require(guard()==hashes,'Source changed during test')
        print('CLOUDWATCH TEST ACCEPTED: one request, exact Terraform state unchanged.')
        print('Test history observed:',report['history_verified'],'| sampled return to OK:',report['returned_to_ok'])
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)
    receipt(out,root)


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',exc,'; preserve evidence; never retry an attempted CloudWatch test.',file=sys.stderr);sys.exit(1)
