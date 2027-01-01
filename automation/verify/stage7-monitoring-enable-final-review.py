"""Verify reconciled GitHub source, exact successful activation and final no-op.

Read-only AWS/Terraform plan and temporary state lock; never apply or publish.
"""
from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('enable_apply',Path(__file__).with_name('stage7-monitoring-enable-apply.py'))
x=importlib.util.module_from_spec(spec);spec.loader.exec_module(x)
e,d,v,a,m,p,w,require=x.e,x.d,x.v,x.a,x.m,x.p,x.w,x.require
APPLY_NAME='stage7-monitoring-enable-apply-ytxy_jqs'
APPLY_COMMIT='08994b188fc8c233c750adc22d4052e5e2e272db'
APPROVAL='VERIFY-PROJECT1-ALARM-ENABLEMENT-FINAL'
MAX_READS=9
RECONCILED_SHA='f0bc90903fc514bcab8aaa97f5cf89d16d12ae39'
REVIEW_AUTHORIZATION={
    'scope':'one-read-only-project1-alarm-enablement-final-noop','limit_inr':2800,
    'apply_evidence':APPLY_NAME,'cost_review':e.RENEWED_PLAN_AUTHORIZATION,
    'apply_authorized':False,'publish_authorized':False,'forced_alarm_test_authorized':False,'project2_authorized':False,
    'review_deadline_utc':e.RENEWED_PLAN_AUTHORIZATION['review_deadline_utc'],
}


def cost_gate(gate,now,applied,live,cost,*,start=False):
    require(gate==REVIEW_AUTHORIZATION and all(gate[k] is False for k in ('apply_authorized','publish_authorized',
        'forced_alarm_test_authorized','project2_authorized')),'Final read-only review scope differs')
    return e.renewed_deadline(gate['cost_review'],now,applied,live,cost,plan=start)


def historical_source(raw):
    require(raw.count(b'"actions_enabled": true')==3 and b'"actions_enabled": false' not in raw
        and p.m.blob_sha(raw)==RECONCILED_SHA,'Exact reconciled monitoring source differs')
    old=raw.replace(b'"actions_enabled": true',b'"actions_enabled": false')
    require(p.m.blob_sha(old)==m.SOURCE_SHA and e.candidate_source(old)==raw,
        'Historical source/three-flag reconciliation differs')
    return old


def archived_activation(folder,root,plan,pm,pj,show,canonical,before,sub,attrs,candidate,post,latest,
        key,account,owner,inputs,baseline,applied,live,cost):
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-enable-apply-')
    require(folder.name==APPLY_NAME,'Exact successful alarm activation archive required')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','canonical-before','show-approved','identity','state-head-before','state-before',
        'alarms-before','key-alias','key-policy','topic','subscriptions','subscription','apply','state-after',
        'canonical-after','state-head-after','state-old-version','alarms-after')
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','candidate-monitoring.tf.json',
        'approved-alarm-enablement.tfplan','results.json'}
    require(set(manifest)==common|{k+s for k in labels for s in ('.stdout','.stderr')},
        'Successful activation evidence inventory differs')
    j=json.loads((folder/'results.json').read_text());marker=root/x.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==APPLY_COMMIT and j.get('plan_evidence')==plan.name
        and j.get('plan_manifest_sha256')==p.digest((plan/'checksums.txt').read_bytes())
        and j.get('plan_sha256')==pm['alarm-enablement.tfplan']==manifest['approved-alarm-enablement.tfplan']
        and j.get('candidate_sha256')==p.digest(candidate)==manifest['candidate-monitoring.tf.json']
        and (folder/'candidate-monitoring.tf.json').read_bytes()==candidate
        and j.get('cost_authorization')==x.APPLY_AUTHORIZATION and j.get('aws_reads')==11 and j.get('publish_calls')==0
        and all(j.get(k) is True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','live_alarms_enabled'))
        and all(j.get(k) is False for k in ('cloudwatch_delivery_verified','final_noop','formal_acceptance','source_reconciled'))
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and b'Apply complete! Resources: 0 added, 3 changed, 0 destroyed.' in (folder/'apply.stdout').read_bytes(),
        'Exact successful activation journal differs')
    stamp=a.utc(j['observed_at_utc']);plan_stamp=a.utc(pj['observed_at_utc'])
    require(plan_stamp<=stamp,'Activation chronology differs')
    x.cost_gate(x.APPLY_AUTHORIZATION,stamp,applied.name,live.name,cost)
    a.fresh(plan/'alarm-enablement.tfplan',show,pj['observed_at_utc'],stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');oldversion=v.read_json(plan,'version')
    require(version['terraform_version']==oldversion['terraform_version']
        and version['provider_selections']==oldversion['provider_selections'] and (folder/'workspace.stdout').read_bytes().strip()==b'default',
        'Archived activation tools/workspace differ')
    ident=read('identity')
    require(ident['Account']==account and ident['Arn']==owner['Arn'] and read('canonical-before')==canonical
        and read('show-approved')==show,'Archived activation plan/state/operator differs')
    p.verify_state_same(before,read('state-before'));p.verify_head(latest,read('state-head-before'),key)
    rows=w.state_rows(post);topic=rows[e.TOPIC_ADDRESS]['arn']
    x.live_alarms(read('alarms-before'),rows,account,topic,False,require_ok=True)
    v.verify_key(read('key-alias'),rows,account)
    v.verify_policy(read('key-policy')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
    response=read('topic');v.verify_topic(response,rows,account,topic)
    email=inputs[m.EMAIL]
    require(v.verify_subscription(read('subscriptions'),topic,email,account,response['Attributes'])==sub,'Archived confirmed subscriber differs')
    live_attrs=read('subscription');v.verify_subscription_attributes(live_attrs,sub,topic,email,account)
    e.verify_plan(show,canonical,baseline,inputs,sub,live_attrs['Attributes'])
    after=read('state-after');after_canonical=read('canonical-after');x.verify_post(before,after,show,after_canonical)
    newhead=read('state-head-after');p.verify_head(newhead,newhead,key)
    require(newhead['VersionId']!=latest['VersionId'],'Archived protected state version differs')
    p.verify_head(latest,read('state-old-version'),key)
    require(j['alarm_states']==x.live_alarms(read('alarms-after'),rows,account,topic,True),'Archived enabled alarm states differ')
    return folder,manifest,after,after_canonical,newhead,sub


def verify_noop(plan,canonical,inputs,sub,subscription_attributes):
    require(plan.get('complete') is True and plan.get('errored') is False and not plan.get('deferred_changes')
        and not plan.get('action_invocations') and plan.get('variables')=={k:{'value':v} for k,v in inputs.items()},
        'Final plan incomplete or unexpected variable/action')
    original=e.state_values(canonical);refreshed=deepcopy(original);seen=set()
    require(all(original[addr].get('actions_enabled') is True for addr in e.ALARMS),'Archived enabled alarms differ')
    for row in plan.get('resource_drift',[]):
        addr=row['address'];c=row['change'];before=c['before'];after=c['after']
        require(addr in original and addr not in seen and row.get('mode')=='managed' and c['actions']==['update']
            and before==original[addr] and isinstance(after,dict) and not c.get('replace_paths') and not c.get('importing')
            and not e.any_unknown(c.get('after_unknown')),'Unexpected final refresh drift: '+addr)
        delta=e.changed(before,after)
        if addr in e.ALARMS:
            require(bool(delta) and delta<=e.EMPTY_ACTIONS and before['actions_enabled'] is after['actions_enabled'] is True
                and all(k in before and k in after and before[k] in (None,[]) and after[k] in (None,[]) for k in delta),
                'Alarm refresh is not equivalent empty action representation')
        elif addr==p.ADD:
            require(bool(delta) and delta<={'metrics','tags'}
                and all(k in before and k in after and before[k] in (None,[] if k=='metrics' else {})
                    and after[k] in (None,[] if k=='metrics' else {}) for k in delta),'Budget refresh differs')
        elif addr==e.TOPIC_ADDRESS:
            require(delta=={'policy'},'Topic refresh differs')
            v.verify_policy(before['policy'],original[e.POLICY_ADDRESS]['policy'])
            v.verify_policy(after['policy'],original[e.POLICY_ADDRESS]['policy'])
        elif addr=='aws_sns_topic_subscription.stage7_email':
            require(delta=={'confirmation_was_authenticated'} and before['arn']==after['arn']==sub
                and before['pending_confirmation'] is after['pending_confirmation'] is False
                and type(after['confirmation_was_authenticated']) is bool
                and subscription_attributes.get('ConfirmationWasAuthenticated')==str(after['confirmation_was_authenticated']).lower(),
                'Confirmed subscription metadata differs')
        else:raise ValueError('Unexpected final refresh drift: '+addr)
        seen.add(addr);refreshed[addr]=after
    rows=w.managed(plan)
    require(set(rows)==set(original) and len(rows)==74,'Final plan inventory differs')
    for addr,c in rows.items():
        require(c['actions']==['no-op'] and c['before']==refreshed[addr]==c['after']
            and not c.get('replace_paths') and not c.get('importing') and not e.any_unknown(c.get('after_unknown')),
            'Final plan contains actual change: '+addr)
    require(all(r['change']['actions'] in (['no-op'],['read']) for r in plan['resource_changes'] if r['mode']!='managed')
        and not any(r.get('previous_address') or r.get('deposed') for r in plan['resource_changes'])
        and all(c['actions']==['no-op'] for c in plan.get('output_changes',{}).values()),'Unexpected data/output/resource move')
    return sorted(seen)


def main():
    require(len(sys.argv)==9,'Usage: stage7-monitoring-enable-final-review.py STAGE6 BUDGET APPLY LIVE DELIVERY RECEIPT ENABLE_PLAN ENABLE_APPLY')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    budget,bm,baseline,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    candidate=(repo/m.SOURCE).read_bytes();old=historical_source(candidate)
    applied,am,_,inputs,expected,post,latest,cost=v.archived_apply(Path(sys.argv[3]),root,budget,baseline,base_inputs,state,head,
        backend_raw,key,account,owner,old)
    live,lm,archived_sub=d.verify_live_archive(Path(sys.argv[4]),root,applied,post,latest,account,owner,key,inputs[m.EMAIL])
    delivery,dm,receipt,rm=e.archive_delivery(Path(sys.argv[5]),Path(sys.argv[6]),root,applied,live,post,latest,key,account,owner,inputs,archived_sub,cost)
    def check(*,start=False):return cost_gate(REVIEW_AUTHORIZATION,now(),applied.name,live.name,cost,start=start)
    gross,reserve=check(start=True)
    archives=((budget,bm),(applied,am),(live,lm),(delivery,dm),(receipt,rm))
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git source check failed');return r.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and set(git('diff','--name-only',p.BASE,'HEAD','--',rel).splitlines())=={p.SOURCE,m.SOURCE}
            and git('diff','--name-only',x.PLAN_COMMIT,'HEAD','--',rel)==m.SOURCE
            and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA
            and (repo/m.SOURCE).read_bytes()==candidate and historical_source(candidate)==old,
            'Tracked source is not the exact three-flag reconciliation')
        tracked={Path(z).name for z in git('ls-files','--',rel+'/').splitlines() if str(Path(z).parent)==rel and z.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={z.name for z in tf.iterdir() if z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/z).is_file() and not (tf/z).is_symlink() for z in actual)
            and not any(z.name in ('terraform.tfvars','terraform.tfvars.json') or z.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for z in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists(),'Source, provider, input override or backend differs')
        return {z:p.digest((tf/z).read_bytes()) for z in actual}
    hashes=guard();historical_hashes={**hashes,Path(m.SOURCE).name:p.digest(old)}
    plan_folder=p.m.scope.checked_folder(Path(sys.argv[7]),root,'stage7-monitoring-enable-plan-')
    plan_stamp=a.utc(json.loads((plan_folder/'results.json').read_text())['observed_at_utc'])
    plan,pm,pj,show,canonical,before,sub,attrs=x.check_completed(plan_folder,root,archives,historical_hashes,candidate,backend_raw,
        baseline,inputs,post,latest,key,account,owner,archived_sub,applied,live,cost,plan_stamp)
    act,actm,after,aftercanonical,newhead,sub=archived_activation(Path(sys.argv[8]),root,plan,pm,pj,show,canonical,before,sub,attrs,
        candidate,post,latest,key,account,owner,inputs,baseline,applied,live,cost)
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('Read only final review: reconciled 3 flags, 74 existing identities, 9 direct scoped metadata reads plus two state pulls and one Terraform plan/temporary lock.')
    print('No apply, publish, forced alarm state, deployment or Project 2. Existing normal alarm notifications remain enabled.')
    print('INR 2800 review: gross including uncertainty',gross,'plus shared reserve',reserve,'; expires',REVIEW_AUTHORIZATION['review_deadline_utc'],'UTC.')
    require(input('Type '+APPROVAL+' to approve final read-only plan: ').strip()==APPROVAL,'Owner declined final review')
    check(start=True);guard()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-enable-final-review-',dir=root));print('Private review evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(inputs,indent=2)+'\n')
    saved=out/'final-noop.tfplan';calls=0
    report={'source_commit':git('rev-parse','HEAD'),'source_sha256':p.digest(candidate),'apply_evidence':act.name,
        'apply_manifest_sha256':p.digest((act/'checksums.txt').read_bytes()),'plan_evidence':plan.name,
        'review_authorization':REVIEW_AUTHORIZATION,'source_reconciled':True,'final_noop':False,'state_unchanged_verified':False,
        'live_alarms_enabled':False,'cloudwatch_delivery_verified':False,'formal_acceptance':False,'aws_mutations':False,'publish_calls':0}
    rows=w.state_rows(after);topic=rows[e.TOPIC_ADDRESS]['arn'];kid=rows['aws_kms_key.stage7_alerts']['key_id']
    def call(label,args,timeout=120):
        check()
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        require(r.returncode==0,label+' failed or changes detected; no apply; preserve evidence')
        return r.stdout
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1
        require(calls<=MAX_READS and (service,op) in d.OPERATIONS,'Unexpected AWS operation')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def h(label):return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    def terraform(label,args,timeout=120):
        require(args in (['version','-json'],['workspace','show'],['state','pull'],['show','-json',str(act/'state-after.stdout')],
            ['show','-json',str(saved)],['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
                '-var-file='+str(varfile),'-out='+str(saved)]),'Unexpected Terraform command')
        return call(label,['terraform','-chdir='+str(tf),*args],timeout)
    try:
        version=json.loads(terraform('version',['version','-json']));oldversion=v.read_json(act,'version')
        require(version['terraform_version']==oldversion['terraform_version'] and version['provider_selections']==oldversion['provider_selections']
            and terraform('workspace',['workspace','show']).strip()==b'default','Tools/workspace differ')
        require(json.loads(terraform('canonical-after',['show','-json',str(act/'state-after.stdout')]))==aftercanonical,'Archived state redecode differs')
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
        p.verify_head(newhead,h('state-head-before'),key)
        current=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(after,current)
        report['alarm_states']=x.live_alarms(aws('alarms','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,
            '--alarm-types','MetricAlarm','CompositeAlarm'),rows,account,topic,True)
        report['live_alarms_enabled']=True
        v.verify_key(aws('key-alias','kms','describe-key','--key-id',m.ALIAS),rows,account)
        v.verify_policy(aws('key-policy','kms','get-key-policy','--key-id',kid,'--policy-name','default')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
        response=aws('topic','sns','get-topic-attributes','--topic-arn',topic);v.verify_topic(response,rows,account,topic)
        email=inputs[m.EMAIL]
        require(v.verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),topic,email,account,response['Attributes'])==sub,
            'Confirmed subscriber differs')
        live_attrs=aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub)
        v.verify_subscription_attributes(live_attrs,sub,topic,email,account)
        require(guard()==hashes,'Source changed')
        check(start=True)
        terraform('plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
            '-var-file='+str(varfile),'-out='+str(saved)],360)
        final=json.loads(terraform('show',['show','-json',str(saved)]))
        report['reviewed_metadata_drift']=verify_noop(final,aftercanonical,inputs,sub,live_attrs['Attributes'])
        p.verify_state_same(current,json.loads(terraform('state-after',['state','pull'])))
        p.verify_head(newhead,h('state-head-after'),key)
        require(guard()==hashes and p.m.native.complete_manifest(act)==actm and p.m.native.complete_manifest(plan)==pm
            and all(p.m.native.complete_manifest(f)==mf for f,mf in archives),'Source or evidence changed')
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=74)
        print('STAGE 7 MONITORING FINAL NO-OP PASS: tracked three flags enabled; 74 managed no-ops; state unchanged.')
        print('CloudWatch-origin notification delivery, remaining Stage 7 controls and formal acceptance are still pending.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',exc,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
