"""Apply exactly one approved, fresh Project 1 alarm-enablement saved plan.

No plan generation, forced alarm-state change, direct publish, release or Project 2.
A durable attempt marker prevents retry even after an uncertain apply.
"""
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

spec=importlib.util.spec_from_file_location('enable_plan',Path(__file__).with_name('stage7-monitoring-enable-plan.py'))
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
d,v,a,m,p,w,require=e.d,e.v,e.a,e.m,e.p,e.w,e.require
PLAN_NAME='stage7-monitoring-enable-plan-t_c1xajt'
PLAN_COMMIT='90a0db4a56314f220b71fbd1e8b26556a5b11a43'
APPROVAL='APPLY-PROJECT1-ALARM-ENABLEMENT'
MARKER='stage7-monitoring-enable-apply-attempt.lock'
MAX_READS=11
APPLY_AUTHORIZATION={
    'owner_approved':True,'scope':'exact-three-project1-alarm-action-updates-only',
    'limit_inr':2800,'plan_evidence':PLAN_NAME,'plan_source_commit':PLAN_COMMIT,
    'cost_review':e.RENEWED_PLAN_AUTHORIZATION,'test_or_publish_authorized':False,
    'project2_authorized':False,'infrastructure_creates_deletes_replacements_authorized':False,
    'review_deadline_utc':e.RENEWED_PLAN_AUTHORIZATION['review_deadline_utc'],
}


def cost_gate(gate,now,applied,live,cost,*,start=False):
    require(gate==APPLY_AUTHORIZATION and gate['plan_evidence']==PLAN_NAME
        and gate['plan_source_commit']==PLAN_COMMIT and gate['limit_inr']==2800
        and all(gate[k] is False for k in ('test_or_publish_authorized','project2_authorized',
            'infrastructure_creates_deletes_replacements_authorized')),
        'Separate exact alarm enablement apply approval differs')
    gross,reserve=e.renewed_deadline(gate['cost_review'],now,applied,live,cost)
    if start:
        require((a.utc(gate['review_deadline_utc'])-now).total_seconds()>=600,
            'Less than ten minutes remain; no apply')
    return gross,reserve


def no_attempt(root):
    require(not (root/MARKER).exists() and not (root/MARKER).is_symlink(),
        'Prior alarm enablement attempt marker exists; inspect evidence, never retry')
    for folder in root.glob('stage7-monitoring-enable-apply-*'):
        require(folder.is_dir() and not folder.is_symlink(),'Unexpected existing attempt path')
        j=folder/'results.json'
        require(j.is_file() and not j.is_symlink() and json.loads(j.read_text()).get('apply_attempted') is False,
            'Uncertain existing apply attempt; preserve evidence, never retry')


def check_completed(folder,root,archives,source_hashes,candidate,backend_raw,baseline,inputs,post,latest,key,
        account,owner,archived_sub,applied,live,cost,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-enable-plan-')
    require(folder.name==PLAN_NAME,'Exact separately approved fresh plan required')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show','alarms',
        'key-alias','key-policy','topic','subscriptions','subscription','plan','show','state-after','state-head-after')
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','candidate-monitoring.tf.json','alarm-enablement.tfplan','results.json'}
    require(set(manifest)==common|{k+s for k in labels for s in ('.stdout','.stderr')},
        'Complete successful fresh plan archive inventory differs')
    j=json.loads((folder/'results.json').read_text())
    saved=folder/'alarm-enablement.tfplan'
    require(j.get('source_commit')==PLAN_COMMIT and j.get('tracked_source_hashes')==source_hashes
        and j.get('candidate_sha256')==p.digest(candidate)==manifest['candidate-monitoring.tf.json']
        and (folder/'candidate-monitoring.tf.json').read_bytes()==candidate
        and j.get('backend_sha256')==p.digest(backend_raw)
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives}
        and j.get('plan_cost_authorization')==e.RENEWED_PLAN_AUTHORIZATION
        and j.get('aws_reads')==9 and j.get('publish_calls')==0 and 'replayed_archive' not in j
        and j.get('plan_verified') is True and j.get('state_unchanged_verified') is True
        and all(j.get(k) is False for k in ('apply_attempted','alarm_actions_enabled','cloudwatch_delivery_verified',
            'formal_acceptance','aws_mutations'))
        and all(j.get(k)==n for k,n in {'update_count':3,'existing_noops':71,'create_count':0,
            'delete_count':0,'replacement_count':0}.items())
        and saved.stat().st_size>0 and j.get('plan_sha256')==manifest[saved.name]
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n',
        'Completed plan journal, exact binary, source or private input differs')
    read=lambda label:v.read_json(folder,label)
    version=read('version')
    require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
        and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default','Archived tools/workspace differ')
    valid=read('validate')
    require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Archived validation differs')
    ident=read('identity')
    require(ident['Account']==account and ident['Arn']==owner['Arn'],'Archived operator differs')
    before=read('state-before');p.verify_state_same(post,before);p.verify_state_same(before,read('state-after'))
    require(j['state_lineage']==before['lineage'] and j['state_serial']==before['serial'],'Archived plan state lineage/serial differs')
    p.verify_head(latest,read('state-head-before'),key);p.verify_head(latest,read('state-head-after'),key)
    rows=w.state_rows(post);canonical=read('state-show');topic=rows[e.TOPIC_ADDRESS]['arn']
    require(set(e.state_values(canonical))==set(rows),'Archived canonical state inventory differs')
    v.verify_alarms(read('alarms'),rows,account,topic)
    v.verify_key(read('key-alias'),rows,account)
    v.verify_policy(read('key-policy')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
    response=read('topic');v.verify_topic(response,rows,account,topic)
    v.verify_policy(response['Attributes']['Policy'],e.state_values(canonical)[e.POLICY_ADDRESS]['policy'])
    email=inputs[m.EMAIL];sub=v.verify_subscription(read('subscriptions'),topic,email,account,response['Attributes'])
    require(sub==archived_sub,'Archived confirmed subscription differs')
    attrs=read('subscription');v.verify_subscription_attributes(attrs,sub,topic,email,account)
    show=read('show');stamp=a.utc(j['observed_at_utc']);plan_stamp=a.utc(show['timestamp'])
    require(plan_stamp<=stamp<=now,'Saved plan chronology differs')
    e.renewed_deadline(e.RENEWED_PLAN_AUTHORIZATION,stamp,applied.name,live.name,cost)
    e.renewed_deadline(e.RENEWED_PLAN_AUTHORIZATION,plan_stamp,applied.name,live.name,cost)
    a.fresh(saved,show,stamp.isoformat(),now)
    drift=e.verify_plan(show,canonical,baseline,inputs,sub,attrs['Attributes'])
    require(j.get('reviewed_metadata_drift')==drift,'Archived plan drift review differs')
    return folder,manifest,j,show,canonical,before,sub,attrs['Attributes']


def verify_post(before,after,show,canonical_after):
    require(before['lineage']==after['lineage'] and after['serial']>before['serial'],'Applied state lineage/serial differs')
    old,new=w.state_rows(before),w.state_rows(after)
    rows=w.managed(show);actual=e.state_values(canonical_after)
    require(len(old)==len(new)==len(rows)==len(actual)==74 and set(old)==set(new)==set(rows)==set(actual),
        'Applied state inventory differs')
    for addr,c in rows.items():
        require(all(new[addr].get(k)==old[addr][k] for k in ('id','arn') if k in old[addr]),'Existing identity changed: '+addr)
        planned=c['after'];observed=actual[addr]
        difference=e.changed(planned,observed)
        if addr in e.ALARMS:
            require(planned['actions_enabled'] is observed['actions_enabled'] is True
                and c['actions']==['update'] and difference<=e.EMPTY_ACTIONS
                and all(k in planned and k in observed and planned[k] in (None,[]) and observed[k] in (None,[])
                        for k in difference),'Applied alarm settings differ: '+addr)
        else:
            require(c['actions']==['no-op'],'Non-alarm planned update')
            # Policy string order is not a policy change. Exact reviewed policy
            # semantics still required; all other attributes are compared.
            if addr==e.TOPIC_ADDRESS and difference=={'policy'}:
                v.verify_policy(observed['policy'],planned['policy'])
            else:require(not difference,'Applied non-alarm state differs: '+addr)
    return actual


def live_alarms(response,rows,account,topic,enabled,*,require_ok=False):
    require(type(enabled) is bool and all(x.get('ActionsEnabled') is enabled for x in response['MetricAlarms']),
        'Live alarm enabled flag differs')
    compatible=deepcopy(response)
    for x in compatible['MetricAlarms']:x['ActionsEnabled']=False
    states=v.verify_alarms(compatible,rows,account,topic)
    if require_ok:
        require(all(s=='OK' for s in states.values()),'Alarm not OK; stop before activation and review state')
    return states


def main():
    require(len(sys.argv)==8,'Usage: stage7-monitoring-enable-apply.py STAGE6 BUDGET APPLY LIVE DELIVERY RECEIPT ENABLE_PLAN')
    now=lambda:datetime.now(timezone.utc)
    root=Path.home()/'.local/share/project1-security'
    no_attempt(root)
    budget,bm,baseline,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    source_raw=(repo/m.SOURCE).read_bytes()
    applied,am,pj,inputs,expected,post,latest,cost=v.archived_apply(Path(sys.argv[3]),root,budget,baseline,base_inputs,state,head,
        backend_raw,key,account,owner,source_raw)
    live,lm,archived_sub=d.verify_live_archive(Path(sys.argv[4]),root,applied,post,latest,account,owner,key,inputs[m.EMAIL])
    delivery,dm,receipt,rm=e.archive_delivery(Path(sys.argv[5]),Path(sys.argv[6]),root,applied,live,post,latest,key,account,owner,inputs,archived_sub,cost)
    def cost_check(*,start=False):return cost_gate(APPLY_AUTHORIZATION,now(),applied.name,live.name,cost,start=start)
    gross,reserve=cost_check(start=True)
    rows=w.state_rows(post);topic=rows[e.TOPIC_ADDRESS]['arn'];kid=rows['aws_kms_key.stage7_alerts']['key_id']
    env={k:x for k,x in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git source check failed');return r.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and set(git('diff','--name-only',p.BASE,'HEAD','--',rel).splitlines())=={p.SOURCE,m.SOURCE}
            and not git('diff','--name-only',PLAN_COMMIT,'HEAD','--',rel)
            and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA
            and p.m.blob_sha((repo/m.SOURCE).read_bytes())==m.SOURCE_SHA,'Tracked workload source changed')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Source, input override or backend differs')
        require((tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Expected initialized flat default-workspace provider installation')
        return {x:p.digest((tf/x).read_bytes()) for x in actual}
    source_hashes=guard();candidate=e.candidate_source(source_raw);archives=((budget,bm),(applied,am),(live,lm),(delivery,dm),(receipt,rm))
    folder,manifest,j,show,canonical,before,sub,attrs=check_completed(Path(sys.argv[7]),root,archives,source_hashes,candidate,backend_raw,
        baseline,inputs,post,latest,key,account,owner,archived_sub,applied,live,cost,now())
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('Apply ONLY: three existing alarm actions false -> true; 71 unchanged. No creates, deletes, replacements, forced alarm test or Project 2.')
    print('Existing confirmed subscriber can receive normal alarm notifications after enablement. No direct test publish.')
    print('INR 2800 review: conservative gross including uncertainty',gross,'plus shared reserve',reserve,'; not a hard cap.')
    print('Up to 11 exact direct metadata reads, state pulls and one saved-plan apply. Cost window ends',APPLY_AUTHORIZATION['review_deadline_utc'],'UTC.')
    print('Tracked source remains disabled until a separate exact three-flag source reconciliation. Do not run other Terraform operations until reconciled.')
    require(input('Type '+APPROVAL+' to authorize exact saved-plan activation: ').strip()==APPROVAL,'Owner declined apply')
    cost_check(start=True);guard();no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-enable-apply-',dir=root));print('Private apply evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    (out/'approved-workload.tfvars.json').write_text(json.dumps(inputs,indent=2)+'\n')
    (out/'candidate-monitoring.tf.json').write_bytes(candidate)
    saved=out/'approved-alarm-enablement.tfplan';original=folder/'alarm-enablement.tfplan';saved.write_bytes(original.read_bytes())
    require(p.digest(saved.read_bytes())==manifest[original.name],'Copied saved plan differs')
    calls=0
    report={'source_commit':git('rev-parse','HEAD'),'plan_evidence':folder.name,'plan_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_sha256':manifest[original.name],'candidate_sha256':p.digest(candidate),'cost_authorization':APPLY_AUTHORIZATION,
        'apply_attempted':False,'apply_returned_zero':False,'apply_succeeded':False,'state_verified':False,'live_alarms_enabled':False,
        'cloudwatch_delivery_verified':False,'final_noop':False,'formal_acceptance':False,'source_reconciled':False,'publish_calls':0}
    def save():
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    def call(label,args,timeout=120):
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        require(r.returncode==0,label+' failed; preserve private evidence, do not retry apply')
        return r.stdout
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1
        require(calls<=MAX_READS and (service,op) in d.OPERATIONS,'Unexpected AWS operation')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def h(label,*args):return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    def alarm(label,enabled,require_ok=False):
        return live_alarms(aws(label,'cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,
            '--alarm-types','MetricAlarm','CompositeAlarm'),rows,account,topic,enabled,require_ok=require_ok)
    save()
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-enable-apply-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in source_hashes:(work/name).write_bytes(candidate if name==Path(m.SOURCE).name else (tf/name).read_bytes())
            (data/'terraform.tfstate').write_bytes(backend_raw)
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            expect_hashes={**source_hashes,Path(m.SOURCE).name:p.digest(candidate)}
            def candidate_guard():
                require(guard()==source_hashes and {x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}==expect_hashes
                    and (data/'terraform.tfstate').read_bytes()==backend_raw
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Candidate/source changed')
            def terraform(label,args,timeout=120):
                require(args in (['version','-json'],['workspace','show'],['state','pull'],['show','-json',str(saved)],
                    ['show','-json',str(folder/'state-before.stdout')],['show','-json',str(out/'state-after.stdout')],
                    ['apply','-input=false','-no-color','-lock-timeout=60s',str(saved)]),'Unexpected Terraform operation')
                return call(label,['terraform','-chdir='+str(work),*args],timeout)
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']));oldversion=v.read_json(folder,'version')
            require(version['terraform_version']==oldversion['terraform_version']
                and version['provider_selections']==oldversion['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Exact tools/workspace differ')
            require(json.loads(terraform('canonical-before',['show','-json',str(folder/'state-before.stdout')]))==canonical,
                'Canonical prior state binary redecode differs')
            decoded=json.loads(terraform('show-approved',['show','-json',str(saved)]))
            require(decoded==show,'Saved plan binary redecode differs');e.verify_plan(decoded,canonical,baseline,inputs,sub,attrs)
            cost_check(start=True);a.fresh(original,show,j['observed_at_utc'],now())
            ident=aws('identity','sts','get-caller-identity')
            require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
            p.verify_head(latest,h('state-head-before'),key)
            current=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(before,current)
            alarm('alarms-before',False,True)
            v.verify_key(aws('key-alias','kms','describe-key','--key-id',m.ALIAS),rows,account)
            v.verify_policy(aws('key-policy','kms','get-key-policy','--key-id',kid,'--policy-name','default')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
            response=aws('topic','sns','get-topic-attributes','--topic-arn',topic);v.verify_topic(response,rows,account,topic)
            email=inputs[m.EMAIL]
            require(v.verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),topic,email,account,response['Attributes'])==sub,
                'Confirmed subscription changed')
            live_attrs=aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub)
            v.verify_subscription_attributes(live_attrs,sub,topic,email,account)
            e.verify_plan(decoded,canonical,baseline,inputs,sub,live_attrs['Attributes'])
            candidate_guard();cost_check(start=True);a.fresh(original,show,j['observed_at_utc'],now())
            require(p.m.native.complete_manifest(folder)==manifest and all(p.m.native.complete_manifest(f)==mfest for f,mfest in archives)
                and p.digest(saved.read_bytes())==manifest[original.name],'Plan or prior evidence changed')
            # Atomic, durable marker before the first possible infrastructure mutation.
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:
                lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            report['apply_attempted']=True;save()
            print('Exact saved plan, fresh state, live alarm OK, confirmed subscriber and cost gates PASS.',flush=True)
            result=terraform('apply',['apply','-input=false','-no-color','-lock-timeout=60s',str(saved)],420)
            report['apply_returned_zero']=True;save()
            require(b'Apply complete! Resources: 0 added, 3 changed, 0 destroyed.' in result,'Apply summary differs; no retry')
            report['apply_succeeded']=True;save()
            after=json.loads(terraform('state-after',['state','pull']))
            canonical_after=json.loads(terraform('canonical-after',['show','-json',str(out/'state-after.stdout')]))
            verify_post(current,after,show,canonical_after)
            newhead=h('state-head-after');p.verify_head(newhead,newhead,key)
            require(newhead['VersionId']!=latest['VersionId'],'New exact protected state version missing')
            p.verify_head(latest,h('state-old-version','--version-id',latest['VersionId']),key)
            report['state_verified']=True;save()
            report['alarm_states']=alarm('alarms-after',True)
            candidate_guard();report['live_alarms_enabled']=True
            print('STAGE 7 ALARM ENABLEMENT APPLY PASS: three action flags enabled, 71 unchanged, 74 identities retained.')
            print('CloudWatch-origin delivery and source reconciliation/final no-op remain pending. Do not run other Terraform operations.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)
        if not report['live_alarms_enabled']:
            print('Journal: attempted',report['apply_attempted'],'| succeeded',report['apply_succeeded'],'| state verified',report['state_verified'])
            print('Do not retry an attempted apply; preserve private evidence.')


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',exc,'; preserve evidence; never retry an attempted apply.',file=sys.stderr);sys.exit(1)
