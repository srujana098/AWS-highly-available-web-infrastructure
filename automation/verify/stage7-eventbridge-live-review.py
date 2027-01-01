"""One separately approved read-only EventBridge live metadata and exact 80-noop verification."""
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

spec=importlib.util.spec_from_file_location('event_reconcile',Path(__file__).with_name('stage7-eventbridge-reconcile.py'))
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
a,g,p,m,e,d,v,w,require=r.a,r.g,r.p,r.m,r.e,r.d,r.v,r.w,r.require
RECONCILE_COMMIT='10aa3f3b7630dbcf6712f84b48b944e742da5787'
APPROVAL='VERIFY-PROJECT1-EVENTBRIDGE-LIVE'
MARKER='stage7-eventbridge-live-review-attempt.txt'
MAX_READS=10
# Explicit owner approval for this read-only review; reuse the same cost
# allowance/deadline. No new reserve, mutation or release is authorized.
REVIEW_AUTHORIZATION={
    'owner_approved':True,'scope':'one-read-only-project1-eventbridge-live-and-noop',
    'apply_evidence':r.APPLY_NAME,'reconcile_commit':RECONCILE_COMMIT,
    'limit_inr':4000,'apply_cost_review':a.FRESH_APPLY_AUTHORIZATION,
    'max_direct_reads':MAX_READS,'managed_noops':80,
    'approved_at_utc':'2027-01-01T12:20:58+00:00',
    'review_deadline_utc':'2027-01-01T12:52:59+00:00',
    'apply_authorized':False,'activate_rule':False,'publish_event':False,
    'deploy_application':False,'project2':False,
}
OPS={('sts','get-caller-identity'),('s3api','head-object'),('events','describe-rule'),
    ('events','list-targets-by-rule'),('kms','describe-key'),('kms','get-key-rotation-status'),
    ('kms','get-key-policy'),('logs','describe-log-groups'),('logs','describe-resource-policies')}

def cost_gate(gate,now,*,start=False):
    require(REVIEW_AUTHORIZATION is not None and gate==REVIEW_AUTHORIZATION,'Exact independent live review approval required')
    require(gate['owner_approved'] is True and gate['scope']=='one-read-only-project1-eventbridge-live-and-noop'
        and gate['apply_evidence']==r.APPLY_NAME and gate['reconcile_commit']==RECONCILE_COMMIT
        and gate['limit_inr']==4000 and gate['apply_cost_review']==a.FRESH_APPLY_AUTHORIZATION
        and gate['max_direct_reads']==MAX_READS and gate['managed_noops']==80
        and all(gate[k] is False for k in ('apply_authorized','activate_rule','publish_event','deploy_application','project2')),
        'Read-only live review scope differs')
    reviewed=a.a.utc(gate['approved_at_utc']);deadline=a.a.utc(gate['review_deadline_utc'])
    require(a.a.utc(a.FRESH_APPLY_AUTHORIZATION['approved_at_utc'])<=reviewed<=now<=deadline
        and deadline==a.a.utc(a.FRESH_APPLY_AUTHORIZATION['review_deadline_utc']),'Live review expired or not independently approved')
    if start:require((deadline-now).total_seconds()>=600,'Less than ten minutes remain; no live review')
    return 3850,150

def state_values(canonical):
    root=canonical['values']['root_module']
    require(not root.get('child_modules'),'Unexpected nested workload state')
    items=[z for z in root['resources'] if z['mode']=='managed']
    values={z['address']:z['values'] for z in items}
    require(len(values)==len(items)==80 and g.NEW<=set(values),'Exact 80-resource canonical state differs')
    return values

def verify_target(response,source,account):
    fields=g.expected_fields(source,account)['aws_cloudwatch_event_target.'+g.NAME]
    require(not response.get('NextToken') and not response.get('nextToken') and isinstance(response.get('Targets'),list)
        and len(response['Targets'])==1,'Incomplete or unexpected EventBridge target inventory')
    target=response['Targets'][0]
    require(target=={'Id':fields['target_id'],'Arn':fields['arn']},'Target differs from exact role-free CloudWatch Logs target')

def verify_key(meta,rotation,policy,canonical,source,account,kid):
    expected=g.expected_fields(source,account)['aws_kms_key.'+g.NAME]
    current=state_values(canonical)['aws_kms_key.'+g.NAME]
    key=meta['KeyMetadata']
    require(key['KeyId']==kid==current['key_id'] and key['Arn']==current['arn']
        and key['AWSAccountId']==account and key['KeyManager']=='CUSTOMER'
        and key['Enabled'] is True and key['KeyState']=='Enabled' and key['KeyUsage']=='ENCRYPT_DECRYPT'
        and key['Description']==expected['description'] and key['Origin']=='AWS_KMS'
        and key.get('KeySpec',key.get('CustomerMasterKeySpec'))=='SYMMETRIC_DEFAULT'
        and not key.get('MultiRegion') and not key.get('DeletionDate'),'Dedicated key alias/metadata differs')
    require(rotation.get('KeyId') in (kid,current['arn']) and rotation['KeyRotationEnabled'] is True
        and not rotation.get('OnDemandRotationStartDate'),'Dedicated key rotation differs')
    v.verify_policy(policy['Policy'],expected['policy'])

def verify_logs(groups,policies,canonical,source,account):
    expected=g.expected_fields(source,account)
    log=expected['aws_cloudwatch_log_group.'+g.NAME];policy=expected['aws_cloudwatch_log_resource_policy.'+g.NAME]
    arn=state_values(canonical)['aws_cloudwatch_log_group.'+g.NAME]['arn']
    key=state_values(canonical)['aws_kms_key.'+g.NAME]['arn']
    matches=[z for z in groups['logGroups'] if z.get('logGroupName')==log['name']]
    require(not groups.get('nextToken') and not groups.get('NextToken') and len(matches)==1,'Exact log group not verified')
    group=matches[0]
    require(group.get('arn') in (arn,arn+':*') and group.get('logGroupArn',arn)==arn
        and group['retentionInDays']==log['retention_in_days']==7 and group['kmsKeyId']==key
        and group.get('logGroupClass','STANDARD')=='STANDARD' and not group.get('retentionPolicyName'),
        'Exact encrypted seven-day log group differs')
    require(not policies.get('nextToken') and not policies.get('NextToken')
        and isinstance(policies.get('resourcePolicies'),list) and len(policies['resourcePolicies'])==1,
        'Incomplete or unexpected resource-scoped log policy inventory')
    row=policies['resourcePolicies'][0]
    require(row.get('policyScope')=='RESOURCE' and row['resourceArn']==arn==policy['resource_arn']
        and isinstance(row.get('revisionId'),str) and bool(row['revisionId']),'Resource-scoped log policy identity differs')
    v.verify_policy(row['policyDocument'],policy['policy_document'])

def verify_noop(plan,canonical,inputs,sub,attrs):
    original=state_values(canonical);rows=w.managed(plan)
    require(len(original)==len(rows)==80 and set(original)==set(rows) and g.NEW<=set(rows)
        and not plan.get('action_invocations')
        and len({z['address'] for z in plan['resource_changes']})==len(plan['resource_changes'])
        and not any(z.get('previous_address') or z.get('deposed') for z in plan['resource_changes']),
        'Exact 80-resource no-op inventory differs')
    for addr in g.NEW:
        row=rows[addr]
        require(row['actions']==['no-op'] and row['before']==row['after']==original[addr]
            and not row.get('replace_paths') and not row.get('importing') and not e.any_unknown(row.get('after_unknown')),
            'EventBridge resource changed: '+addr)
    require(not any(z['address'] in g.NEW for z in plan.get('resource_drift',[])),
        'Unexpected EventBridge provider refresh drift')
    existing=deepcopy(plan)
    existing['resource_changes']=[z for z in plan['resource_changes'] if z['address'] not in g.NEW]
    base=deepcopy(canonical);root=base['values']['root_module']
    root['resources']=[z for z in root['resources'] if z['address'] not in g.NEW]
    return g.q.f.verify_noop(existing,base,inputs,sub,attrs)

def main():
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    def check(*,start=False):return cost_gate(REVIEW_AUTHORIZATION,now(),start=start)
    gross,reserve=check(start=True)
    result,ctx=r.reconcile(sys.argv[1:],root,repo,now(),with_context=True)
    archives,applied,checks,after,canonical,newhead,source,raw,hashes,inputs,backend_raw,bucket,key,account,owner,kid=(
        ctx[k] for k in ('archives','folder','checks','state','canonical','head','source','raw','hashes','inputs',
        'backend_raw','bucket','key','account','owner','kid'))
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        z=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(z.returncode==0,'Git source check failed');return z.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and git('diff','--name-status',r.APPLY_COMMIT,'HEAD','--','automation/terraform')=='A\t'+r.REL
            and (tf/g.FILE).read_bytes()==raw,'Exact reconciled source differs')
        tracked={Path(z).name for z in git('ls-files','--',rel+'/').splitlines() if str(Path(z).parent)==rel and z.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={z.name for z in tf.iterdir() if z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        backend=tf/'.terraform/terraform.tfstate'
        require(tracked==actual==set(hashes) and all((tf/z).is_file() and not (tf/z).is_symlink() and p.digest((tf/z).read_bytes())==hashes[z] for z in actual)
            and not any(z.name in ('terraform.tfvars','terraform.tfvars.json') or z.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for z in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Source/provider/backend or private override differs')
    guard();marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink(),'Live review already attempted; preserve private evidence')
    require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Read ONLY: ten exact metadata reads, state pulls, pinned provider refresh/no-op Terraform plan and temporary lock.')
    print('Expected six exact disabled EventBridge resources and 80 managed no-ops. No apply, event publishing, rule activation, deployment or Project 2.')
    print('INR 4000 gross proxy including uncertainty',gross,'plus shared reserve',reserve,'; expires',REVIEW_AUTHORIZATION['review_deadline_utc'],'UTC. Not a hard cap.')
    require(input('Type '+APPROVAL+' to approve read-only review: ').strip()==APPROVAL,'Owner declined review')
    check(start=True);guard();os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-live-review-',dir=root));print('Private live review evidence directory:',out,flush=True)
    with marker.open('x') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(inputs,indent=2)+'\n')
    saved=out/'eventbridge-noop.tfplan';calls=0
    report={'source_commit':git('rev-parse','HEAD'),'source_candidate_sha256':p.digest(raw),'apply_evidence':applied.name,
        'apply_manifest_sha256':p.digest((applied/'checksums.txt').read_bytes()),'authorization':REVIEW_AUTHORIZATION,
        'source_reconciled':True,'live_configuration_verified':False,'state_unchanged_verified':False,'final_noop':False,
        'rule_enabled':False,'event_published':False,'aws_mutations':False,'formal_acceptance':False,
        'delivery_verified':False}
    def call(label,args,timeout=120):
        check();z=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(z.stdout);(out/(label+'.stderr')).write_bytes(z.stderr)
        require(z.returncode==0,label+' failed or changes detected; no apply; preserve evidence')
        return z.stdout
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1;require(calls<=MAX_READS and (service,op) in OPS,'Unexpected AWS operation')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def h(label):return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    def terraform(label,args,timeout=120):
        require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
            ['show','-json',str(applied/'state-after.stdout')],['show','-json',str(saved)],
            ['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-var-file='+str(varfile),'-out='+str(saved)]),
            'Unexpected Terraform operation')
        return call(label,['terraform','-chdir='+str(tf),*args],timeout)
    try:
        version=json.loads(terraform('version',['version','-json']));old=v.read_json(applied,'version')
        require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
            and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools or workspace differ')
        valid=json.loads(terraform('validate',['validate','-json']))
        require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Source validation differs')
        require(json.loads(terraform('canonical-after',['show','-json',str(applied/'state-after.stdout')]))==canonical,'Archived state redecode differs')
        ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
        p.verify_head(newhead,h('state-head-before'),key)
        current=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(after,current)
        a.verify_rule(aws('rule','events','describe-rule','--name',g.RULE,'--event-bus-name','default'),source,account)
        verify_target(aws('targets','events','list-targets-by-rule','--rule',g.RULE,'--event-bus-name','default'),source,account)
        meta=aws('key-alias','kms','describe-key','--key-id',g.ALIAS)
        rotation=aws('key-rotation','kms','get-key-rotation-status','--key-id',kid)
        policy=aws('key-policy','kms','get-key-policy','--key-id',kid,'--policy-name','default')
        verify_key(meta,rotation,policy,canonical,source,account,kid)
        groups=aws('log-group','logs','describe-log-groups','--log-group-name-prefix',g.GROUP,'--limit','10')
        group_arn=state_values(canonical)['aws_cloudwatch_log_group.'+g.NAME]['arn']
        policies=aws('log-policy','logs','describe-resource-policies','--resource-arn',group_arn,'--policy-scope','RESOURCE')
        verify_logs(groups,policies,canonical,source,account)
        report['live_configuration_verified']=True
        guard();check(start=True)
        terraform('plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
            '-var-file='+str(varfile),'-out='+str(saved)],360)
        final=json.loads(terraform('show',['show','-json',str(saved)]))
        report['reviewed_metadata_drift']=verify_noop(final,canonical,inputs,ctx['sub'],ctx['subscription_attributes'])
        p.verify_state_same(current,json.loads(terraform('state-after',['state','pull'])))
        p.verify_head(newhead,h('state-head-after'),key)
        guard();require(calls==MAX_READS and all(p.m.native.complete_manifest(f)==mf for f,mf in archives),'Read count or evidence differs')
        check();report.update(final_noop=True,state_unchanged_verified=True,managed_noops=80)
        print('STAGE 7 EVENTBRIDGE LIVE REVIEW PASS: exact six disabled-rule resources and 80 managed no-ops; state unchanged.')
        print('Delivery/activation and other Stage 7 audits remain pending. No apply or event publication.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve evidence.',file=sys.stderr);sys.exit(1)
