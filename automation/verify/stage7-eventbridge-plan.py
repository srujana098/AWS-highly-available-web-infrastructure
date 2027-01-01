"""One private Project 1 EventBridge saved plan; no apply or event publish."""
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

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

r=load('stage7-monitoring-cloudwatch-restoration-review')
native=load('stage7-event-pattern-native')
s3=load('stage7-s3-audit-content-review')
q,p,m,e,a,d,v,x,w,require=r.q,r.p,r.m,r.e,r.a,r.d,r.v,r.x,r.w,r.require
BASE='bbe700e5aac8aa0ca4aee6a06afa29f5c2316c32'
RESTORATION='stage7-monitoring-cloudwatch-restoration-review-ss5xznto'
RESTORE_COMMIT='a90369c29a551aa001affb40a734d919199f0b4a'
NATIVE='stage7-event-pattern-native-96_9x2m5'
CONTENT='stage7-s3-audit-content-review-ca811lwz'
FAILED='stage7-eventbridge-plan-1w098f1s'
FAILED_COMMIT='14941cbfe1953e45c7735472f77e83b42b64517c'
NAME='stage7_deployment_events'
GROUP=native.design.GROUP_NAME
RULE='project1-deployment-failed'
ALIAS='alias/project1-deployment-events'
FILE='project1-deployment-events.tf.json'
TYPES=('aws_kms_key','aws_kms_alias','aws_cloudwatch_log_group','aws_cloudwatch_log_resource_policy',
       'aws_cloudwatch_event_rule','aws_cloudwatch_event_target')
NEW={t+'.'+NAME for t in TYPES}
APPROVAL='RETRY-PLAN-PROJECT1-EVENTBRIDGE'
RETRY_MARKER='stage7-eventbridge-corrected-plan-attempt.txt'
MAX_READS=10
AUTHORIZATION={'owner_approved':True,'scope':'one-project1-eventbridge-disabled-rule-plan-only',
    'limit_inr':2800,'cost_review':e.RENEWED_PLAN_AUTHORIZATION,'review_deadline_utc':q.AUTHORIZATION['review_deadline_utc'],
    'create_proposals':6,'existing_noops':74,'max_direct_reads':MAX_READS,'apply_authorized':False,
    'rule_activation_authorized':False,'publish_authorized':False,'project2_authorized':False}
# Owner confirmed continuation of this exact corrected plan only, with the
# same conservative allowance and shared reserve; no new spending allowance.
# December proxy and January no-data limitation remain explicitly historical.
RETRY_AUTHORIZATION={
    'owner_approved':True,'scope':'one-corrected-project1-eventbridge-plan-only',
    'original_authorization':AUTHORIZATION,'failed_evidence':FAILED,'limit_inr':2800,
    'reviewed_at_utc':'2027-01-01T07:07:33+00:00',
    'review_deadline_utc':'2027-01-01T08:07:33+00:00',
    'apply_authorized':False,'rule_activation_authorized':False,
    'publish_authorized':False,'project2_authorized':False,
}
# Separate renewal: the earlier successful plan is historical evidence only.
# Owner approved the INR 4,000 review and asked to resume on Jan 1.
# USD 38.84 account-wide December unblended cost (credits excluded) x
# assumed INR 90/USD, rounded up to INR 3,500; refund status unverified.
# January accrued usage and project attribution are not established.
EXPIRED_PLAN='stage7-eventbridge-plan-bcapt3ot'
FRESH_MARKER='stage7-eventbridge-fresh-plan-attempt.txt'
FRESH_APPROVAL='FRESH-PLAN-PROJECT1-EVENTBRIDGE'
FRESH_AUTHORIZATION={
    'owner_approved':True,'scope':'one-fresh-project1-eventbridge-disabled-rule-plan-only',
    'prior_plan_evidence':EXPIRED_PLAN,'prior_plan_authorization':RETRY_AUTHORIZATION,
    'limit_inr':4000,'account_december_proxy_inr':3500,'uncertainty_inr':350,'shared_reserve_inr':150,
    'reviewed_at_utc':'2027-01-01T10:54:16+00:00','review_deadline_utc':'2027-01-01T11:54:16+00:00',
    'create_proposals':6,'existing_noops':74,'max_direct_reads':MAX_READS,
    'apply_authorized':False,'rule_activation_authorized':False,
    'publish_authorized':False,'project2_authorized':False,
}

def fresh_cost_gate(gate,now,*,start=False):
    require(gate==FRESH_AUTHORIZATION and gate['owner_approved'] is True
        and gate['scope']=='one-fresh-project1-eventbridge-disabled-rule-plan-only'
        and gate['prior_plan_evidence']==EXPIRED_PLAN and gate['prior_plan_authorization']==RETRY_AUTHORIZATION
        and (gate['limit_inr'],gate['account_december_proxy_inr'],gate['uncertainty_inr'],gate['shared_reserve_inr'])==(4000,3500,350,150)
        and (gate['create_proposals'],gate['existing_noops'],gate['max_direct_reads'])==(6,74,MAX_READS)
        and all(gate[k] is False for k in ('apply_authorized','rule_activation_authorized','publish_authorized','project2_authorized')),
        'Exact fresh EventBridge plan-only authorization required')
    reviewed=a.utc(gate['reviewed_at_utc']);deadline=a.utc(gate['review_deadline_utc'])
    require(reviewed<=now<=deadline and 0<(deadline-reviewed).total_seconds()<=3600,
        'Fresh EventBridge plan review expired or invalid')
    if start:require((deadline-now).total_seconds()>=600,'Less than ten minutes remain; no fresh plan')
    return gate['account_december_proxy_inr']+gate['uncertainty_inr'],gate['shared_reserve_inr']

def historical_plan(folder,root,archives,hashes,source,raw,inputs,post,canonical,latest,key,account,owner,backend_raw,rows,topic,sub,now):
    # Validate the exact original successful archive at its historical completion
    # time, NOT as live authorization. Never use its binary for a new plan/apply.
    old=load('stage7-eventbridge-apply')
    old.no_attempt(root)
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-plan-')
    require(folder.name==EXPIRED_PLAN,'Exact expired successful plan required')
    p.m.native.complete_manifest(folder)
    stamp=a.utc(json.loads((folder/'results.json').read_text())['observed_at_utc'])
    require((now-stamp).total_seconds()>3600,'Original plan not established as expired')
    result=old.completed_plan(folder,root,archives,hashes,source,raw,inputs,post,canonical,latest,key,
        account,owner,backend_raw,rows,topic,sub,stamp)
    return result[0],result[1]

OPS={('sts','get-caller-identity'),('s3api','head-object'),('events','describe-rule'),
    ('logs','describe-log-groups'),('kms','describe-key'),('cloudwatch','describe-alarms'),
    ('sns','get-topic-attributes'),('sns','list-subscriptions-by-topic'),('sns','get-subscription-attributes')}

def cost_gate(gate,now,*,start=False):
    require(gate==AUTHORIZATION,'Exact EventBridge plan-only authorization differs')
    c=gate['cost_review']
    return e.renewed_deadline(c,now,c['approved_apply_evidence'],c['approved_live_evidence'],a.COST_AUTHORIZATION,plan=start)

def retry_cost_gate(gate,now,*,start=False):
    require(RETRY_AUTHORIZATION is not None and gate==RETRY_AUTHORIZATION,
        'Corrected plan requires renewed cost/owner approval; no AWS reads')
    require(gate['original_authorization']==AUTHORIZATION and gate['failed_evidence']==FAILED
        and gate['scope']=='one-corrected-project1-eventbridge-plan-only'
        and gate['owner_approved'] is True and gate['limit_inr']==2800
        and all(gate[k] is False for k in ('apply_authorized','rule_activation_authorized','publish_authorized','project2_authorized')),
        'Corrected plan scope differs')
    reviewed=a.utc(gate['reviewed_at_utc']);deadline=a.utc(gate['review_deadline_utc'])
    require(reviewed<=now<=deadline and 0<(deadline-reviewed).total_seconds()<=3600,
        'Corrected plan review expired or invalid')
    if start:require((deadline-now).total_seconds()>=600,'Less than ten minutes remain; no fresh plan')
    c=AUTHORIZATION['cost_review']
    return e.renewed_deadline(c,a.utc(c['reviewed_at_utc']),c['approved_apply_evidence'],c['approved_live_evidence'],a.COST_AUTHORIZATION)

def candidate(proposal,account):
    group=proposal['event_log_target_arn'];pattern=proposal['event_pattern']
    require(group==f'arn:aws:logs:{p.REGION}:{account}:log-group:{GROUP}' and
        pattern['account']==[account] and pattern['region']==[p.REGION]
        and pattern['source']==['aws.ecs'] and pattern['detail-type']==['ECS Deployment State Change']
        and pattern['detail']=={'eventName':['SERVICE_DEPLOYMENT_FAILED']}
        and pattern['resources']==[f'arn:aws:ecs:{p.REGION}:{account}:service/project1-container-cluster/project1-secure-apache'],
        'Event candidate scope differs')
    def portable(obj):
        return json.dumps(obj,separators=(',',':')).replace(account,'${var.expected_account_id}')
    group=group.replace(account,'${var.expected_account_id}')
    key='aws_kms_key.'+NAME
    log='aws_cloudwatch_log_group.'+NAME
    policy='aws_cloudwatch_log_resource_policy.'+NAME
    rule='aws_cloudwatch_event_rule.'+NAME
    kms_doc={'Version':'2012-10-17','Statement':[
        {'Sid':'EnableAccountIAM','Effect':'Allow','Principal':{'AWS':f'arn:aws:iam::{account}:root'},
         'Action':'kms:*','Resource':'*'},
        {'Sid':'CloudWatchLogs','Effect':'Allow','Principal':{'Service':'logs.us-east-1.amazonaws.com'},
         'Action':['kms:Encrypt','kms:Decrypt','kms:ReEncrypt*','kms:GenerateDataKey*','kms:DescribeKey'],
         'Resource':'*','Condition':{'ArnEquals':{'kms:EncryptionContext:aws:logs:arn':proposal['event_log_target_arn']}}}]}
    log_doc={'Version':'2012-10-17','Statement':[proposal['event_log_statement']]}
    fields={
        'aws_kms_key':{'description':'Project1 deployment event log encryption','enable_key_rotation':True,
            'deletion_window_in_days':7,'key_usage':'ENCRYPT_DECRYPT','customer_master_key_spec':'SYMMETRIC_DEFAULT',
            'policy':portable(kms_doc),'lifecycle':{'prevent_destroy':True},'tags':m.TAGS},
        'aws_kms_alias':{'name':ALIAS,'target_key_id':'${'+key+'.key_id}'},
        'aws_cloudwatch_log_group':{'name':GROUP,'retention_in_days':7,'kms_key_id':'${'+key+'.arn}','tags':m.TAGS},
        'aws_cloudwatch_log_resource_policy':{'resource_arn':group,
            'policy_document':portable(log_doc),'depends_on':[log]},
        'aws_cloudwatch_event_rule':{'name':RULE,'description':'Project1 ECS deployment failure events',
            'event_bus_name':'default','state':'DISABLED','event_pattern':portable(pattern),'tags':m.TAGS},
        'aws_cloudwatch_event_target':{'rule':RULE,'event_bus_name':'default','target_id':'project1-deployment-failure-logs',
            'arn':group,'depends_on':[rule,log,policy]}}
    return {'resource':{t:{NAME:fields[t]} for t in TYPES}}

def expected_fields(source,account):
    def visit(z):
        if isinstance(z,str):return z.replace('${var.expected_account_id}',account)
        if isinstance(z,list):return [visit(x) for x in z]
        if isinstance(z,dict):return {k:visit(x) for k,x in z.items()}
        return z
    return {t+'.'+n:visit(fields) for t,objs in source['resource'].items() for n,fields in objs.items()}

def verify_plan(plan,canonical,inputs,source,account,sub,attrs):
    require(plan.get('applyable') is True and not plan.get('action_invocations'),'Candidate is not an exact applyable plan')
    rows=w.managed(plan);old=e.state_values(canonical)
    require(len(old)==74 and not NEW&set(old) and set(rows)==set(old)|NEW,'80-resource exact inventory differs')
    require(len({z['address'] for z in plan['resource_changes']})==len(plan['resource_changes'])
        and not any(z.get('previous_address') or z.get('deposed') for z in plan['resource_changes']),'Duplicate or moved resource')
    expected=expected_fields(source,account);require(set(expected)==NEW,'New source inventory differs')
    log_policy=expected['aws_cloudwatch_log_resource_policy.'+NAME]
    require('policy_name' not in log_policy and bool(log_policy.get('resource_arn')),
        'Log policy must be resource-scoped without account-scoped policy name')
    for addr,fields in expected.items():
        row=next(z for z in plan['resource_changes'] if z['address']==addr)
        c=rows[addr];after=c['after'];unknown=c.get('after_unknown') or {}
        require(row.get('provider_name')=='registry.terraform.io/hashicorp/aws' and row['mode']=='managed'
            and c['actions']==['create'] and c['before'] is None and isinstance(after,dict)
            and not c.get('importing') and not c.get('replace_paths'),'Not a pure create: '+addr)
        for k,value in fields.items():
            if k in ('lifecycle','depends_on'):continue
            actual=after.get(k)
            if k in ('target_key_id','kms_key_id'):
                require(actual is None and m.unknown(unknown.get(k)),'Unexpected future key reference: '+addr)
            elif k in ('policy','policy_document','event_pattern'):
                require(isinstance(actual,str) and json.loads(actual)==json.loads(value)
                    and not unknown.get(k),'Policy/filter differs: '+addr)
            else:require(actual==value and not unknown.get(k),'Candidate attribute differs: '+addr+' '+k)
        if 'tags' in fields:require(after.get('tags_all')==m.TAGS,'Effective project tags differ')
        forbidden=()
        if addr.startswith('aws_cloudwatch_event_target.'):
            forbidden=('role_arn','input','input_path','input_transformer','dead_letter_config','ecs_target',
                'batch_target','kinesis_target','run_command_targets','sqs_target','http_target','redshift_target',
                'sagemaker_pipeline_target','appsync_target')
        if addr.startswith('aws_cloudwatch_event_rule.'):forbidden=('role_arn','schedule_expression')
        for k in forbidden:require(after.get(k) in (None,'',[],{}) and not unknown.get(k),'Unexpected target/rule setting: '+k)
    existing=deepcopy(plan)
    existing['resource_changes']=[z for z in plan['resource_changes'] if z['address'] not in NEW]
    return q.f.verify_noop(existing,canonical,inputs,sub,attrs)

def review_archives(stage6,budget,final,test,receipt,restored,pattern,content,root,bm,account,owner):
    manifests,rows,ident,topic,start,reason=r.archive(final,test,receipt,root)
    require(ident['Account']==account and ident['Arn']==owner['Arn'],'Archived operator differs')
    restored=p.m.scope.checked_folder(restored,root,'stage7-monitoring-cloudwatch-restoration-review-')
    pattern=p.m.scope.checked_folder(pattern,root,'stage7-event-pattern-native-')
    content=p.m.scope.checked_folder(content,root,'stage7-s3-audit-content-review-')
    require((restored.name,pattern.name,content.name)==(RESTORATION,NATIVE,CONTENT),'Exact completed prior evidence required')
    rm,nm,cm=[p.m.native.complete_manifest(folder) for folder in (restored,pattern,content)]
    j=json.loads((restored/'results.json').read_text())
    require(set(rm)=={'results.json'}|{k+s for k in ('identity','alarms','history') for s in ('.stdout','.stderr')}
        and j.get('source_commit')==RESTORE_COMMIT and j.get('review_authorization')==r.REVIEW_AUTHORIZATION
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f in (final,test,receipt)}
        and all(j.get(k) is True for k in ('cloudwatch_delivery_verified','test_history_verified','natural_recovery_verified','all_alarms_ok'))
        and all(j.get(k) is False for k in ('aws_mutations','formal_acceptance'))
        and j.get('aws_reads')==3 and j.get('set_alarm_state_calls')==j.get('publish_calls')==0,'Completed restoration journal differs')
    end=a.utc(j['observed_at_utc']);r.cost_gate(r.REVIEW_AUTHORIZATION,end)
    require(r.restoration(v.read_json(restored,'history'),reason,start,end)
        and v.read_json(restored,'identity')['Arn']==owner['Arn']
        and v.read_json(restored,'identity')['Account']==account
        and x.live_alarms(v.read_json(restored,'alarms'),rows,account,topic,True,require_ok=True)==j['alarm_states'],
        'Prior natural restoration or live alarm state differs')
    plan,result,_=native.design.monitor.archive.read_archive(stage6,root)
    proposal=native.design.design(plan,result)
    n=json.loads((pattern/'results.json').read_text())
    require(set(nm)=={'results.json'} and n.get('api_calls')==9
        and n.get('native_pattern_cases')==[{'case':label,'expected_match':val,'actual_match':val}
            for label,_,val in native.cases(proposal['event_pattern'])]
        and all(n.get(k) is False for k in ('aws_mutations','event_published','rule_created','delivery_verified','formal_acceptance')),
        'Native event-pattern evidence differs')
    c=json.loads((content/'results.json').read_text())
    require(set(cm)=={'results.json'} and c.get('source_commit')==BASE and c.get('authorization')==s3.AUTHORIZATION
        and c.get('budget_evidence')==budget.name and c.get('budget_manifest_sha256')==p.digest((budget/'checksums.txt').read_bytes())
        and c.get('content_verified') is True and c.get('aws_reads')==11
        and all(c.get(k) is False for k in ('raw_logs_archived','aws_mutations','state_objects_read','formal_acceptance'))
        and set(c.get('samples',{}))==set(s3.PREFIXES)
        and [(c['samples'][k]['files_verified'],c['samples'][k]['records_verified']) for k in s3.PREFIXES]==[(2,3),(2,18)],
        'S3 sampled-content evidence differs')
    s3.cost_gate(s3.AUTHORIZATION,a.utc(c['observed_at_utc']))
    return ((budget,bm),*zip((final,test,receipt),manifests),(restored,rm),(pattern,nm),(content,cm)),proposal,rows,topic

def verify_failed_diagnostic(stderr):
    # Terraform emits the address twice per diagnostic: the "with" line
    # and the source-location line. Match diagnostic blocks, not raw counts.
    blocks=re.split(r'(?m)^[ \t]*Error:[ \t]*',stderr)
    require(len(blocks)==3 and not blocks[0].strip(),'Not the exact two provider errors')
    seen=set()
    address='aws_cloudwatch_log_resource_policy.'+NAME
    for block in blocks[1:]:
        lines=block.strip().splitlines()
        require(lines and lines[0].strip()=='Invalid combination of arguments'
            and sum(line.strip()=='with '+address+',' for line in lines)==1
            and sum(bool(re.fullmatch(r'on '+re.escape(FILE)+r' line \d+, in resource\.'+re.escape(address)+':',line.strip())) for line in lines)==1,
            'Unexpected provider error or resource location')
        normalized=' '.join(block.split())
        attrs=[attribute for attribute in ('policy_name','resource_arn') if
            ('"'+attribute+'": only one of `policy_name,resource_arn` can be specified, but `policy_name,resource_arn` were specified.') in normalized]
        require(len(attrs)==1 and attrs[0] not in seen
            and sum(bool(re.match(r'\s*\d+:\s*"'+re.escape(attrs[0])+r'":',line)) for line in lines)==1,
            'Unexpected or repeated conflicting argument diagnostic')
        seen.add(attrs[0])
    require(seen=={'policy_name','resource_arn'},'Both conflicting attributes must be identified')

def failed_archive(folder,root,source,inputs,post,canonical,latest,key,account,owner,backend_raw,archives,hashes):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-plan-')
    require(folder.name==FAILED,'Exact failed provider-conflict plan required')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show',
        'rule-absence','group-absence','alias-absence','alarms','topic','subscriptions','subscription','plan')
    # Terraform can write an errored -out file even when plan returns a
    # failure. Preserve and checksum that exact file as failed evidence;
    # never decode, copy, reuse or apply it. The new plan uses a new folder.
    require(set(manifest)=={'results.json','approved-workload.tfvars.json','terraform-cli.tfrc','candidate-deployment-events.tf.json','eventbridge.tfplan'}
        |{k+s for k in labels for s in ('.stdout','.stderr')},'Failed plan archive inventory differs')
    j=json.loads((folder/'results.json').read_text())
    original=deepcopy(source)
    policy=original['resource']['aws_cloudwatch_log_resource_policy'][NAME]
    original['resource']['aws_cloudwatch_log_resource_policy'][NAME]={'policy_name':'project1-deployment-event-log-write',**policy}
    raw=(json.dumps(original,indent=2)+'\n').encode()
    require(j.get('source_commit')==FAILED_COMMIT and j.get('authorization')==AUTHORIZATION
        and j.get('aws_reads')==9 and all(j.get(k) is False for k in
            ('plan_verified','state_unchanged_verified','apply_attempted','rule_enabled','event_published','aws_mutations','formal_acceptance'))
        and j.get('candidate_sha256')==p.digest(raw)==manifest['candidate-deployment-events.tf.json']
        and (folder/'candidate-deployment-events.tf.json').read_bytes()==raw
        and j.get('tracked_source_hashes')==hashes and j.get('backend_sha256')==p.digest(backend_raw)
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives}
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs,
        'Exact failed plan journal differs')
    cost_gate(AUTHORIZATION,a.utc(j['observed_at_utc']))
    verify_failed_diagnostic((folder/'plan.stderr').read_text())
    p.verify_state_same(post,v.read_json(folder,'state-before'))
    p.verify_head(latest,v.read_json(folder,'state-head-before'),key)
    require(v.read_json(folder,'state-show')==canonical
        and v.read_json(folder,'identity')['Account']==account and v.read_json(folder,'identity')['Arn']==owner['Arn'],
        'Archived state or operator differs')
    return folder,manifest

def main():
    fresh_mode=len(sys.argv)>1 and sys.argv[1]=='--fresh'
    args=sys.argv[2:] if fresh_mode else sys.argv[1:]
    require(len(args)==8,'Usage: stage7-eventbridge-plan.py [--fresh] STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT')
    root=Path.home()/'.local/share/project1-security';repo=Path(__file__).resolve().parents[2]
    stage6,budget,final,test,receipt,restored,pattern,content=map(Path,args)
    budget,bm,base,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(stage6,budget,root)
    archives,proposal,rows,topic=review_archives(stage6,budget,final,test,receipt,restored,pattern,content,root,bm,account,owner)
    post=v.read_json(final,'state-after');canonical=v.read_json(final,'canonical-after')
    latest=v.read_json(final,'state-head-after');p.verify_head(latest,latest,key)
    inputs=json.loads((final/'approved-workload.tfvars.json').read_text())
    require(p.valid_email(inputs.get(m.EMAIL)) and inputs=={**base_inputs,m.EMAIL:inputs[m.EMAIL]}
        and len(rows)==74 and set(e.state_values(canonical))==set(rows),'Final approved inputs/state differ')
    prior_topic=v.read_json(final,'topic');v.verify_topic(prior_topic,rows,account,topic)
    sub=v.verify_subscription(v.read_json(final,'subscriptions'),topic,inputs[m.EMAIL],account,prior_topic['Attributes'])
    v.verify_subscription_attributes(v.read_json(final,'subscription'),sub,topic,inputs[m.EMAIL],account)
    source=candidate(proposal,account);raw=(json.dumps(source,indent=2)+'\n').encode()
    now=lambda:datetime.now(timezone.utc)
    authorization=FRESH_AUTHORIZATION if fresh_mode else RETRY_AUTHORIZATION
    gate=fresh_cost_gate if fresh_mode else retry_cost_gate
    approval=FRESH_APPROVAL if fresh_mode else APPROVAL
    def check(*,start=False):return gate(authorization,now(),start=start)
    gross,reserve=check(start=True)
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
            and not git('diff','--name-only',BASE,'HEAD','--','automation/terraform')
            and q.f.historical_source((repo/m.SOURCE).read_bytes()),'Tracked infrastructure differs')
        tracked={Path(z).name for z in git('ls-files','--',rel+'/').splitlines() if str(Path(z).parent)==rel and z.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={z.name for z in tf.iterdir() if z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and FILE not in actual and all((tf/z).is_file() and not (tf/z).is_symlink() for z in actual)
            and not any(z.name in ('terraform.tfvars','terraform.tfvars.json') or z.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for z in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Source, provider, private inputs or backend differs')
        return {z:p.digest((tf/z).read_bytes()) for z in actual}
    hashes=guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    previous,pm=failed_archive(root/FAILED,root,source,inputs,post,canonical,latest,key,account,owner,backend_raw,archives,hashes)
    archives=(*archives,(previous,pm))
    if fresh_mode:
        prior,prior_manifest=historical_plan(root/EXPIRED_PLAN,root,archives,hashes,source,raw,inputs,post,canonical,latest,key,
            account,owner,backend_raw,rows,topic,sub,now())
        archives=(*archives,(prior,prior_manifest))
    marker=root/(FRESH_MARKER if fresh_mode else RETRY_MARKER)
    require(not marker.exists() and not marker.is_symlink(),'This plan already attempted; preserve evidence and obtain review')
    print('Plan ONLY: six new proposals: dedicated KMS key/alias, seven-day encrypted log group, exact log write policy, disabled rule and one target. 74 unchanged.')
    print('No apply, rule activation, event publish, ECS deployment, notification or Project 2. Private candidate; tracked workload unchanged.')
    print('Up to ten direct scoped metadata reads, Terraform refresh/state pulls and temporary backend lock. No infrastructure writes.')
    print('INR',authorization['limit_inr'],'shared review:',gross,'plus reserve',reserve,'; expires',authorization['review_deadline_utc'],'UTC. Estimate, not a hard cap.')
    print('Future apply requires separate approval: dedicated key approximately USD 1/month plus logging and usage.')
    require(input('Type '+approval+' to approve plan only: ').strip()==approval,'Owner declined plan')
    check(start=True);guard()
    if fresh_mode:load('stage7-eventbridge-apply').no_attempt(root)
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-plan-',dir=root));print('Private plan evidence directory:',out,flush=True)
    with marker.open('x') as f:
        f.write(out.name+'\n');f.flush();os.fsync(f.fileno())
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(inputs,indent=2)+'\n')
    (out/'candidate-deployment-events.tf.json').write_bytes(raw)
    saved=out/'eventbridge.tfplan';calls=0
    report={'source_commit':git('rev-parse','HEAD'),'tracked_source_hashes':hashes,'candidate_sha256':p.digest(raw),
        'backend_sha256':p.digest(backend_raw),'authorization':authorization,
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
        'plan_verified':False,'state_unchanged_verified':False,'apply_attempted':False,'rule_enabled':False,
        'event_published':False,'aws_mutations':False,'formal_acceptance':False}
    def call(label,args,timeout=60):
        check();z=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(z.stdout);(out/(label+'.stderr')).write_bytes(z.stderr)
        return z
    def aws(label,service,op,*args,missing=None):
        nonlocal calls
        calls+=1;require(calls<=MAX_READS and (service,op) in OPS,'Unexpected AWS operation')
        z=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'])
        if missing:
            require(m.missing(z,missing[0],missing[1]),label+' absence not proved; no apply');return None
        require(z.returncode==0,label+' failed; no apply')
        return json.loads(z.stdout)
    def h(label):return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-eventbridge-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in hashes:(work/name).write_bytes((tf/name).read_bytes())
            (work/FILE).write_bytes(raw);(data/'terraform.tfstate').write_bytes(backend_raw)
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                require(guard()==hashes and {z.name:p.digest(z.read_bytes()) for z in work.iterdir() if z.is_file()}=={**hashes,FILE:p.digest(raw)}
                    and (data/'terraform.tfstate').read_bytes()==backend_raw
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate/source changed')
            def terraform(label,args,timeout=120,code=0):
                require(args[0] in ('version','workspace','validate','state','plan','show')
                    and (args[0]!='state' or args==['state','pull']) and (args[0]!='workspace' or args==['workspace','show']),
                    'Unexpected Terraform operation')
                z=call(label,['terraform','-chdir='+str(work),*args],timeout)
                require(z.returncode==code,label+' failed; no apply; keep evidence private');return z.stdout
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']))
            require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
                and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
            valid=json.loads(terraform('validate',['validate','-json']))
            require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Candidate validation failed or warned')
            ident=aws('identity','sts','get-caller-identity')
            require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
            p.verify_head(latest,h('state-head-before'),key)
            before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(post,before)
            require(json.loads(terraform('state-show',['show','-json',str(out/'state-before.stdout')]))==canonical,
                'Canonical state differs from final review')
            aws('rule-absence','events','describe-rule','--name',RULE,'--event-bus-name','default',
                missing=(('ResourceNotFoundException',),'DescribeRule'))
            logs=aws('group-absence','logs','describe-log-groups','--log-group-name-prefix',GROUP,'--limit','10')
            require(not logs.get('nextToken') and isinstance(logs.get('logGroups'),list)
                and all(z['logGroupName']!=GROUP for z in logs['logGroups']),'Log group exact name absence not proved')
            aws('alias-absence','kms','describe-key','--key-id',ALIAS,missing=(('NotFoundException',),'DescribeKey'))
            x.live_alarms(aws('alarms','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,
                '--alarm-types','MetricAlarm','CompositeAlarm'),rows,account,topic,True,require_ok=True)
            notification=aws('topic','sns','get-topic-attributes','--topic-arn',topic);v.verify_topic(notification,rows,account,topic)
            v.verify_policy(notification['Attributes']['Policy'],e.state_values(canonical)[e.POLICY_ADDRESS]['policy'])
            newsub=v.verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),
                topic,inputs[m.EMAIL],account,notification['Attributes'])
            require(sub==newsub,'Confirmed subscriber identity differs')
            attrs=aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub)
            v.verify_subscription_attributes(attrs,sub,topic,inputs[m.EMAIL],account)
            candidate_guard();check(start=True)
            terraform('plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
                '-var-file='+str(varfile),'-out='+str(saved)],360,2)
            show=json.loads(terraform('show',['show','-json',str(saved)]))
            drift=verify_plan(show,canonical,inputs,source,account,sub,attrs['Attributes'])
            p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
            p.verify_head(latest,h('state-head-after'),key)
            candidate_guard();require(all(p.m.native.complete_manifest(f)==manifest for f,manifest in archives),'Prior archive changed')
            check();require(calls==MAX_READS,'Direct read count differs')
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before['lineage'],state_serial=before['serial'],create_count=6,existing_noops=74,
                update_count=0,delete_count=0,replacement_count=0,reviewed_metadata_drift=drift)
            print('STAGE 7 EVENTBRIDGE PLAN PASS: six creates, 74 no-ops; zero updates/deletes/replacements. Proposed rule disabled.')
            print('Nothing applied or activated. Separate cost and owner approval required before any apply.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; keep private evidence.',file=sys.stderr);sys.exit(1)
