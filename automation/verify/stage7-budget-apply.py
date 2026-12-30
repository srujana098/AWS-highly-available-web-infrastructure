"""Apply only the owner-reviewed Stage 7 budget saved plan; never auto-retry/rollback."""
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location('budget_plan', Path(__file__).with_name('stage7-budget-plan.py'))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
require, w = p.require, p.w
APPROVAL = 'APPLY-PROJECT1-BUDGET'
MAX_AGE = 3600
MAX_READS = 14
EXPECTED_TAGS = {'Project': p.PROJECT, 'ManagedBy': 'Terraform'}
API_COST_TYPES = {''.join(x.title() for x in k.split('_')):v for k,v in p.COST_TYPES.items()}


def fresh(saved):
    require(0 <= time.time() - saved.stat().st_mtime <= MAX_AGE,
            'Saved budget plan older than 60 minutes; prepare a fresh plan')


def load_plan(folder, root, work, baseline, account, email_base, alb, sink, backend_raw, head, key, state, *, check_age=True):
    folder = p.m.scope.checked_folder(folder, root, 'stage7-budget-plan-')
    manifest = p.m.native.complete_manifest(folder)
    need = {'approved-workload.tfvars.json','terraform-cli.tfrc','budget.tfplan','results.json'}
    need |= {label + suffix for label in ('identity','exact-budget-absence','state-head-before','version','workspace',
               'state-before','validate','plan','show','state-after','state-head-after') for suffix in ('.stdout','.stderr')}
    require(set(manifest) == need, 'Exact completed plan evidence inventory required')
    j = json.loads((folder/'results.json').read_text())
    saved = folder/'budget.tfplan'
    require(j.get('stage6_workload_evidence') == work.name
            and j.get('stage6_workload_manifest_sha256') == p.digest((work/'checksums.txt').read_bytes())
            and j.get('budget_usd') == 15 and j.get('budget_period') == 'MONTHLY'
            and j.get('plan_verified') is True and j.get('aws_reads') == 4
            and all(j.get(k) is False for k in ('apply_attempted','aws_mutations','formal_acceptance'))
            and j.get('plan_sha256') == manifest['budget.tfplan']
            and j.get('backend_sha256') == p.digest(backend_raw)
            and re.fullmatch(r'[0-9a-f]{40}',j.get('source_commit','')) is not None,
            'Saved plan journal or checksum differs')
    if check_age: fresh(saved)
    inputs = json.loads((folder/'approved-workload.tfvars.json').read_text())
    email = inputs.get(p.EMAIL)
    require(p.valid_email(email) and inputs == {**email_base,p.EMAIL:email},'Approved private inputs differ')
    before = json.loads((folder/'state-before.stdout').read_text())
    after = json.loads((folder/'state-after.stdout').read_text())
    p.verify_state_same(state,before)
    p.verify_state_same(before,after)
    require(j.get('state_lineage')==before['lineage'] and j.get('state_serial')==before['serial'],
            'Saved plan state lineage/serial differs')
    p.verify_head(head,json.loads((folder/'state-head-before.stdout').read_text()),key)
    p.verify_head(head,json.loads((folder/'state-head-after.stdout').read_text()),key)
    show = json.loads((folder/'show.stdout').read_text())
    p.verify_plan(show,baseline,account,email,alb,sink)
    require(bool(show.get('resource_drift')) == j.get('reviewed_mirror_drift'),
            'Saved plan drift summary differs')
    return folder, manifest, j, saved, inputs, email, before, show


def verify_live_budget(response):
    v=response.get('Budget',{})
    limit=v.get('BudgetLimit',{})
    require(v.get('BudgetName') == p.NAME and v.get('BudgetType') == 'COST'
            and v.get('TimeUnit') == 'MONTHLY' and limit.get('Unit') == 'USD'
            and Decimal(str(limit.get('Amount'))) == Decimal('15'), 'Live budget name, amount, type or period differs')
    require(v.get('CostFilters') == {'TagKeyValue':[p.TAG]} and v.get('CostTypes') == API_COST_TYPES
            and not any(v.get(k) for k in ('FilterExpression','Metrics','BillingViewArn','AutoAdjustData',
                                         'PlannedBudgetLimits','BudgetLimitDimensions')), 'Live budget filter or cost types differ')


def notifications(response):
    rows=response.get('Notifications')
    require(not response.get('NextToken') and isinstance(rows,list) and len(rows)==4,'Incomplete budget notifications')
    result={}
    for row in rows:
        require(row.get('ComparisonOperator')=='GREATER_THAN' and row.get('ThresholdType')=='PERCENTAGE',
                'Live notification operator or threshold type differs')
        ident=(row['NotificationType'],row['Threshold'])
        require(ident in p.NOTIFICATIONS and ident not in result,'Live notification threshold differs or duplicated')
        result[ident]={k:row[k] for k in ('NotificationType','ComparisonOperator','Threshold','ThresholdType')}
    require(set(result)==p.NOTIFICATIONS,'Live notification set differs')
    return result


def verify_subscribers(response,email):
    require(not response.get('NextToken') and response.get('Subscribers')==[{'SubscriptionType':'EMAIL','Address':email}],
            'Live subscriber count/type or approved private recipient differs')


def verify_tags(response):
    rows=response.get('ResourceTags')
    require(isinstance(rows,list) and len(rows)==len(EXPECTED_TAGS)
            and {r['Key']:r['Value'] for r in rows}==EXPECTED_TAGS,'Live budget tags differ')


def verify_actions(response):
    require(not response.get('NextToken') and response.get('Actions')==[],
            'Unexpected or incomplete live budget actions')


def verify_new_state(before,after,baseline,account,email):
    require(before['lineage']==after['lineage'] and after['serial']>before['serial'],
            'Post-apply state lineage/serial differs')
    old,new=w.state_rows(before),w.state_rows(after)
    require(len(old)==64 and set(old)==set(w.managed(baseline)) and set(new)==set(old)|{p.ADD},
            'Post-apply inventory is not precisely 64 existing plus one budget')
    for addr,v in old.items():
        require(all(new[addr].get(k)==v[k] for k in ('id','arn') if k in v),'Existing state identity differs')
    require(new[p.ADD].get('account_id')==account and new[p.ADD].get('name')==p.NAME,
            'New budget state identity differs')


def verify_final(plan,baseline,inputs,account,email,alb,sink):
    require(plan.get('complete') is True and plan.get('errored') is False and not plan.get('deferred_changes')
            and plan.get('variables') == {k:{'value':v} for k,v in inputs.items()},'Final plan incomplete or approved inputs differ')
    if plan.get('resource_drift'):
        require(bool(baseline.get('resource_drift')),'New resource drift after apply')
        w.mirror_only(baseline['resource_drift'],alb,sink)
        w.mirror_only(plan['resource_drift'],alb,sink)
    old,new=w.managed(baseline),w.managed(plan)
    require(len(old)==64 and set(new)==set(old)|{p.ADD},'Final inventory differs')
    for addr,c in new.items():
        require(c['actions']==['no-op'] and c['before']==c['after'] and not c.get('replace_paths') and not c.get('importing'),
                'Final plan has a managed resource change')
        if addr==p.ADD: p.verify_budget(c['after'],account,email)
        else: require(old[addr]['actions']==['no-op'] and c['after']==old[addr]['after'],
                      'Existing refreshed resource attributes differ from reviewed baseline')
    require(all(x['change']['actions'] in (['no-op'],['read']) for x in plan['resource_changes'] if x['mode']!='managed')
            and all(x['actions']==['no-op'] for x in plan.get('output_changes',{}).values()),
            'Unexpected final data-source or output change')


def main():
    require(len(sys.argv)==4,'Usage: stage7-budget-apply.py STAGE6_FINAL_AUDIT SUCCESSFUL_WORKLOAD_REMEDIATION VERIFIED_BUDGET_PLAN')
    root=Path.home()/'.local/share/project1-security'
    work,baseline,account,alb,sink,backend_raw,bucket,key,head,owner,state,variables,count,_=p.load_baseline(Path(sys.argv[1]),Path(sys.argv[2]),root)
    folder,manifest,plan_j,saved,inputs,email,before,archived=load_plan(Path(sys.argv[3]),root,work,baseline,account,variables,alb,sink,backend_raw,head,key,state)
    repo=Path(__file__).resolve().parents[2]
    tf=repo/'automation/terraform/workload'
    backend=tf/'.terraform/terraform.tfstate'
    env={k:v for k,v in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        result=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(result.returncode==0,'Git source check failed')
        return result.stdout.decode().strip()
    def source():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
                and git('diff','--name-only',p.BASE,'HEAD','--',rel)==p.SOURCE
                and not git('diff','--name-only',plan_j['source_commit'],'HEAD','--',rel)
                and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA,'Workload source changed since approved plan')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines()
                 if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual)
                and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir()),
                'Unexpected local source or input override')
        require(backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Exact guarded KMS backend differs')
    source()
    actual=json.loads((folder/'identity.stdout').read_text())
    require(actual.get('Account')==account and actual.get('Arn')==owner['Arn'],'Archived plan identity differs')
    print(f'{count} archived Stage 6 checksums, verified budget plan and exact workload source: PASS.')
    print('One saved budget create only: $15/month alert, four direct email thresholds, no actions or reports.')
    print('Up to 14 exact Project 1 metadata reads plus Terraform apply/state/refresh/locks; API requests may be metered.')
    print('No new chargeable service, deployment, restart, Project 2 lookup or state migration. Actual email delivery not tested here.')
    print('This is a warning, not a hard cap or change to the INR 2,000 total allowance.')
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-budget-apply-',dir=root))
    print('Private evidence directory:',out,flush=True)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(inputs,indent=2)+'\n')
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    # Use a private exact copy, not a replan or mutable external plan path.
    copy=out/'approved-budget.tfplan';copy.write_bytes(saved.read_bytes())
    require(p.digest(copy.read_bytes())==manifest['budget.tfplan'],'Saved plan copy differs')
    journal={'stage6_workload_evidence':work.name,'plan_evidence':folder.name,
             'plan_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
             'plan_sha256':manifest['budget.tfplan'],'apply_attempted':False,'apply_succeeded':False,
             'state_verified':False,'live_budget_verified':False,'notification_config_verified':False,
             'actions_absent':False,'final_noop':False,'email_delivery_verified':False,'formal_acceptance':False}
    calls=0
    def save():
        (out/'results.json').write_text(json.dumps(journal,indent=2)+'\n')
    def call(label,args,codes=(0,),timeout=120,absent=False):
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        if absent: p.only_absent(r)
        else: require(r.returncode in codes,label+' failed; keep evidence private')
        return r.stdout
    def terraform(label,args,codes=(0,),timeout=120):
        require(args in (['version','-json'],['workspace','show'],['state','pull'],['show','-json',str(copy)],
                         ['apply','-input=false','-no-color','-lock-timeout=60s',str(copy)],
                         ['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-var-file='+str(varfile),'-out='+str(out/'final.tfplan')],
                         ['show','-json',str(out/'final.tfplan')]),'Unexpected Terraform command')
        return call(label,['terraform','-chdir='+str(tf),*args],codes,timeout)
    def aws(label,service,op,*args,absent=False):
        nonlocal calls
        allowed={('sts','get-caller-identity'),('s3api','head-object'),('budgets','describe-budget'),
                 ('budgets','describe-notifications-for-budget'),('budgets','describe-subscribers-for-notification'),
                 ('budgets','list-tags-for-resource'),('budgets','describe-budget-actions-for-budget')}
        calls+=1
        require(calls<=MAX_READS and (service,op) in allowed,'AWS read scope differs')
        raw=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate','--color','off',
                        '--cli-connect-timeout','10','--cli-read-timeout','20'],timeout=60,absent=absent)
        if absent: return None
        return json.loads(raw)
    def h(label,*args):
        return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    def budget(label,op,*args,absent=False):
        return aws(label,'budgets',op,'--account-id',account,'--budget-name',p.NAME,*args,absent=absent)
    save()
    try:
        version=json.loads(terraform('version',['version','-json']))
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
                and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0','Pinned Terraform/provider differs')
        require(terraform('workspace',['workspace','show']).strip()==b'default','Workspace differs')
        p.verify_plan(json.loads(terraform('show-approved',['show','-json',str(copy)])),baseline,account,email,alb,sink)
        require(input('Type APPLY-PROJECT1-BUDGET to approve: ').strip()==APPROVAL,'Owner declined apply')
        actual=aws('identity','sts','get-caller-identity')
        require(actual.get('Account')==account and actual.get('Arn')==owner['Arn'],'Current operator differs')
        budget('absence','describe-budget',absent=True)
        p.verify_head(head,h('state-head-before'),key)
        current=json.loads(terraform('state-before',['state','pull']))
        p.verify_state_same(before,current)
        source()
        fresh(saved)
        require(p.m.native.complete_manifest(folder)==manifest and p.digest(copy.read_bytes())==manifest['budget.tfplan'],
                'Saved plan evidence changed')
        print('Fresh exact account, budget absence, state, backend, source and saved plan: PASS.',flush=True)
        journal['apply_attempted']=True;save()
        result=terraform('apply',['apply','-input=false','-no-color','-lock-timeout=60s',str(copy)],timeout=420)
        require(b'Apply complete! Resources: 1 added, 0 changed, 0 destroyed.' in result,'Apply summary differs; check journal/state')
        journal['apply_succeeded']=True;save()
        post=json.loads(terraform('state-after',['state','pull']))
        verify_new_state(current,post,baseline,account,email)
        latest=h('state-head-after')
        p.verify_head(latest,latest,key)
        require(latest['VersionId']!=head['VersionId'],'New state version not observed')
        p.verify_head(head,h('state-old-version','--version-id',head['VersionId']),key)
        journal['state_verified']=True;save()
        print('One new budget in state; original state version retained; existing resource identities unchanged.',flush=True)
        verify_live_budget(budget('live-budget','describe-budget'))
        verify_tags(aws('live-tags','budgets','list-tags-for-resource','--resource-arn',f'arn:aws:budgets::{account}:budget/{p.NAME}'))
        journal['live_budget_verified']=True;save()
        ns=notifications(budget('live-notifications','describe-notifications-for-budget'))
        for n,ident in enumerate(sorted(ns),1):
            verify_subscribers(budget('live-subscriber-'+str(n),'describe-subscribers-for-notification',
                                       '--notification',json.dumps(ns[ident],separators=(',',':'))),email)
        journal['notification_config_verified']=True;save()
        verify_actions(budget('live-actions','describe-budget-actions-for-budget'))
        journal['actions_absent']=True;save()
        print('Live budget, Project tag, four direct email alert configurations and no automatic actions: PASS.',flush=True)
        terraform('final-plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
                               '-var-file='+str(varfile),'-out='+str(out/'final.tfplan')],(0,2),360)
        final=json.loads(terraform('final-show',['show','-json',str(out/'final.tfplan')]))
        verify_final(final,baseline,inputs,account,email,alb,sink)
        p.verify_state_same(post,json.loads(terraform('state-final',['state','pull'])))
        p.verify_head(latest,h('state-head-final'),key)
        source()
        journal['final_noop']=True;save()
        print('STAGE 7 BUDGET IMPLEMENTATION PASS: 65 unchanged resources in final plan; exactly one budget created.')
        print('Four configured alerts verified; actual mailbox delivery and complete cost attribution remain unverified.')
        print('Keep private approved-workload.tfvars.json for later workload plans; do not commit or share it.')
    finally:
        journal.update(aws_reads=calls,observed_at_utc=datetime.now(timezone.utc).isoformat());save()
        (out/'checksums.txt').write_text(''.join(p.digest(f.read_bytes())+'  '+f.name+'\n' for f in sorted(out.iterdir()) if f.is_file() and f.name!='checksums.txt'))
        if not journal['final_noop']:
            print('Journal: apply attempted',journal['apply_attempted'],'| apply succeeded',journal['apply_succeeded'],
                  '| state verified',journal['state_verified'],'| live budget verified',journal['live_budget_verified'],flush=True)


if __name__=='__main__':
    try:
        main()
    except (ValueError,InvalidOperation,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,
              '; preserve evidence; do not reapply, import or delete.',file=sys.stderr)
        sys.exit(1)
