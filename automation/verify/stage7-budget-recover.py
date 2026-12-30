"""Verify the already-created budget from an exact successful apply archive.
Strictly no apply/import/delete/init or state writes; never recreate a budget.
"""
from datetime import datetime, timezone
from decimal import InvalidOperation
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('budget_apply',Path(__file__).with_name('stage7-budget-apply.py'))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
p,w,require=a.p,a.w,a.require
APPROVAL='VERIFY-PROJECT1-BUDGET'
MAX_READS=9


def optional_notification_type(response):
    """Recognize the optional AWS response omission, never an explicit wrong type.

    The PERCENTAGE in the subscriber request is from the immutable approved plan,
    not fabricated direct API evidence. A final refreshed zero-change plan must
    independently agree with the approved percentage notification configuration.
    """
    rows=response.get('Notifications')
    require(isinstance(rows,list) and len(rows)==4 and not response.get('NextToken'),
            'Incomplete notification response')
    require(all(isinstance(r,dict) and ('ThresholdType' not in r or r['ThresholdType']=='PERCENTAGE') for r in rows),
            'Explicit notification threshold type differs')
    missing=sum('ThresholdType' not in r for r in rows)
    normalized={**response,'Notifications':[{'ThresholdType':'PERCENTAGE',**r} for r in rows]}
    return a.notifications(normalized),missing


def applied_archive(path,root,work,folder,plan_manifest,inputs,account,email,baseline,head,key,before):
    path=p.m.scope.checked_folder(path,root,'stage7-budget-apply-')
    files=p.m.native.complete_manifest(path)
    need={'approved-workload.tfvars.json','terraform-cli.tfrc','approved-budget.tfplan','results.json'}
    need|={label+suffix for label in ('version','workspace','show-approved','identity','absence',
          'state-head-before','state-before','apply','state-after','state-head-after','state-old-version',
          'live-budget','live-tags','live-notifications') for suffix in ('.stdout','.stderr')}
    require(set(files)==need,'Archive is not the exact successful apply stopped at optional notification field')
    j=json.loads((path/'results.json').read_text())
    require(j.get('stage6_workload_evidence')==work.name and j.get('plan_evidence')==folder.name
            and j.get('plan_manifest_sha256')==p.digest((folder/'checksums.txt').read_bytes())
            and j.get('plan_sha256')==plan_manifest['budget.tfplan']==files['approved-budget.tfplan']
            and j.get('aws_reads')==8
            and all(j.get(k) is True for k in ('apply_attempted','apply_succeeded','state_verified','live_budget_verified'))
            and all(j.get(k) is False for k in ('notification_config_verified','actions_absent','final_noop',
                                               'email_delivery_verified','formal_acceptance')),
            'Unexpected already-applied journal')
    require(b'Apply complete! Resources: 1 added, 0 changed, 0 destroyed.' in (path/'apply.stdout').read_bytes()
            and json.loads((path/'approved-workload.tfvars.json').read_text())==inputs,
            'Apply summary or approved private inputs differ')
    actual=json.loads((path/'state-before.stdout').read_text())
    p.verify_state_same(before,actual)
    post=json.loads((path/'state-after.stdout').read_text())
    a.verify_new_state(actual,post,baseline,account,email)
    p.verify_head(head,json.loads((path/'state-head-before.stdout').read_text()),key)
    p.verify_head(head,json.loads((path/'state-old-version.stdout').read_text()),key)
    latest=json.loads((path/'state-head-after.stdout').read_text())
    p.verify_head(latest,latest,key)
    require(latest['VersionId']!=head['VersionId'],'New encrypted state version not observed')
    a.verify_live_budget(json.loads((path/'live-budget.stdout').read_text()))
    a.verify_tags(json.loads((path/'live-tags.stdout').read_text()))
    _,missing=optional_notification_type(json.loads((path/'live-notifications.stdout').read_text()))
    require(missing==4,'Exact observed four missing optional fields required')
    return path,files,post,latest


def main():
    require(len(sys.argv)==5,'Usage: stage7-budget-recover.py STAGE6_FINAL_AUDIT SUCCESSFUL_WORKLOAD_REMEDIATION VERIFIED_BUDGET_PLAN SUCCESSFUL_INTERRUPTED_APPLY')
    root=Path.home()/'.local/share/project1-security'
    work,baseline,account,alb,sink,backend_raw,bucket,key,head,owner,state,variables,count,_=p.load_baseline(Path(sys.argv[1]),Path(sys.argv[2]),root)
    folder,manifest,j,saved,inputs,email,before,show=a.load_plan(Path(sys.argv[3]),root,work,baseline,account,variables,alb,sink,
                                                                backend_raw,head,key,state,check_age=False)
    applied,hashes,post,latest=applied_archive(Path(sys.argv[4]),root,work,folder,manifest,inputs,account,email,baseline,head,key,before)
    actual=json.loads((applied/'identity.stdout').read_text())
    require(actual.get('Account')==account and actual.get('Arn')==owner['Arn'],'Archived apply identity differs')
    p.verify_plan(json.loads((applied/'show-approved.stdout').read_text()),baseline,account,email,alb,sink)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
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
                and not git('diff','--name-only',j['source_commit'],'HEAD','--',rel)
                and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA,'Current source differs from approved budget')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines()
                 if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        current={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==current and all((tf/x).is_file() and not (tf/x).is_symlink() for x in current)
                and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
                and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,
                'Current guarded backend, source or input overrides differ')
    source()
    print('Previous apply SUCCEEDED: one budget created, 65 state resources, verified live budget/Project tag.')
    print('Four exact alert thresholds observed; all four optional AWS ThresholdType response fields omitted.')
    print('Verify only: nine scoped AWS metadata reads plus Terraform read/refresh/no-change plan and temporary lock.')
    print('No apply, import, delete, backend change, notifications sent by this script or Project 2 lookup. Requests may be metered.')
    require(input('Type VERIFY-PROJECT1-BUDGET to approve: ').strip()==APPROVAL,'Owner declined verification')
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-budget-recovery-',dir=root))
    print('Private evidence directory:',out,flush=True)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(inputs,indent=2)+'\n')
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    final=out/'final.tfplan'
    report={'stage6_workload_evidence':work.name,'plan_evidence':folder.name,'applied_evidence':applied.name,
            'apply_manifest_sha256':p.digest((applied/'checksums.txt').read_bytes()),'previous_apply_verified':True,
            'new_apply_attempted':False,'aws_mutations':False,'subscribers_verified':False,'notification_config_verified':False,
            'live_threshold_type_explicit_count':None,'actions_absent':False,'final_noop':False,
            'email_delivery_verified':False,'formal_acceptance':False}
    calls=0
    def call(label,args,codes=(0,),timeout=120):
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        require(r.returncode in codes,label+' failed; retain archive, no apply')
        return r.stdout
    def terraform(label,args,codes=(0,),timeout=120):
        require(args in (['version','-json'],['workspace','show'],['state','pull'],
                         ['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-var-file='+str(varfile),'-out='+str(final)],
                         ['show','-json',str(final)]),'Recovery permits only read-only Terraform commands')
        return call(label,['terraform','-chdir='+str(tf),*args],codes,timeout)
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1
        require(calls<=MAX_READS and (service,op) in (('sts','get-caller-identity'),('s3api','head-object'),
                ('budgets','describe-notifications-for-budget'),('budgets','describe-subscribers-for-notification'),
                ('budgets','describe-budget-actions-for-budget')),'Recovery AWS read scope differs')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
                            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],timeout=60))
    def h(label):
        return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    def budget(label,op,*args):
        return aws(label,'budgets',op,'--account-id',account,'--budget-name',p.NAME,*args)
    try:
        actual=aws('identity','sts','get-caller-identity')
        require(actual.get('Account')==account and actual.get('Arn')==owner['Arn'],'Current operator differs')
        p.verify_head(latest,h('state-head-before'),key)
        version=json.loads(terraform('version',['version','-json']))
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
                and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
                and terraform('workspace',['workspace','show']).strip()==b'default','Terraform/provider/workspace differs')
        p.verify_state_same(post,json.loads(terraform('state-before',['state','pull'])))
        ns,missing=optional_notification_type(budget('live-notifications','describe-notifications-for-budget'))
        report['live_threshold_type_explicit_count']=4-missing
        print('Exact 4 live thresholds/operators: PASS; optional percentage fields explicitly returned:',4-missing,flush=True)
        for n,ident in enumerate(sorted(ns),1):
            a.verify_subscribers(budget('live-subscriber-'+str(n),'describe-subscribers-for-notification',
                                        '--notification',json.dumps(ns[ident],separators=(',',':'))),email)
        report['subscribers_verified']=True
        a.verify_actions(budget('live-actions','describe-budget-actions-for-budget'))
        report['actions_absent']=True
        print('Four exact private subscriber configurations and zero actions: PASS.',flush=True)
        terraform('final-plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
                              '-var-file='+str(varfile),'-out='+str(final)],(0,2),360)
        a.verify_final(json.loads(terraform('final-show',['show','-json',str(final)])),baseline,inputs,account,email,alb,sink)
        p.verify_state_same(post,json.loads(terraform('state-final',['state','pull'])))
        p.verify_head(latest,h('state-head-final'),key)
        source()
        require(p.m.native.complete_manifest(applied)==hashes and p.m.native.complete_manifest(folder)==manifest,
                'Original private archive changed')
        report['final_noop']=True
        report['notification_config_verified']=True
        print('STAGE 7 BUDGET VERIFICATION PASS. Prior create confirmed; fresh final plan: 65 unchanged resources.')
        if missing:
            print('Percentage type confirmed by approved configuration/refreshed Terraform view; direct API omitted optional field(s).')
        print('No new apply or mutation. Actual mailbox delivery and complete cost attribution remain unverified.')
        print('Keep private approved-workload.tfvars.json for subsequent workload plans.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=datetime.now(timezone.utc).isoformat())
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
        (out/'checksums.txt').write_text(''.join(p.digest(f.read_bytes())+'  '+f.name+'\n' for f in sorted(out.iterdir()) if f.is_file() and f.name!='checksums.txt'))
        if not report['final_noop']:
            print('Previous apply remains successful. Recovery final no-op not verified; no new apply.',flush=True)


if __name__=='__main__':
    try:main()
    except (ValueError,InvalidOperation,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,'; preserve evidence; do not apply again.',file=sys.stderr)
        sys.exit(1)
