"""Stage 7: saved plan ONLY for one $15 project-tag-filtered notification budget.

No apply, no existing budget edits, no new KMS key or backend reconfiguration.
Private email, plan, and state remain in the existing private evidence directory.
"""
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import getpass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location('workload', Path(__file__).with_name('stage6-s3-workload-remediation.py'))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
m, require = w.m, w.require
REGION = 'us-east-1'
NAME = 'project1-before-credit-monthly'
PROJECT = 'secure-container-infrastructure'
TAG = 'user:Project$' + PROJECT
ADD = 'aws_budgets_budget.stage7_project_before_credit'
EMAIL = 'stage7_budget_email'
BASE = 'a4f4a0e2ce04a1e0625809ec3e33b26a4d9c87f8'
SOURCE = 'automation/terraform/workload/project1-budget.tf'
SOURCE_SHA = 'baff41a1e581c9e42145cc51ae8514e1ffa8ab16'
STATE_PATH = 'project1/workload/terraform.tfstate'
COST_TYPES = {k: k not in ('include_credit', 'include_refund', 'use_amortized', 'use_blended') for k in (
    'include_credit', 'include_refund', 'include_discount', 'include_other_subscription', 'include_recurring',
    'include_subscription', 'include_support', 'include_tax', 'include_upfront', 'use_amortized', 'use_blended')}
NOTIFICATIONS = {('ACTUAL', 50), ('ACTUAL', 80), ('ACTUAL', 100), ('FORECASTED', 100)}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def valid_email(value):
    return (isinstance(value, str) and 3 <= len(value) <= 254 and value.isascii()
            and re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", value) is not None)


def verify_budget(v, account, email):
    require(valid_email(email) and v.get('account_id') == account and v.get('name') == NAME
            and v.get('budget_type') == 'COST' and v.get('time_unit') == 'MONTHLY'
            and v.get('limit_unit') == 'USD' and Decimal(str(v.get('limit_amount'))) == Decimal('15'),
            'Exact approved budget name, account, type, period or amount differs')
    require(v.get('cost_filter') == [{'name': 'TagKeyValue', 'values': [TAG]}]
            and not v.get('filter_expression') and not v.get('metrics')
            and not v.get('billing_view_arn') and not v.get('auto_adjust_data') and not v.get('planned_limit'),
            'Unexpected budget filter or automatic budget settings')
    require(v.get('cost_types') == [COST_TYPES], 'Before-credit/refund unblended cost types differ')
    rows = v.get('notification')
    require(isinstance(rows, list) and len(rows) == 4, 'Exactly four notifications required')
    actual = set()
    for row in rows:
        require(row.get('comparison_operator') == 'GREATER_THAN' and row.get('threshold_type') == 'PERCENTAGE'
                and row.get('subscriber_email_addresses') == [email] and not row.get('subscriber_sns_topic_arns'),
                'Notification threshold or private recipient differs')
        actual.add((row.get('notification_type'), row.get('threshold')))
    require(actual == NOTIFICATIONS, 'Actual/forecast threshold set differs')
    require(v.get('tags_all') == {'Project': PROJECT, 'ManagedBy': 'Terraform'}, 'Budget resource tags differ')


def verify_plan(plan, baseline, account, email, alb, sink):
    require(plan.get('applyable') is True and plan.get('complete') is True and plan.get('errored') is False
            and not plan.get('deferred_changes'), 'Plan incomplete or not applyable')
    # The only tolerated metadata mirror is the exact previously reviewed ALB S3 logging mirror.
    if plan.get('resource_drift'):
        require(bool(baseline.get('resource_drift')), 'New resource drift; stop before apply')
        w.mirror_only(baseline['resource_drift'], alb, sink)
        w.mirror_only(plan['resource_drift'], alb, sink)
    require(plan.get('variables') == {**baseline['variables'], EMAIL: {'value': email}},
            'Plan inputs differ beyond the approved private email')
    old, new = w.managed(baseline), w.managed(plan)
    require(len(old) == 64 and ADD not in old and set(new) == set(old) | {ADD},
            'Expected exactly one new budget and 64 existing resources')
    for addr, prev in old.items():
        c = new[addr]
        require(prev['actions'] == ['no-op'] and c['actions'] == ['no-op'] and c['before'] == c['after'] == prev['after']
                and not c.get('importing') and not c.get('replace_paths'), 'Existing resource changed or differs from final baseline')
    c = new[ADD]
    require(c['actions'] == ['create'] and c['before'] is None and not c.get('importing') and not c.get('replace_paths'),
            'Budget must be a new create, not import/update/delete')
    verify_budget(c['after'], account, email)
    require(all(x['change']['actions'] in (['no-op'], ['read']) for x in plan['resource_changes'] if x['mode'] != 'managed')
            and all(x['actions'] == ['no-op'] for x in plan.get('output_changes', {}).values()),
            'Unexpected data-source or output change')


def verify_head(before, after, key):
    require(before.get('VersionId') not in (None, '', 'null') and before.get('ETag') and before.get('ContentLength', 0) > 0
            and before.get('ServerSideEncryption') == 'aws:kms' and before.get('SSEKMSKeyId') == key
            and all(after.get(k) == before.get(k) for k in ('VersionId', 'ETag', 'ContentLength', 'ServerSideEncryption', 'SSEKMSKeyId')),
            'Exact KMS-encrypted workload state version changed')


def canonical_checks(rows):
    # Terraform's v4 state aggregates checks by configuration address, and
    # individual check objects by object address. Their serialized order is not
    # a property of the check. Preserve every status, message and other field.
    require(isinstance(rows, list), 'Unexpected state check-results representation')
    result = {}
    for row in rows:
        require(isinstance(row, dict) and all(isinstance(row.get(k), str) and row[k]
                for k in ('object_kind', 'config_addr', 'status')), 'Malformed state check aggregate')
        identity = (row['object_kind'], row['config_addr'])
        require(identity not in result, 'Duplicate state check aggregate')
        record = dict(row)
        if isinstance(row.get('objects'), list):
            objects = {}
            for obj in row['objects']:
                require(isinstance(obj, dict) and all(isinstance(obj.get(k), str) and obj[k]
                        for k in ('object_addr','status')), 'Malformed state check object')
                addr = obj['object_addr']
                require(addr not in objects, 'Duplicate state check object')
                objects[addr] = obj
            record['objects'] = objects
        else:
            require(row.get('objects') is None, 'Unexpected state check object representation')
        result[identity] = record
    return result


def verify_state_same(before, after):
    """Return True only for a verified order-only difference in check_results."""
    require(isinstance(before, dict) and isinstance(after, dict), 'Invalid workload state')
    if before == after:
        return False
    require(before.keys() == after.keys() and 'check_results' in before
            and all(before[k] == after[k] for k in before if k != 'check_results'),
            'State contents differ outside check_results; stop before further actions')
    require(canonical_checks(before['check_results']) == canonical_checks(after['check_results']),
            'Check-result content (not merely order) differs; stop before further actions')
    return True


def missing_budget_response(stdout, stderr):
    # This is used ONLY for the exact DescribeBudget subprocess. Prefer the official
    # structured AWS CLI error code; older CLIs can ignore AWS_CLI_ERROR_FORMAT.
    if stdout.strip():
        return False
    try:
        detail = json.loads(stderr)
    except (ValueError, UnicodeError):
        # AWS CLI enhanced and legacy human-readable formats, including the new
        # aws: [ERROR]: prefix and optional retry-count annotation.
        return re.search(
            rb'^[ \t]*(?:aws: \[ERROR\]:[ \t]*)?An error occurred \(NotFoundException\) when calling the DescribeBudget operation(?: \(reached max retries: 0\))?:',
            stderr, re.MULTILINE) is not None
    return (isinstance(detail, dict) and detail.get('Code') == 'NotFoundException'
            and isinstance(detail.get('Message'), str))


def only_absent(result):
    # A successful existing-budget read (even empty), denial or error other than
    # NotFoundException must never be accepted as absence.
    require(result.returncode != 0 and missing_budget_response(result.stdout, result.stderr),
            'Budget exists or absence could not be verified; no import, overwrite or cleanup')


def resume_email(folder, root, work, owner, variables):
    # Reuse only the saved private recipient from the exact interrupted pre-plan attempt.
    # This is NOT evidence of current budget absence: the next attempt repeats the live read.
    folder = m.scope.checked_folder(folder, root, 'stage7-budget-plan-')
    files = m.native.complete_manifest(folder)
    early = {'approved-workload.tfvars.json', 'terraform-cli.tfrc', 'results.json',
             'identity.stdout', 'identity.stderr', 'exact-budget-absence.stdout', 'exact-budget-absence.stderr'}
    late = early | {label + suffix for label in ('state-head-before','version','workspace','state-before')
                    for suffix in ('.stdout','.stderr')}
    require(set(files) in (early, late), 'Interrupted budget archive contains unexpected files; no automatic resume')
    state_review = set(files) == late
    j = json.loads((folder/'results.json').read_text())
    require(j.get('stage6_workload_evidence') == work.name
            and j.get('stage6_workload_manifest_sha256') == digest((work/'checksums.txt').read_bytes())
            and j.get('budget_usd') == 15 and j.get('budget_period') == 'MONTHLY'
            and type(j.get('aws_reads')) is int and j['aws_reads'] == (3 if state_review else 2)
            and all(j.get(k) is False for k in ('plan_verified', 'apply_attempted', 'aws_mutations', 'formal_acceptance')),
            'Interrupted budget journal differs; no automatic resume')
    actual = json.loads((folder/'identity.stdout').read_text())
    require(actual.get('Account') == owner['Account'] and actual.get('Arn') == owner['Arn'],
            'Interrupted budget identity differs')
    # The old response is preserved but is not a gate or proof of absence.
    # This path authorizes reuse of the private input only; the fresh exact API
    # response below must independently prove absence, even if the old read failed
    # for another reason or returned an existing budget.
    if state_review:
        # Verify the prior interruption locally before allowing any new AWS reads.
        # Fresh identity, exact budget absence, state metadata and contents remain mandatory.
        head = json.loads((work/'state-head-after.stdout').read_text())
        verify_head(head, json.loads((folder/'state-head-before.stdout').read_text()), head['SSEKMSKeyId'])
        v = json.loads((folder/'version.stdout').read_text())
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)', v['terraform_version'])
                and v['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
                and (folder/'workspace.stdout').read_bytes().strip() == b'default',
                'Interrupted Terraform version/provider/workspace differs')
        order_only = verify_state_same(json.loads((work/'state-after.stdout').read_text()),
                                       json.loads((folder/'state-before.stdout').read_text()))
        print('Archived state comparison: PASS; check-results order only.' if order_only else
              'Archived state comparison: PASS; exact state contents.')
    inputs = json.loads((folder/'approved-workload.tfvars.json').read_text())
    email = inputs.get(EMAIL)
    require(valid_email(email) and inputs == {**variables, EMAIL:email},
            'Interrupted private inputs differ from approved baseline')
    return email


def load_baseline(stage6, work, root):
    a = m.native.gate.tags.baseline.archive
    initial, summary, count = a.read_archive(stage6, root)
    a.inspect(initial, summary)
    work = m.scope.checked_folder(work, root, 'stage6-s3-workload-remediation-')
    hashes = m.native.complete_manifest(work)
    j = json.loads((work / 'results.json').read_text())
    require(all(j.get(k) is True for k in ('backend_reconfigured', 'apply_succeeded', 'state_kms_verified',
                'old_state_version_preserved', 'live_logging_verified', 'final_noop', 'unchanged_workload'))
            and j.get('restore_only') is False and j.get('formal_acceptance') is False
            and 'Apply complete! Resources: 1 added, 0 changed, 0 destroyed.' in (work / 'apply.stdout').read_text(),
            'Exact successful Stage 6 workload archive required')
    final = json.loads((work / 'final-show.stdout').read_text())
    prior = w.managed(final)
    account = initial['variables']['expected_account_id']['value']
    require(final['variables']['expected_account_id']['value'] == account and len(prior) == 64
            and ADD not in prior and not final.get('errored') and final.get('complete') is True
            and all(c['actions'] == ['no-op'] and c['before'] == c['after'] for c in prior.values()),
            'Verified 64-resource workload baseline differs')
    alb = prior['aws_s3_bucket.access_logs']['after']['bucket']
    log = prior[w.ADD]['after']
    sink = final['variables'][w.VAR]['value']
    w.verify_logging(log, alb, sink)
    w.mirror_only(final.get('resource_drift'), alb, sink)
    backend_raw = (work / 'backend-after.json').read_bytes()
    cfg = json.loads(backend_raw)['backend']['config']
    bucket, key = cfg['bucket'], cfg['kms_key_id']
    m.scope.backend_identity(json.loads(backend_raw), bucket)
    require(cfg['allowed_account_ids'] == [account] and cfg['key'] == STATE_PATH and cfg['region'] == REGION
            and cfg['encrypt'] is True and cfg['use_lockfile'] is True and not cfg.get('sse_customer_key')
            and re.fullmatch(r'arn:aws:kms:us-east-1:' + account + r':key/[0-9a-f-]{36}', key),
            'Exact account-guarded KMS backend required')
    head = json.loads((work / 'state-head-after.stdout').read_text())
    verify_head(head, head, key)
    owner = json.loads((work / 'identity.stdout').read_text())
    require(owner.get('Account') == account and owner.get('Arn', '').startswith(f'arn:aws:iam::{account}:user/'),
            'Reviewed operator identity differs')
    state = json.loads((work / 'state-after.stdout').read_text())
    require(set(w.state_rows(state)) == set(prior), 'Archived state inventory differs')
    variables = json.loads((work / 'approved-workload.tfvars.json').read_text())
    require(variables == {k:v['value'] for k,v in final['variables'].items()} and EMAIL not in variables,
            'Archived approved inputs differ')
    return work, final, account, alb, sink, backend_raw, bucket, key, head, owner, state, variables, count, hashes


def main():
    require(len(sys.argv) in (3, 4), 'Usage: stage7-budget-plan.py STAGE6_FINAL_AUDIT SUCCESSFUL_WORKLOAD_REMEDIATION [INTERRUPTED_BUDGET_PLAN]')
    root = Path.home() / '.local/share/project1-security'
    work, baseline, account, alb, sink, backend_raw, bucket, key, head, owner, state, variables, count, _ = load_baseline(Path(sys.argv[1]), Path(sys.argv[2]), root)
    repo = Path(__file__).resolve().parents[2]
    tf = repo / 'automation/terraform/workload'
    backend = tf / '.terraform/terraform.tfstate'
    require(backend.is_file() and not backend.is_symlink() and backend.read_bytes() == backend_raw,
            'Current backend differs; do not init or migrate state')
    env = {k:v for k,v in os.environ.items() if not k.startswith(('TF_', 'TERRAFORM_', 'CHECKPOINT_', 'AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_MAX_ATTEMPTS='1', AWS_PAGER='', AWS_CLI_AUTO_PROMPT='off',
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true', AWS_CLI_ERROR_FORMAT='json', TF_IN_AUTOMATION='1', CHECKPOINT_DISABLE='1')

    def git(*args):
        p = subprocess.run(['git', *args], cwd=repo, env=env, capture_output=True, timeout=30)
        require(p.returncode == 0, 'Git source check failed')
        return p.stdout.decode().strip()

    def source_guard():
        require(git('branch', '--show-current') == 'feature/terraform-docker-automation' and not git('status', '--porcelain'),
                'Expected clean Project 1 feature branch')
        require(git('diff', '--name-only', BASE, 'HEAD', '--', str(tf.relative_to(repo))) == SOURCE,
                'Workload source changes differ from budget only')
        raw = (repo / SOURCE).read_bytes()
        require(m.blob_sha(raw) == SOURCE_SHA, 'Reviewed budget source changed')
        rel = tf.relative_to(repo).as_posix()
        tracked = {Path(x).name for x in git('ls-files', '--', rel + '/').splitlines()
                   if str(Path(x).parent) == rel and x.endswith(('.tf', '.tf.json', '.terraform.lock.hcl'))}
        actual = {x.name for x in tf.iterdir() if x.name.endswith(('.tf', '.tf.json', '.terraform.lock.hcl'))}
        require(tracked == actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual),
                'Unexpected local Terraform source override')
        require(not any(x.name in ('terraform.tfvars', 'terraform.tfvars.json') or x.name.endswith(('.auto.tfvars', '.auto.tfvars.json')) for x in tf.iterdir()),
                'Unexpected automatically loaded input file; use reviewed private explicit inputs')

    source_guard()
    print(f'{count} archived Stage 6 checksums and successful KMS workload archive verified; 64 existing resources.')
    print('Plan only: one $15 monthly Project 1 tag-filtered budget, four direct email alerts; no actions or reports.')
    print('Four scoped metadata reads plus Terraform state reads, refresh and temporary lock; requests may be metered.')
    print('No apply, backend init, notification sending, Project 2 lookup, workload restart or resource modification.')
    require(sys.stdin.isatty(), 'Run in your own interactive terminal for private email input')
    if len(sys.argv) == 4:
        email = resume_email(Path(sys.argv[3]), root, work, owner, variables)
        print('Verified interrupted pre-plan evidence; reusing previously confirmed private email.')
        print('Fresh exact budget-name absence and identity checks still required.')
    else:
        email = getpass.getpass('Budget alert email (hidden as you type): ').strip()
        require(valid_email(email), 'Enter one valid email address')
        require(getpass.getpass('Confirm same email (hidden): ').strip() == email, 'Email confirmation differs')
    require(input('Type PLAN-PROJECT1-BUDGET to approve: ').strip() == 'PLAN-PROJECT1-BUDGET', 'Owner declined plan')
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix='stage7-budget-plan-', dir=root))
    print('Private plan evidence directory:', out, flush=True)
    varfile = out / 'approved-workload.tfvars.json'
    varfile.write_text(json.dumps({**variables, EMAIL: email}, indent=2) + '\n')
    cli = out / 'terraform-cli.tfrc'; cli.write_text('disable_checkpoint = true\n'); env['TF_CLI_CONFIG_FILE'] = str(cli)
    saved = out / 'budget.tfplan'
    journal = {'stage6_workload_evidence': work.name, 'stage6_workload_manifest_sha256': digest((work/'checksums.txt').read_bytes()),
               'budget_usd': 15, 'budget_period': 'MONTHLY', 'plan_verified': False, 'apply_attempted': False,
               'aws_mutations': False, 'formal_acceptance': False}
    calls = 0

    def call(label, args, expected=(0,), timeout=120, allow_absent=False):
        p = subprocess.run(args, cwd=repo, env=env, capture_output=True, timeout=timeout)
        (out/(label+'.stdout')).write_bytes(p.stdout); (out/(label+'.stderr')).write_bytes(p.stderr)
        if allow_absent:
            require(args[:3] == ['aws','budgets','describe-budget'] and args[3:7] == ['--account-id',account,'--budget-name',NAME],
                    'Unexpected exact missing-budget operation')
            only_absent(p)
        else: require(p.returncode in expected, label + ' failed; keep private evidence')
        return p.stdout

    def terraform(label, args, expected=(0,), timeout=120):
        require(args[0] in ('version', 'workspace', 'validate', 'state', 'plan', 'show') and
                (args[0] != 'state' or args == ['state','pull']) and (args[0] != 'workspace' or args == ['workspace','show']),
                'Plan-only Terraform command differs')
        return call(label, ['terraform','-chdir='+str(tf),*args], expected, timeout)

    def aws(label, service, operation, *args, absent=False):
        nonlocal calls
        calls += 1
        require(calls <= 4 and (service, operation) in (('sts','get-caller-identity'), ('s3api','head-object'), ('budgets','describe-budget')),
                'AWS read scope differs')
        return call(label, ['aws',service,operation,*args,'--region',REGION,'--output','json','--no-cli-pager','--no-paginate',
                           '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'], timeout=60, allow_absent=absent)

    def state_head(label):
        return json.loads(aws(label,'s3api','head-object','--bucket',bucket,'--key',STATE_PATH,'--expected-bucket-owner',account))

    try:
        actual = json.loads(aws('identity','sts','get-caller-identity'))
        require(actual.get('Account')==account and actual.get('Arn')==owner['Arn'], 'Current AWS operator differs')
        aws('exact-budget-absence','budgets','describe-budget','--account-id',account,'--budget-name',NAME,absent=True)
        print('Exact budget name absent; no other budgets queried.', flush=True)
        verify_head(head,state_head('state-head-before'),key)
        v = json.loads(terraform('version',['version','-json']))
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',v['terraform_version']) and
                v['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0','Pinned Terraform/provider differs')
        require(terraform('workspace',['workspace','show']).strip()==b'default','Unexpected workspace')
        current = json.loads(terraform('state-before',['state','pull']))
        before_order_only = verify_state_same(state, current)
        print('Current state matches archived state; check-results order only.' if before_order_only else
              'Current state exactly matches archived state.', flush=True)
        valid=json.loads(terraform('validate',['validate','-json']))
        require(valid.get('valid') is True and valid.get('error_count')==0 and valid.get('warning_count')==0,'Terraform schema validation differs')
        require(backend.read_bytes()==backend_raw,'Backend changed before planning')
        terraform('plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-var-file='+str(varfile),'-out='+str(saved)],(2,),360)
        show=json.loads(terraform('show',['show','-json',str(saved)]))
        verify_plan(show,baseline,account,email,alb,sink)
        after_order_only = verify_state_same(current, json.loads(terraform('state-after',['state','pull'])))
        require(backend.read_bytes()==backend_raw,'Backend changed during planning')
        verify_head(head,state_head('state-head-after'),key)
        source_guard()
        journal.update(plan_verified=True, plan_sha256=digest(saved.read_bytes()), backend_sha256=digest(backend_raw),
                       source_commit=git('rev-parse','HEAD'), state_lineage=current['lineage'], state_serial=current['serial'],
                       reviewed_mirror_drift=bool(show.get('resource_drift')),
                       check_results_order_only_before=before_order_only, check_results_order_only_after=after_order_only)
        print('PLAN PASS: one budget create, 64 existing no-ops, zero updates/deletes/replacements or unexpected drift.')
        print('Four alerts; email hidden. State/backend unchanged, no other AWS mutation. Nothing applied.')
    finally:
        journal.update(aws_reads=calls, observed_at_utc=datetime.now(timezone.utc).isoformat())
        (out/'results.json').write_text(json.dumps(journal,indent=2)+'\n')
        (out/'checksums.txt').write_text(''.join(digest(x.read_bytes())+'  '+x.name+'\n' for x in sorted(out.iterdir()) if x.is_file() and x.name!='checksums.txt'))


if __name__=='__main__':
    try:
        main()
    except (ValueError, InvalidOperation, TypeError, KeyError, IndexError, OSError, EOFError, subprocess.SubprocessError) as e:
        print('BLOCKED:', str(e) if type(e) is ValueError else type(e).__name__, '; no apply. Preserve private evidence.',file=sys.stderr)
        sys.exit(1)
