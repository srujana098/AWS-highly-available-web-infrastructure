"""Safety tests for the isolated synthetic delivery design and archived no-op gate."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage7_eventbridge_live_retry import failed_fixture
from test_stage7_monitoring_apply import write,manifest
from test_stage7_monitoring_plan import A

spec=importlib.util.spec_from_file_location('event_delivery',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-delivery-test.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
NONCE='0123456789abcdef01234567'
GROUP=f'arn:aws:logs:{r.p.REGION}:{A}:log-group:{r.g.GROUP}'
EVENT='01234567-89ab-cdef-0123-456789abcdef'

class IsolatedDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.design=r.design(A,NONCE,GROUP)

    def test_actual_exact_owner_scope_and_expiry(self):
        gate=r.AUTHORIZATION;now=r.a.a.utc(gate['approved_at_utc'])
        self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
        for k,val in [('production_rule_change',True),('synthetic_events',2),('max_write_calls',8),('project2',True),
                      ('cleanup_exact_test_resources',False),('limit_inr',8000)]:
            with self.subTest(k=k),self.assertRaises(ValueError):r.cost_gate({**gate,k:val},now)
        deadline=r.a.a.utc(gate['review_deadline_utc'])
        with self.assertRaises(ValueError):r.cost_gate(gate,deadline-timedelta(minutes=14),start=True)
        with self.assertRaises(ValueError):r.cost_gate(gate,deadline+timedelta(seconds=1))

    def test_exact_requests_one_synthetic_event_only(self):
        d=self.design;req=d['requests']
        self.assertEqual(tuple(req),r.WRITES)
        self.assertNotEqual(d['name'],r.g.RULE)
        self.assertNotEqual(d['name'],'default')
        self.assertEqual(req['put-targets']['Targets'],[{'Id':r.TARGET,'Arn':GROUP,'RetryPolicy':{'MaximumEventAgeInSeconds':60,'MaximumRetryAttempts':0}}])
        self.assertEqual(req['put-rule']['EventBusName'],d['bus'])
        self.assertEqual(req['put-rule']['State'],'ENABLED')
        self.assertEqual(json.loads(req['put-rule']['EventPattern']),d['pattern'])
        self.assertEqual(len(req['put-events']['Entries']),1)
        entry=req['put-events']['Entries'][0]
        self.assertEqual(entry['EventBusName'],d['bus'])
        self.assertFalse(entry['Source'].startswith('aws.'))
        self.assertEqual(json.loads(entry['Detail']),d['detail'])
        self.assertTrue(d['detail']['synthetic'])
        self.assertEqual(req['remove-targets']['Ids'],[r.TARGET])
        self.assertEqual(req['delete-rule'],{'Name':d['name'],'EventBusName':d['bus']})
        self.assertEqual(req['delete-event-bus'],{'Name':d['name']})
        with self.assertRaises(ValueError):r.design(A,'default',GROUP)
        with self.assertRaises(ValueError):r.design(A,NONCE,GROUP+'-other')

    def test_private_bus_ownership(self):
        d=self.design;bus={'Name':d['name'],'Arn':d['bus'],'Description':r.DESCRIPTION}
        tags={'Tags':d['tags']};r.verify_bus(bus,tags,d)
        for changed in ({**bus,'Policy':'public'}, {**bus,'Arn':'other'}, {**bus,'DeadLetterConfig':{'Arn':'other'}}):
            with self.assertRaises(ValueError):r.verify_bus(changed,tags,d)
        with self.assertRaises(ValueError):r.verify_bus(bus,{'Tags':[]},d)

    def test_rule_and_target_exact_and_only(self):
        d=self.design
        row={'Name':d['name'],'Arn':d['rule'],'EventBusName':d['name'],'State':'ENABLED','Description':r.DESCRIPTION,
             'EventPattern':json.dumps(d['pattern'])}
        r.verify_test_rule({'Rules':[row]},d)
        r.verify_test_target({'Targets':[d['target']]},d)
        for changed in ({'Rules':[row,row]},{'Rules':[{**row,'State':'DISABLED'}]},{'Rules':[{**row,'EventPattern':'{}'}]}):
            with self.assertRaises(ValueError):r.verify_test_rule(changed,d)
        for changed in ({'Targets':[]},{'Targets':[d['target'],d['target']]},{'Targets':[{**d['target'],'RoleArn':'other'}]}):
            with self.assertRaises(ValueError):r.verify_test_target(changed,d)

    def test_default_bus_and_log_forwarding_fail_closed(self):
        r.verify_default_rules({'Rules':[{'State':'DISABLED','EventPattern':'{}'},
            {'State':'ENABLED','EventPattern':'{"source":["aws.ecs"]}'}]})
        for z in ({'Rules':[{'State':'ENABLED','EventPattern':'{}'}]},
                  {'Rules':[{'State':'ENABLED','EventPattern':'{"source":["aws.events"]}'}]},
                  {'Rules':[{'State':'ENABLED','EventPattern':'{"source":[{"prefix":"aws."}]}'}]},
                  {'Rules':[],'NextToken':'page'}):
            with self.assertRaises(ValueError):r.verify_default_rules(z)
        r.exact_filters({'subscriptionFilters':[]},{'metricFilters':[]},{'accountPolicies':[]},{'accountPolicies':[]})
        with self.assertRaises(ValueError):
            r.exact_filters({'subscriptionFilters':[{}]},{'metricFilters':[]},{'accountPolicies':[]},{'accountPolicies':[]})
        with self.assertRaises(ValueError):
            r.exact_filters({'subscriptionFilters':[]},{'metricFilters':[]},{'accountPolicies':[{}]},{'accountPolicies':[]})
        with self.assertRaises(ValueError):
            r.exact_filters({'subscriptionFilters':[]},{'metricFilters':[]},{'accountPolicies':[]},{'accountPolicies':[{}]})

    def test_exact_event_id_and_log_message(self):
        d=self.design
        self.assertEqual(r.published_id({'FailedEntryCount':0,'Entries':[{'EventId':EVENT}]}),EVENT)
        for z in ({'FailedEntryCount':1,'Entries':[{'ErrorCode':'failure'}]}, {'FailedEntryCount':0,'Entries':[]}):
            with self.assertRaises(ValueError):r.published_id(z)
        result={'events':[{'timestamp':2000,'message':json.dumps({'id':EVENT,'source':r.SOURCE,'detail-type':r.DETAIL_TYPE,
            'account':A,'region':r.p.REGION,'detail':d['detail'],'resources':[]})}]}
        self.assertEqual(r.verify_log(result,EVENT,d,A,1000),1)
        self.assertEqual(r.verify_log({'events':[]},EVENT,d,A,1000),0)
        with self.assertRaises(ValueError):r.verify_log(result,'different',d,A,1000)
        with self.assertRaises(ValueError):r.verify_log(result,EVENT,d,A,3000)
        self.assertEqual(r.verify_log({**result,'nextToken':'page'},EVENT,d,A,1000),1)
        self.assertEqual(r.verify_log({'events':[],'nextToken':'page'},EVENT,d,A,1000),0)
        bad=deepcopy(result);msg=json.loads(bad['events'][0]['message']);msg['detail']['synthetic']=False
        bad['events'][0]['message']=json.dumps(msg)
        with self.assertRaises(ValueError):r.verify_log(bad,EVENT,d,A,1000)

    def test_complete_retry_evidence_and_wrong_journal_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);prior,_,ctx,_=failed_fixture(root);ctx['archives']=()
            pm=r.p.m.native.complete_manifest(prior)
            folder=root/r.RETRY_NAME;folder.mkdir();(root/r.q.MARKER).write_text(folder.name+'\n')
            labels=('version','workspace','validate','canonical-after','identity','state-head-before','state-before','plan','show','state-after','state-head-after')
            for label in labels:
                for suf in ('.stdout','.stderr'):(folder/(label+suf)).write_bytes(b'')
            for label in ('version','workspace','validate','canonical-after','identity','state-head-before','state-before'):
                (folder/(label+'.stdout')).write_bytes((prior/(label+'.stdout')).read_bytes())
            for label,old in [('state-after','state-before'),('state-head-after','state-head-before')]:
                (folder/(label+'.stdout')).write_bytes((prior/(old+'.stdout')).read_bytes())
            for name in ('terraform-cli.tfrc','approved-workload.tfvars.json'):
                (folder/name).write_bytes((prior/name).read_bytes())
            (folder/'eventbridge-noop.tfplan').write_bytes(b'synthetic only')
            write(folder,'show.stdout',{})
            stamp=r.a.a.utc(r.q.RETRY_AUTHORIZATION['approved_at_utc'])+timedelta(minutes=1)
            j={'source_commit':r.RETRY_COMMIT,'source_candidate_sha256':r.p.digest(ctx['raw']),
                'authorization':r.q.RETRY_AUTHORIZATION,'apply_evidence':ctx['folder'].name,
                'interrupted_evidence':prior.name,'interrupted_manifest_sha256':r.p.digest((prior/'checksums.txt').read_bytes()),
                'archives':{prior.name:r.p.digest((prior/'checksums.txt').read_bytes())},
                'archived_direct_reads':9,'aws_reads':3,'managed_noops':80,'observed_at_utc':stamp.isoformat(),
                'reviewed_metadata_drift':[],
                **{k:True for k in ('archived_live_configuration_verified','source_reconciled','final_noop','state_unchanged_verified')},
                **{k:False for k in ('rule_enabled','delivery_verified','event_published','aws_mutations','formal_acceptance')}}
            write(folder,'results.json',j);manifest(folder)
            with patch.object(r.l,'verify_noop',return_value=[]):
                self.assertEqual(r.retry_archive(folder,root,ctx,prior,pm,stamp)[0],folder)
                for k,val in [('final_noop',False),('managed_noops',79),('event_published',True),('state_unchanged_verified',False)]:
                    write(folder,'results.json',{**j,k:val});manifest(folder)
                    with self.assertRaises(ValueError):r.retry_archive(folder,root,ctx,prior,pm,stamp)

    def run_fake_lifecycle(self,fail_op=None):
        """Run the real orchestration against a stateful fake CLI; never AWS."""
        import contextlib
        import io
        import os
        import subprocess

        with tempfile.TemporaryDirectory() as td:
            home=Path(td);root=home/'.local/share/project1-security';root.mkdir(parents=True)
            prior,_,ctx,_=failed_fixture(root);pm=r.p.m.native.complete_manifest(prior)
            retry=root/r.RETRY_NAME;retry.mkdir();write(retry,'results.json',{});manifest(retry)
            rm=r.p.m.native.complete_manifest(retry);ctx['archives']=()
            repo=home/'repo';tf=repo/'automation/terraform/workload';(tf/'.terraform').mkdir(parents=True)
            (tf/r.g.FILE).write_bytes(ctx['raw']);ctx['hashes']={r.g.FILE:r.p.digest(ctx['raw'])}
            ctx['backend_raw']=b'synthetic backend';(tf/'.terraform/terraform.tfstate').write_bytes(ctx['backend_raw'])
            ctx['bucket']='synthetic-test-backend'
            route=self.design;live={'bus':False,'rule':False,'target':False,'published':False};calls=[]
            rule={'Name':route['name'],'Arn':route['rule'],'EventBusName':route['name'],'State':'ENABLED',
                  'Description':r.DESCRIPTION,'EventPattern':json.dumps(route['pattern'])}
            def response(args,obj=None,code=0,error=None):
                return subprocess.CompletedProcess(args,code,json.dumps(obj).encode() if obj is not None else b'',
                    json.dumps(error).encode() if error else b'')
            def cli(args,**kw):
                if args[0]=='git':
                    if args[1]=='branch':out=b'feature/terraform-docker-automation\n'
                    elif args[1]=='rev-parse':out=b'synthetic-commit\n'
                    else:out=b''
                    return subprocess.CompletedProcess(args,0,out,b'')
                if args[0]=='terraform':
                    self.assertEqual(args[-2:],['state','pull']);return response(args,ctx['state'])
                self.assertEqual(args[0],'aws');service,op=args[1:3]
                def arg(k):return args[args.index(k)+1]
                self.assertIn('--no-paginate',args)
                if op in r.WRITES:
                    req=json.loads(arg('--cli-input-json'));self.assertEqual(req,route['requests'][op]);calls.append(op)
                    if op==fail_op:
                        if op=='put-targets':return response(args,{'FailedEntryCount':1,'FailedEntries':[{'TargetId':r.TARGET,'ErrorCode':'failed'}]})
                        return response(args,{'FailedEntryCount':1,'Entries':[{'ErrorCode':'failed'}]})
                    if op=='create-event-bus':live['bus']=True;return response(args,{'EventBusArn':route['bus']})
                    if op=='put-rule':live['rule']=True;return response(args,{'RuleArn':route['rule']})
                    if op=='put-targets':live['target']=True;return response(args,{'FailedEntryCount':0,'FailedEntries':[]})
                    if op=='put-events':
                        self.assertTrue(live['bus'] and live['rule'] and live['target']);live['published']=True
                        return response(args,{'FailedEntryCount':0,'Entries':[{'EventId':EVENT}]})
                    if op=='remove-targets':live['target']=False;return response(args,{'FailedEntryCount':0,'FailedEntries':[]})
                    if op=='delete-rule':self.assertFalse(live['target']);live['rule']=False;return response(args)
                    if op=='delete-event-bus':self.assertFalse(live['rule']);live['bus']=False;return response(args)
                if op=='get-caller-identity':return response(args,ctx['owner'])
                if op=='head-object':return response(args,ctx['head'])
                if op=='describe-rule':return response(args,json.loads((prior/'rule.stdout').read_text()))
                if op=='list-targets-by-rule':
                    if arg('--event-bus-name')=='default':return response(args,json.loads((prior/'targets.stdout').read_text()))
                    return response(args,{'Targets':[route['target']] if live['target'] else []})
                sources={'describe-key':'key-alias','get-key-rotation-status':'key-rotation','get-key-policy':'key-policy',
                    'describe-log-groups':'log-group','describe-resource-policies':'log-policy'}
                if op in sources:return response(args,json.loads((prior/(sources[op]+'.stdout')).read_text()))
                if op=='describe-subscription-filters':return response(args,{'subscriptionFilters':[]})
                if op=='describe-metric-filters':return response(args,{'metricFilters':[]})
                if op=='describe-account-policies':return response(args,{'accountPolicies':[]})
                if op=='list-rules':return response(args,{'Rules':[rule] if arg('--event-bus-name')!='default' and live['rule'] else []})
                if op=='describe-event-bus':
                    self.assertEqual(arg('--name'),route['name'])
                    if not live['bus']:return response(args,code=254,error={'Error':{'Code':'ResourceNotFoundException','Message':'synthetic absence'}})
                    return response(args,{'Name':route['name'],'Arn':route['bus'],'Description':r.DESCRIPTION})
                if op=='list-tags-for-resource':return response(args,{'Tags':route['tags']})
                if op=='filter-log-events':
                    self.assertTrue(live['published']);start=int(arg('--start-time'))
                    return response(args,{'events':[{'timestamp':start+1,'message':json.dumps({'id':EVENT,'source':r.SOURCE,
                        'detail-type':r.DETAIL_TYPE,'account':A,'region':r.p.REGION,'detail':route['detail'],'resources':[]})}]})
                raise AssertionError('Unexpected fake command '+service+' '+op)
            old_umask=os.umask(0o077)
            try:
                with contextlib.ExitStack() as stack:
                    for obj,name,val in [
                        (r,'__file__',str(repo/'automation/verify/test.py')),(r.sys,'argv',['test.py']+['fake']*12),
                    ]:stack.enter_context(patch.object(obj,name,val))
                    stack.enter_context(patch.object(Path,'home',return_value=home))
                    stack.enter_context(patch.object(r.r,'reconcile',return_value=({},ctx)))
                    stack.enter_context(patch.object(r.q,'interrupted_archive',return_value=(prior,pm)))
                    stack.enter_context(patch.object(r,'retry_archive',return_value=(retry,rm)))
                    stack.enter_context(patch.object(r,'cost_gate',return_value=(3850,150)))
                    stack.enter_context(patch.object(r.secrets,'token_hex',return_value=NONCE))
                    stack.enter_context(patch.object(r.subprocess,'run',side_effect=cli))
                    stack.enter_context(patch.object(r.time,'sleep',return_value=None))
                    stack.enter_context(patch.object(r.sys.stdin,'isatty',return_value=True))
                    stack.enter_context(patch('builtins.input',return_value=r.APPROVAL))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    if fail_op:
                        with self.assertRaises(ValueError):r.main()
                    else:r.main()
            finally:os.umask(old_umask)
            out=root/(root/r.MARKER).read_text().strip();journal=json.loads((out/'results.json').read_text())
            self.assertTrue(journal['cleanup_verified']);self.assertFalse(journal['temporary_resources_possible'])
            self.assertFalse(live['bus'] or live['rule'] or live['target'])
            self.assertEqual(calls,journal['write_attempts'])
            if fail_op=='put-targets':
                self.assertNotIn('put-events',calls);self.assertNotIn('remove-targets',calls)
                self.assertFalse(journal['synthetic_delivery_verified'])
            elif fail_op=='put-events':
                self.assertEqual(calls,list(r.WRITES));self.assertFalse(journal['synthetic_delivery_verified'])
            else:
                self.assertEqual(calls,list(r.WRITES));self.assertTrue(journal['synthetic_delivery_verified'])
                self.assertTrue(journal['production_rule_unchanged_verified'] and journal['state_unchanged_verified'])

    def test_full_fake_lifecycle_success(self):
        self.run_fake_lifecycle()

    def test_uncertain_or_failed_publish_cleanup_no_resend(self):
        self.run_fake_lifecycle('put-events')

    def test_failed_target_cleanup_no_publish(self):
        self.run_fake_lifecycle('put-targets')
