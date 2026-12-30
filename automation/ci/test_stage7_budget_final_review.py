import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('review',Path(__file__).resolve().parents[1]/'verify/stage7-budget-final-review.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
spec2=importlib.util.spec_from_file_location('apply_test',Path(__file__).with_name('test_stage7_budget_apply.py'))
t=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(t)
p=r.p


def fixture():
    base,final=t.planned()
    b=copy.deepcopy(final['resource_changes'][-1]['change']['after'])
    old={**b,'metrics':None,'tags':None}
    new={**b,'metrics':[],'tags':{}}
    final['resource_changes'][-1]['change'].update(before=copy.deepcopy(new),after=copy.deepcopy(new))
    final['resource_drift']=[{'address':p.ADD,'mode':'managed','change':{'actions':['update'],'before':old,'after':new}}]
    return base,final


def review(base,final,budget=None,tags=None):
    return r.verify_reviewed_final(final,base,{'expected_account_id':t.A,p.EMAIL:t.E},t.A,t.E,t.ALB,t.SINK,
                                   budget or t.live_budget(),tags or {'ResourceTags':[{'Key':k,'Value':v} for k,v in r.a.EXPECTED_TAGS.items()]})


class TestBudgetFinalReview(unittest.TestCase):
    def test_exact_metadata_only_review(self):
        b,f=fixture();original=copy.deepcopy(f)
        values=review(b,f)
        self.assertEqual(values['metrics_before'],'NULL')
        self.assertEqual(values['metrics_after'],'EMPTY')
        self.assertEqual(values['tags_after'],'EXPECTED_TAG_COUNT_0')
        self.assertEqual(f,original)
        # Legacy unblended cost representation is permitted only under independently
        # verified exact legacy cost types and tag filtering, retaining the no-op.
        f['resource_drift'][0]['change']['after']['metrics']=['UnblendedCost']
        for k in ('before','after'):f['resource_changes'][-1]['change'][k]['metrics']=['UnblendedCost']
        self.assertEqual(review(b,f)['metrics_after'],'UNBLENDED_COST')
    def test_live_configuration_differs(self):
        b,f=fixture()
        data=t.live_budget();data['Budget']['CostTypes']['IncludeCredit']=True
        with self.assertRaises(ValueError):review(b,f,budget=data)
        data=t.live_budget();data['Budget']['Metrics']=['NetUnblendedCost']
        with self.assertRaises(ValueError):review(b,f,budget=data)
        with self.assertRaises(ValueError):review(b,f,tags={'ResourceTags':[{'Key':'Project','Value':'other'}]})
    def test_other_drift_or_actual_changes_blocked(self):
        b,f=fixture()
        def make_change(k,v):
            d=copy.deepcopy(f)
            d['resource_drift'][0]['change']['after'][k]=v
            for side in ('before','after'):d['resource_changes'][-1]['change'][side][k]=v
            return d
        for k,v in [('metrics',['BlendedCost']),('metrics',['NetUnblendedCost']),('tags',{'Project':'other'}),
                    ('tags',{'Other':'value'}),('limit_amount','25'),('tags_all',{'Project':'other'}),
                    ('notification',[]),('filter_expression',[{}])]:
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):review(b,make_change(k,v))
        for mutate in (lambda d:d['resource_drift'].append({'address':'other'}),
                       lambda d:d['resource_drift'][0].update(address='other'),
                       lambda d:d['resource_changes'][-1]['change'].update(actions=['update']),
                       lambda d:d['resource_changes'][0]['change'].update(actions=['delete']),
                       lambda d:d['resource_changes'].pop(0),
                       lambda d:d['resource_changes'][0]['change'].update(before={'id':'x'},after={'id':'x'})):
            d=copy.deepcopy(f);mutate(d)
            with self.assertRaises(ValueError):review(b,d)
    def test_wrong_threshold_even_if_metadata_only(self):
        b,f=fixture()
        for entry in (f['resource_drift'][0]['change'],f['resource_changes'][-1]['change']):
            for side in ('before','after'):
                entry[side]['notification'][0]['threshold_type']='ABSOLUTE_VALUE'
        with self.assertRaises(ValueError):review(b,f)


if __name__=='__main__':unittest.main()
