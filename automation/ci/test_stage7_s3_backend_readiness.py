import copy
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from test_stage7_cloudtrail_scope import bootstrap, backend, BUCKET

spec=importlib.util.spec_from_file_location('readiness',Path(__file__).resolve().parents[1]/'verify/stage6-s3-backend-readiness.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
A='123456789012'
S={'state':BUCKET,'account':A}

def state():
    s=bootstrap();s.update(serial=10,lineage='example-lineage')
    for r in s['resources']:
        r['name']='state';r['instances'][0]['attributes']['id']=BUCKET
    return s

def responses():
    return [{'Account':A,'Arn':f'arn:aws:iam::{A}:user/example'},
            {'ServerSideEncryptionConfiguration':{'Rules':[{'ApplyServerSideEncryptionByDefault':{'SSEAlgorithm':'AES256'}}]}},
            {'ServerSideEncryption':'AES256','ContentLength':144,'VersionId':'example-version','ETag':'example'}]

class ReadinessTests(unittest.TestCase):
    def run_review(self,rs):
        calls=[]
        def read(*args):
            calls.append(args);return rs[len(calls)-1]
        return m.review(read,S),calls
    def test_exact_reads(self):
        result,calls=self.run_review(responses())
        self.assertEqual(calls,m.read_requests(S))
        self.assertEqual([c[1] for c in calls],['get-caller-identity','get-bucket-encryption','head-object'])
        self.assertFalse(result['state_object_contents_read'])
        self.assertFalse(result['aws_mutations'])
    def test_wrong_account(self):
        rs=responses();rs[0]['Account']='111111111111';calls=[]
        with self.assertRaises(ValueError):m.review(lambda *a:(calls.append(a) or rs[0]),S)
        self.assertEqual(len(calls),1)
    def test_wrong_encryption(self):
        rs=responses();rs[1]['ServerSideEncryptionConfiguration']['Rules'][0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm']='aws:kms'
        with self.assertRaises(ValueError):self.run_review(rs)
    def test_missing_version(self):
        rs=responses();rs[2].pop('VersionId')
        with self.assertRaises(ValueError):self.run_review(rs)
    def test_root_identity(self):
        with self.assertRaises(ValueError):m.identity_type({'Account':A,'Arn':f'arn:aws:iam::{A}:root'},A)
    def test_exact_bootstrap(self):
        with patch.dict(os.environ,{},clear=True):
            self.assertEqual(m.local_state_guard(state(),state(),backend(),BUCKET)['bootstrap_managed_resources'],8)
    def test_state_lineage(self):
        c=state();c['lineage']='other'
        with self.assertRaises(ValueError):m.local_state_guard(state(),c,backend(),BUCKET)
    def test_wrong_backend(self):
        b=backend();b['backend']['config']['key']='project2/state.tfstate'
        with self.assertRaises(ValueError):m.local_state_guard(state(),state(),b,BUCKET)
    def test_existing_kms(self):
        b=backend();b['backend']['config']['kms_key_id']='other-key'
        with self.assertRaises(ValueError):m.local_state_guard(state(),state(),b,BUCKET)
    def test_reader_rejects_other_scope(self):
        r=m.Reader(S)
        with self.assertRaises(ValueError):r('s3api','get-object','--bucket',BUCKET)
        self.assertEqual(r.calls,0)
if __name__=='__main__':unittest.main()
