import importlib.util
import unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("delivery",Path(__file__).resolve().parents[1]/"verify/stage6-s3-delivery-review.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Delivery(unittest.TestCase):
    def test_nonempty(self):
        self.assertEqual(m.sample({"Prefix":"state/","KeyCount":1,"Contents":[{"Key":"state/log","Size":22}]},"state/")["status"],"OBSERVED")
    def test_empty_pending(self):
        self.assertEqual(m.sample({"Prefix":"state/","KeyCount":0},"state/")["status"],"PENDING")
    def test_placeholder_pending(self):
        self.assertEqual(m.sample({"Prefix":"state/","KeyCount":1,"Contents":[{"Key":"state/","Size":0}]},"state/")["status"],"PENDING")
    def test_unrelated_key_rejected(self):
        with self.assertRaises(ValueError):m.sample({"Prefix":"state/","KeyCount":1,"Contents":[{"Key":"other/log","Size":22}]},"state/")
    def test_commands_bounded(self):
        c=m.commands("123456789012","exact-sink")
        self.assertEqual(len(c),3)
        self.assertEqual([x[-3] for x in c[1:]],list(m.PREFIXES))
        self.assertTrue(all(x[-2:]==("--max-keys","8") for x in c[1:]))
    def test_wrong_identity_stops(self):
        calls=[]
        def r(*args):calls.append(args);return {"Account":"other"}
        with self.assertRaises(ValueError):m.read_sample(r,"123456789012","sink")
        self.assertEqual(len(calls),1)
if __name__=="__main__":unittest.main()
