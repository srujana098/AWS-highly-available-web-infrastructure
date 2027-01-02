import unittest
import gitleaks_public_hash_gate as x

class PublicHashTests(unittest.TestCase):
    def test_exact_ignore(self):
        good="".join(f"{c}:{p}:generic-api-key:{n}\n" for c,p,n in x.HISTORY).encode()
        x.check_ignore(good)
        for bad in (good+b"*\n",good[:-1],good.split(b"\n",1)[1],good+good,good.replace(b"generic-api-key",b"*",1)):
            with self.assertRaises(ValueError):x.check_ignore(bad)
    def test_source_semantics(self):
        rows=[
            b'    "prowler/providers/aws/services/ecr/ecr_repositories_not_publicly_accessible/ecr_repositories_not_publicly_accessible.py": "'+b"a"*64+b'",',
            b'    "project1-state-key.tf":"'+b"b"*40+b'",',
            b'    "ecs_task_definitions_containers_readonly_access": "'+x.UPSTREAM_BLOB.encode()+b'",',
        ]
        def git(*args):
            if args[0]=="rev-parse":return b"b"*40+b"\n"
            i=next(i for i,(c,p,n) in enumerate(x.HISTORY) if args[1]==c+":"+p)
            return b"\n"*(x.HISTORY[i][2]-1)+rows[i]+b"\n"
        x.check_history(git)
        rows[1]=rows[1].replace(b"b"*40,b"c"*40)
        with self.assertRaises(ValueError):x.check_history(git)
