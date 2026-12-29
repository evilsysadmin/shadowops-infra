import ast
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
c=load("registered_control",ROOT/"host/a1-registered-release-control.py")
installer=load("registered_installer",ROOT/"host/install-a1-registered-release-control.py")


class Bootstrap(unittest.TestCase):
    def test_exact_actions_and_fixed_lanes_only(self):
        for args in (["status"],["plan","registered-tactics"],["rollback","registered-tactical"],
                     ["apply","registered-tactical","a"*900],["settle","registered-tactics","committed"],
                     ["challenge","registered-tactics","predecessor-verified","a"*40,"b"*16],
                     ["challenge","registered-tactical","rolled-back","a"*40,"a"*40]):
            self.assertEqual(c.parse(args),tuple(args))
        for args in ([],["status","extra"],["apply","production","abc"],["apply","registered-tactical","a"*951],
                     ["apply","registered-tactical","$(id)"],["plan","registered-tactics","/etc/passwd"],
                     ["shell","registered-tactical"],["settle","registered-tactical","candidate-failed"],
                     ["challenge","registered-tactics","committed","a"*40,"wrong"]):
            with self.assertRaises(c.Blocked):c.parse(args)

    def test_fixed_module_closure_matches_transitive_imports(self):
        scripts=ROOT/"scripts"
        todo=["a1_registered_operator","a1_registered_backup_operation","a1_registered_backup_restore",
              "a1_registered_budget","a1_registered_auth_evidence"]
        seen=set()
        while todo:
            name=todo.pop()
            if name in seen:continue
            seen.add(name)
            for node in ast.walk(ast.parse((scripts/(name+".py")).read_text())):
                names=([n.name.split(".")[0] for n in node.names] if isinstance(node,ast.Import) else
                       [node.module.split(".")[0]] if isinstance(node,ast.ImportFrom) and node.module else [])
                todo.extend(n for n in names if (scripts/(n+".py")).is_file() and n not in seen)
        self.assertEqual({name+".py" for name in seen},c.MODULES)
        self.assertLessEqual(len(c.MODULES)+2,32)

    def test_install_exact_policy_no_replace_and_tamper_blocks(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);library=root/"lib";wrapper=root/"wrapper";rules=root/"sudoers"
            files={name:("fixture "+name).encode() for name in c.MODULES}
            program=b"fixture wrapper";sudo=b"fixture sudoers";lock=b"fixture dependencies"
            manifest={"source_sha":"a"*40,"files":{name:c.digest(raw) for name,raw in files.items()},
                      "wrapper_sha256":c.digest(program),"sudoers_sha256":c.digest(sudo),"dependency_sha256":c.digest(lock)}
            expected=(files,program,sudo,lock,manifest)
            actual=c.verify_policy
            with patch.object(c,"LIB",library),patch.object(c,"WRAPPER",wrapper),patch.object(c,"SUDOERS",rules), \
                 patch.object(c,"verify_policy",side_effect=lambda:actual(library,wrapper,rules,check=Mock())), \
                 patch.object(installer.r,"trusted"),patch.object(installer,"prepare_state") as state:
                self.assertTrue(installer.install_new(c,"a"*40,expected,valid_sudoers=Mock(return_value=True)))
                self.assertFalse(installer.install_new(c,"a"*40,expected,valid_sudoers=Mock(return_value=True)))
                self.assertEqual(state.call_count,2)
                self.assertEqual(wrapper.read_bytes(),program)
                self.assertEqual(rules.stat().st_mode&0o777,0o440)
                (library/"a1_registered_operator.py").write_bytes(b"tamper")
                with self.assertRaises(installer.r.Blocked):installer.install_new(c,"a"*40,expected,valid_sudoers=Mock(return_value=True))

    def test_failed_install_keeps_prior_state_and_removes_only_new_policy(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);library=root/"lib";wrapper=root/"wrapper";rules=root/"sudoers"
            sentinel=root/"existing-state";sentinel.write_text("unchanged")
            files={name:b"fixture" for name in c.MODULES}
            manifest={"source_sha":"a"*40,"files":{name:c.digest(raw) for name,raw in files.items()},
                      "wrapper_sha256":c.digest(b"w"),"sudoers_sha256":c.digest(b"s"),"dependency_sha256":c.digest(b"l")}
            with patch.object(c,"LIB",library),patch.object(c,"WRAPPER",wrapper),patch.object(c,"SUDOERS",rules), \
                 patch.object(installer.r,"trusted"),patch.object(installer,"prepare_state",side_effect=RuntimeError("fixture")):
                with self.assertRaises(RuntimeError):installer.install_new(c,"a"*40,(files,b"w",b"s",b"l",manifest),valid_sudoers=Mock(return_value=True))
            self.assertFalse(library.exists());self.assertFalse(wrapper.exists());self.assertFalse(rules.exists())
            self.assertEqual(sentinel.read_text(),"unchanged")

    def test_exact_partial_install_resumes_without_replacing_library(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);library=root/"lib";wrapper=root/"wrapper";rules=root/"sudoers"
            files={name:b"fixture" for name in c.MODULES}
            manifest={"source_sha":"a"*40,"files":{name:c.digest(raw) for name,raw in files.items()},
                      "wrapper_sha256":c.digest(b"w"),"sudoers_sha256":c.digest(b"s"),"dependency_sha256":c.digest(b"l")}
            expected=(files,b"w",b"s",b"l",manifest)
            library.mkdir()
            for name,raw in files.items():(library/name).write_bytes(raw)
            (library/c.LOCKFILE).write_bytes(b"l")
            (library/"manifest.json").write_text(json.dumps(manifest,sort_keys=True)+"\n")
            inode=library.stat().st_ino;actual=c.verify_policy
            with patch.object(c,"LIB",library),patch.object(c,"WRAPPER",wrapper),patch.object(c,"SUDOERS",rules), \
                 patch.object(c,"verify_policy",side_effect=lambda:actual(library,wrapper,rules,check=Mock())), \
                 patch.object(installer.r,"trusted"),patch.object(installer,"prepare_state"):
                self.assertEqual(installer.install_new(c,"a"*40,expected,valid_sudoers=Mock(return_value=True)),[wrapper,rules])
                self.assertEqual(library.stat().st_ino,inode)
                self.assertEqual(installer.install_new(c,"a"*40,expected,valid_sudoers=Mock(return_value=True)),[])

    def test_existing_library_exchange_rolls_back_both_exact_predecessors(self):
        class Helper:
            trusted=Mock()
            @staticmethod
            def same_library(path,files,check):
                observed={str(p.relative_to(path)):p.read_bytes() for p in path.rglob("*") if p.is_file()}
                installer.require(observed==files,"fixture-drift")
            @staticmethod
            def build_library(path,files):
                path.mkdir()
                for name,raw in files.items():
                    target=path/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);a=root/"a";b=root/"b";old={"scripts/a.py":b"old"};new={"scripts/a.py":b"new"}
            for path in (a,b):Helper.build_library(path,old)
            rows=[(a,old,new),(b,old,new)]
            with self.assertRaises(RuntimeError):
                with installer.exact_library_transition(Helper,rows):
                    Helper.same_library(a,new,Helper.trusted)
                    Helper.same_library(b,new,Helper.trusted)
                    raise RuntimeError("fixture")
            self.assertEqual((a/"scripts/a.py").read_bytes(),b"old")
            self.assertEqual((b/"scripts/a.py").read_bytes(),b"old")
            with installer.exact_library_transition(Helper,rows):
                Helper.same_library(b,new,Helper.trusted)
            self.assertEqual((a/"scripts/a.py").read_bytes(),b"new")

    def test_bootstrap_unrelated_main_advances_without_policy_freeze(self):
        old="a"*40;new="b"*40
        def read(*args):
            if args[0]=="ls-remote":return (new+"\trefs/heads/main\n").encode()
            if args[:2]==("rev-parse","FETCH_HEAD"):return (new+"\n").encode()
            if args[0] in ("fetch","merge-base"):return b""
            self.fail(args)
        expected=Mock(side_effect=lambda sha,path:path.encode())
        self.assertEqual(installer.fence_policy(old,c.MODULES,read=read,blob=expected),new)
        paths={args[1] for args,kwargs in expected.call_args_list}
        self.assertIn("host/a1-registered-runtime-requirements.txt",paths)
        self.assertIn("host/registered-backend-staging.sudoers",paths)
        self.assertTrue({"scripts/"+name for name in c.MODULES}<=paths)
        def changed(sha,path):
            return b"changed" if sha==new and path=="host/a1-registered-runtime-requirements.txt" else path.encode()
        with self.assertRaises(installer.r.Blocked):installer.fence_policy(old,c.MODULES,read=read,blob=changed)

    def test_dependency_lock_is_exact_binary_hashes(self):
        import re
        rows=[line for line in (ROOT/"host/a1-registered-runtime-requirements.txt").read_text().splitlines() if not line.startswith("#")]
        self.assertEqual(len(rows),25)
        self.assertTrue(all(re.fullmatch(r"[a-z0-9-]+==[A-Za-z0-9.]+ --hash=sha256:[a-f0-9]{64}",row) for row in rows))
        self.assertTrue(any(row.startswith("oci==2.185.2 ") for row in rows))
        self.assertTrue(any(row.startswith("pymongo==4.16.0 ") for row in rows))
        self.assertTrue(any(row.startswith("cryptography==50.0.2 ") for row in rows))


if __name__=="__main__":unittest.main()
