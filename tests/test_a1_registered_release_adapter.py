"""Common gate integration in a disposable store; never live Docker or Vault."""
from contextlib import contextmanager
import json
import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_release_adapter as adapter
import a1_release_gate as gate
import a1_component_consumer as component
import a1_component_package as pkg
import a1_runtime_shadow as shadow
import project_registered_backend as backend


def release(project,generation,token):
    return {"generation":generation,"source_sha":token*40,"image_digest":"sha256:"+token*64,
            "contract_digest":adapter.contract_digest(project,ROOT)}


class ComponentLineageTests(unittest.TestCase):
    def test_only_reviewed_workflow_recipes_are_pinned(self):
        self.assertEqual(adapter.TACTICAL_BUILD_RECIPE["server/Dockerfile"], frozenset({
            "56d210db1e0d5a0742aa16488525a32d2058af8324782cee386350d94dc8c840",
            "fa9f057cad299ddc58ab77b13dced71c66d6a7b036c394986bbe431289289690"}))
        self.assertEqual(adapter.TACTICAL_BUILD_RECIPE[".github/workflows/api.yml"], frozenset({
            "aef68d137e3315c78728a179f63d62cd228f727f1f2b5db6fbb3f5d956d0ada0",
            "9844fadca7e8aa7ca80a95fca369d7a57daa3770398f143052b5795364ad0dc0",
            "b594b4d3814bc364031e95e03395b3a50563c49a5c555377b59a9b34eb789d4c"}))

    def test_tactical_descendant_proves_exact_fixed_backend_inputs(self):
        SOURCE = "b"*40
        SPEC = backend.target("tactics-of-matthias")
        spec = backend.target("tactical-shadowops")
        current = "d" * 40
        api = "https://api.github.com/repos/" + adapter.TACTICAL_REPO
        raw = "https://raw.githubusercontent.com/" + adapter.TACTICAL_REPO + "/"
        recipe = {name: name.encode() for name in adapter.TACTICAL_BUILD_RECIPE}
        hashes = {name: frozenset({hashlib.sha256(value).hexdigest(), "f"*64}) for name, value in recipe.items()}
        compare = {"status": "ahead", "behind_by": 0, "ahead_by": 2, "total_commits": 2,
                   "base_commit": {"sha": SOURCE}, "merge_base_commit": {"sha": SOURCE}}
        paths = sorted(adapter.TACTICAL_INPUTS)
        tree = [{"path": name, "mode": "040000" if name == "server" else "100644",
                 "type": "tree" if name == "server" else "blob", "sha": f"{i+1:040x}"}
                for i, name in enumerate(paths)]
        def fixture(*, change=None, trunc=False, nonancestor=False, bad_recipe=False, chapter=False, remove_chapter=False):
            initial = copy.deepcopy(tree)
            if chapter:
                initial.append({"path": adapter.CHAPTER_INPUT, "mode": "100644", "type": "blob", "sha": "c"*40})
            other = copy.deepcopy(initial)
            if remove_chapter:
                other = [row for row in other if row["path"] != adapter.CHAPTER_INPUT]
            other.append({"path": "src/new_frontend.js", "mode": "100644", "type": "blob", "sha": "f"*40})
            if change == ".gitattributes":
                other.append({"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": "e"*40})
            elif change:
                next(row for row in other if row["path"] == change)["sha"] = "e"*40
            cases = {api + "/compare/" + SOURCE + "..." + current + "?per_page=1": json.dumps(
                {**compare, "merge_base_commit": {"sha": "a"*40}} if nonancestor else compare).encode(),
                api + "/git/trees/" + SOURCE + "?recursive=1": json.dumps({"tree": initial, "truncated": False}).encode(),
                api + "/git/trees/" + current + "?recursive=1": json.dumps({"tree": other, "truncated": trunc}).encode()}
            cases.update({raw + SOURCE + "/" + name: b"modified" if bad_recipe else value for name, value in recipe.items()})
            return lambda url, limit: cases[url]
        with patch.object(adapter, "TACTICAL_BUILD_RECIPE", hashes):
            self.assertTrue(adapter.tactical_backend_equivalent(spec, SOURCE, current, get=fixture()))
            for path in ("server", "src/operativeIdentity.js", "src/operativeRoster.js", ".dockerignore", ".gitattributes", ".github/workflows/api.yml"):
                with self.subTest(path=path):
                    self.assertFalse(adapter.tactical_backend_equivalent(spec, SOURCE, current, get=fixture(change=path)))
            for flags in ({"trunc": True}, {"nonancestor": True}, {"bad_recipe": True}):
                self.assertFalse(adapter.tactical_backend_equivalent(spec, SOURCE, current, get=fixture(**flags)))
            # New recipe requires the shared source module even if both trees
            # happen to omit it. Changes/removal cannot be frontend progress.
            with patch.object(adapter,"CHAPTER_DOCKERFILE_SHA256",hashlib.sha256(recipe["server/Dockerfile"]).hexdigest()):
                self.assertFalse(adapter.tactical_backend_equivalent(spec,SOURCE,current,get=fixture()))
                self.assertTrue(adapter.tactical_backend_equivalent(spec,SOURCE,current,get=fixture(chapter=True)))
                self.assertFalse(adapter.tactical_backend_equivalent(spec,SOURCE,current,get=fixture(chapter=True,change=adapter.CHAPTER_INPUT)))
                self.assertFalse(adapter.tactical_backend_equivalent(spec,SOURCE,current,get=fixture(chapter=True,remove_chapter=True)))
            read = Mock()
            self.assertFalse(adapter.tactical_backend_equivalent(SPEC, SOURCE, current, get=read))
            read.assert_not_called()


class Fixture:
    def __init__(self,lane,path):
        self.lane=lane;self.project=adapter.LANES[lane];self.path=path
        self.a=release(self.project,1,"a");self.b=release(self.project,2,"b")
        self.config=path/"compose.json"
        self.config.write_bytes(adapter.compose_bytes(self.project,self.a,ROOT))
        self.config.chmod(0o600)
        self.checkpoint=path/"checkpoint";self.checkpoint.write_text("before")
        self.active=self.a;self.calls=[];self.tunnel=("tunnel-container","tunnel-image")
        self.guard=False;self.fail_ready=False
    def read(self,spec):
        return self.config.read_bytes()
    def replace(self,spec,old,new):
        assert self.guard and self.read(spec)==old
        self.calls.append("replace")
        component.atomic(self.config,new,0o600,replace=True)
    def identity(self,spec,version):
        assert version==self.active
        return {"api":(version["source_sha"],version["image_digest"]),"tunnel":self.tunnel}
    def cached(self,spec,version):
        assert version in (self.a,self.b)
    def compose(self,spec,action):
        assert self.guard and action=="start-api"
        self.calls.append(action)
        self.active=self.b if self.active==self.a else self.a
    def ready(self,project,source_sha,**_):
        if self.fail_ready:raise ValueError("fixture-health-failed")
        assert self.active["source_sha"]==source_sha
        return {"project":project,"source_sha":source_sha,"ready":True}
    @contextmanager
    def locked(self):
        assert not self.guard
        self.guard=True
        try:yield
        finally:self.guard=False
    def switch(self,lane,old,new,root):
        assert self.guard
        return self.real_switch(lane,old,new,root,read=self.read,replace=self.replace,
                                cached=self.cached,identity=self.identity,compose=self.compose,ready=self.ready)


class RegisteredGate(unittest.TestCase):
    def exercise(self,lane,rollback=False,fail_ready=False):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp);store=component.Store(path,os.geteuid());journal=gate.Journal(store)
            journal.initialize()
            fixture=Fixture(lane,path);fixture.real_switch=adapter.switch
            tx=gate.transaction(lane,fixture.b,fixture.a)
            def admit(t):
                self.assertTrue(fixture.guard)
                return gate.admission_receipt(t)
            def predecessor(t):
                self.assertTrue(fixture.guard)
                self.assertEqual(fixture.active,fixture.a)
                return gate.expected_receipt(t,"predecessor-verified")
            def publish(*args):
                self.assertIn(journal.load()["active"]["phase"],("applying","rolling-back"))
                return fixture.switch(*args)
            with patch.object(adapter,"switch",side_effect=publish):
                fixture.fail_ready=fail_ready
                args=dict(admit=admit,observe_predecessor=predecessor,host_guard=fixture.locked)
                if fail_ready:
                    with self.assertRaisesRegex(ValueError,"fixture-health-failed"):
                        journal.apply_registered(tx,ROOT,**args)
                    self.assertEqual(journal.load()["active"]["phase"],"applying")
                else:
                    self.assertEqual(journal.apply_registered(tx,ROOT,**args),"awaiting-authenticated-verification")
                self.assertEqual(fixture.active,fixture.b)
                self.assertEqual(fixture.calls,["replace","start-api"])
                with self.assertRaises(pkg.Blocked):journal.apply_registered(tx,ROOT,**args)
                self.assertEqual(fixture.calls,["replace","start-api"])
                fixture.checkpoint.write_text("after-candidate")
                if rollback:
                    failed={"transaction":tx["id"],"release":tx["candidate"],"outcome":"candidate-failed",
                            "authenticated_journey":False,"health":not fail_ready}
                    for bad in ({**failed,"outcome":"unknown"},{**failed,"release":tx["predecessor"]},
                                {**failed,"authenticated_journey":0}):
                        with self.assertRaises(pkg.Blocked):
                            journal.rollback_registered(tx,ROOT,admit=admit,verify_failure=lambda _:bad,
                                                        host_guard=fixture.locked)
                    fixture.fail_ready=False
                    self.assertEqual(journal.rollback_registered(tx,ROOT,admit=admit,
                                    verify_failure=lambda _:failed,host_guard=fixture.locked),
                                    "awaiting-authenticated-rollback-verification")
                    self.assertEqual(fixture.active,fixture.a)
                    self.assertEqual(fixture.checkpoint.read_text(),"after-candidate")
                    self.assertEqual(fixture.calls,["replace","start-api","replace","start-api"])
                    with self.assertRaises(pkg.Blocked):
                        journal.rollback_registered(tx,ROOT,admit=admit,verify_failure=lambda _:failed,
                                                    host_guard=fixture.locked)
                    with self.assertRaises(pkg.Blocked):
                        journal.settle(tx,verify_actual=lambda t:gate.expected_receipt(t,"committed"))
                    self.assertEqual(journal.settle(tx,verify_actual=lambda t:gate.expected_receipt(t,"rolled-back")),
                                     "rolled-back")
                else:
                    self.assertEqual(journal.settle(tx,verify_actual=lambda t:gate.expected_receipt(t,"committed")),
                                     "committed")
                self.assertIsNone(journal.load()["active"])
                self.assertEqual(fixture.config.stat().st_mode & 0o777,0o600)
                self.assertEqual(fixture.tunnel,("tunnel-container","tunnel-image"))

    def test_both_registered_profiles_and_same_contract(self):
        self.assertEqual(adapter.contract_digest("tactics-of-matthias",ROOT),shadow.contract_digest(ROOT))
        self.exercise("registered-tactics")
        self.exercise("registered-tactical",rollback=True)
        self.exercise("registered-tactical",rollback=True,fail_ready=True)

    def test_reject_contract_drift_and_missing_predecessor_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Fixture("registered-tactical",Path(tmp));f.real_switch=adapter.switch
            with f.locked():
                with self.assertRaisesRegex(pkg.Blocked,"registered-contract-change-blocked"):
                    f.switch(f.lane,f.a,{**f.b,"contract_digest":"sha256:"+"f"*64},ROOT)
                f.config.write_text("{}")
                with self.assertRaisesRegex(pkg.Blocked,"registered-compose-predecessor-unverified"):
                    f.switch(f.lane,f.a,f.b,ROOT)
            self.assertEqual(f.calls,[])

    def test_tunnel_recreation_not_verified_and_no_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp);f=Fixture("registered-tactics",path);f.real_switch=adapter.switch
            journal=gate.Journal(component.Store(path,os.geteuid()));journal.initialize()
            tx=gate.transaction(f.lane,f.b,f.a)
            original=f.compose
            def recreate(spec,action):
                original(spec,action);f.tunnel=("foreign","tunnel-image")
            f.compose=recreate
            with patch.object(adapter,"switch",side_effect=f.switch):
                args=dict(admit=gate.admission_receipt,
                    observe_predecessor=lambda t:gate.expected_receipt(t,"predecessor-verified"),host_guard=f.locked)
                with self.assertRaisesRegex(pkg.Blocked,"registered-switch-projection-unverified"):
                    journal.apply_registered(tx,ROOT,**args)
                self.assertEqual(journal.load()["active"]["phase"],"applying")
                with self.assertRaises(pkg.Blocked):journal.apply_registered(tx,ROOT,**args)
                self.assertEqual(f.calls,["replace","start-api"])

    @unittest.skipUnless(hasattr(os,"fork"),"requires native fork")
    def test_registered_sigkill_after_durable_intent_does_not_replay(self):
        import signal
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp);f=Fixture("registered-tactical",path)
            journal=gate.Journal(component.Store(path,os.geteuid()));journal.initialize()
            tx=gate.transaction(f.lane,f.b,f.a)
            args=dict(admit=gate.admission_receipt,
                      observe_predecessor=lambda t:gate.expected_receipt(t,"predecessor-verified"),host_guard=f.locked)
            pid=os.fork()
            if pid==0:
                try:
                    with patch.object(adapter,"switch",side_effect=lambda *_:os.kill(os.getpid(),signal.SIGKILL)):
                        journal.apply_registered(tx,ROOT,**args)
                finally:os._exit(5)
            _,status=os.waitpid(pid,0)
            self.assertTrue(os.WIFSIGNALED(status))
            self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
            self.assertEqual(journal.load()["active"]["phase"],"applying")
            with patch.object(adapter,"switch",side_effect=AssertionError):
                with self.assertRaises(pkg.Blocked):journal.apply_registered(tx,ROOT,**args)
                with self.assertRaises(pkg.Blocked):
                    journal.rollback_registered(tx,ROOT,admit=gate.admission_receipt,
                                                verify_failure=lambda _:None,host_guard=f.locked)
                self.assertEqual(journal.settle(tx,verify_actual=lambda t:gate.expected_receipt(t,"rolled-back")),
                                 "rolled-back")
