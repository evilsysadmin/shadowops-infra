"""Read-only host entrypoint and installation contracts."""
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("registered_backend_host", ROOT / "host/registered-backend-staging.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
PROJECT = "tactics-of-matthias"
INFRA = "a"*40
SOURCE = "b"*40
DIGEST = "sha256:" + "c"*64
ARGS = ["inspect", PROJECT, INFRA, SOURCE, DIGEST]


class HostTests(unittest.TestCase):
    def test_only_exact_inspect_request(self):
        self.assertEqual(host.parse(ARGS), tuple(ARGS))
        self.assertEqual(host.parse(["first", *ARGS[1:]])[0], "first")
        for args in (["update", *ARGS[1:]], ["deploy", *ARGS[1:]], ARGS+["--path"], ARGS[:-1],
                     ["inspect","../foo",*ARGS[2:]], ["inspect",PROJECT,"main",*ARGS[3:]],
                     ["first","pawn-action",*ARGS[2:]]):
            with self.assertRaises(host.Blocked):
                host.parse(args)

    def test_policy_manifest_checks_every_file_and_wrapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "lib"
            directory.mkdir()
            wrapper = Path(tmp) / "wrapper"
            wrapper.write_text("fixture")
            files = {}
            for module in host.MODULES:
                path = directory/module
                path.write_text(module)
                files[module] = hashlib.sha256(path.read_bytes()).hexdigest()
            (directory/"manifest.json").write_text(json.dumps({"source_sha": INFRA, "files": files,
                "wrapper_sha256": hashlib.sha256(wrapper.read_bytes()).hexdigest()}))
            check = Mock()
            self.assertEqual(host.verify_policy(directory,wrapper,check=check), INFRA)
            self.assertEqual(check.call_count, len(files)+3)
            extra = directory/"injected.py"
            extra.write_text("fixture")
            with self.assertRaisesRegex(host.Blocked, "unexpected-installed-policy-files"):
                host.verify_policy(directory,wrapper,check=check)
            extra.unlink()
            wrapper.write_text("changed")
            with self.assertRaisesRegex(host.Blocked, "installed-wrapper-mismatch"):
                host.verify_policy(directory,wrapper,check=check)
            wrapper.write_text("fixture")
            (directory/next(iter(files))).write_text("changed")
            with self.assertRaisesRegex(host.Blocked, "installed-reader-mismatch"):
                host.verify_policy(directory,wrapper,check=check)

    def test_observation_rechecks_and_never_grants_live_mutation(self):
        events = []
        @contextmanager
        def snapshot(project, sha):
            events.append(("snapshot", project, sha))
            yield ROOT
        def target(project, root):
            self.assertEqual(root, ROOT)
            return {"project": project}
        def admit(*args):
            events.append("admit")
        def plan(project, root):
            events.append("plan")
            return {"project": project, "writes": 0, "deployment_authorized": False}
        r = host.observe(tuple(ARGS[1:]), INFRA, snapshot=snapshot, target=target, admit=admit, plan=plan)
        self.assertEqual(events, [("snapshot", PROJECT, INFRA), "admit","plan","admit"])
        self.assertFalse(r["deployment_authorized"])
        self.assertFalse(r["vault_verified"])
        self.assertFalse(r["tunnel_ownership_verified"])
        self.assertTrue(r["image_attested"])

    def test_existing_read_is_never_first_admission(self):
        import sys
        sys.path.insert(0,str(ROOT/"scripts"))
        from project_registered_backend_snapshot import SnapshotBlocked
        @contextmanager
        def snapshot(*_):yield ROOT
        admit=Mock();plan=Mock(side_effect=SnapshotBlocked("existing-backend-requires-update-admission"))
        existing=Mock(return_value={"first_backend_feasible":False,"deployment_authorized":False,
                                    "publication_authorized":False,"image_digest_verified":True})
        result=host.observe(tuple(ARGS[1:]),INFRA,snapshot=snapshot,target=Mock(),admit=admit,plan=plan,existing=existing)
        self.assertFalse(result["first_backend_feasible"])
        self.assertTrue(result["image_digest_verified"])
        self.assertEqual(admit.call_count,2)
        existing.assert_called_once_with(PROJECT,SOURCE,DIGEST,ROOT)
        bundle=Mock();pull=Mock();release=Mock()
        with self.assertRaises(SnapshotBlocked):
            host.perform_first(tuple(ARGS[1:]),INFRA,snapshot=snapshot,target=Mock(),admit=admit,
                               plan=plan,bundle_reader=bundle,pull=pull,release=release,policy=lambda:INFRA)
        bundle.assert_not_called();pull.assert_not_called();release.assert_not_called()
        existing.side_effect=ValueError("private-fixture")
        with self.assertRaisesRegex(SnapshotBlocked,"^existing-backend-requires-update-admission$"):
            host.observe(tuple(ARGS[1:]),INFRA,snapshot=snapshot,target=Mock(),admit=admit,plan=plan,existing=existing)

    def test_sudoers_only_inspect_and_tactics_first_install_manifest_exact(self):
        sudoers = (ROOT/"host/registered-backend-staging.sudoers").read_text()
        self.assertIn("/usr/local/sbin/shadowops-registered-backend inspect *", sudoers)
        self.assertNotIn("/usr/local/sbin/shadowops-registered-backend *", sudoers)
        self.assertIn("/usr/local/sbin/shadowops-registered-backend first tactics-of-matthias *", sudoers)
        self.assertNotIn("/usr/local/sbin/shadowops-registered-backend first *", sudoers)
        batch=(ROOT/"host/install-shadowops-staging-operators.sh").read_text()
        self.assertIn('install-registered-backend-staging.sh" "$expected"',batch)
        installer = (ROOT/"host/install-registered-backend-staging.sh").read_text()
        for module in host.MODULES:
            self.assertIn(module.removesuffix(".py"), installer)
        self.assertNotIn("systemctl", installer)
        self.assertNotIn("docker ", installer)
        self.assertIn("cmp -s", installer)
        self.assertIn("visudo -cf", installer)

    def test_root_first_preflight_before_custody_and_fixed_transaction(self):
        events = []
        @contextmanager
        def snapshot(project, sha):
            events.append("snapshot")
            yield ROOT
        spec = {"project": PROJECT}
        def target(project, root):
            return spec
        def admit(*args):
            events.append("admit")
        def plan(*args):
            events.append("plan")
        def bundle(*args):
            events.append("bundle")
            return {"fixture-secret": "not-returned"}
        def pull(*args):
            events.append("pull")
            self.assertEqual(args, (spec, SOURCE, DIGEST, "api", "tunnel"))
        def release(project, infra, source, digest, root, value, *, admit, pull):
            events.append("release")
            self.assertEqual(value, {"fixture-secret": "not-returned"})
            admit(spec, infra, source, digest)
            pull("api", "tunnel")
            return {"publication_verified": False}
        result=host.perform_first(tuple(ARGS[1:]), INFRA, snapshot=snapshot, target=target, admit=admit,
                                 plan=plan, bundle_reader=bundle, pull=pull, release=release,
                                 policy=lambda: INFRA)
        self.assertEqual(events, ["snapshot","admit","plan","bundle","release","admit","pull"])
        self.assertEqual(result, {"publication_verified": False})
        events.clear()
        with self.assertRaisesRegex(host.Blocked, "installed-reader-changed"):
            host.perform_first(tuple(ARGS[1:]), INFRA, snapshot=snapshot, target=target, admit=admit,
                               plan=plan, bundle_reader=bundle, pull=pull, release=release,
                               policy=lambda: SOURCE)
        self.assertEqual(events, ["snapshot"])


if __name__ == "__main__":
    unittest.main()
