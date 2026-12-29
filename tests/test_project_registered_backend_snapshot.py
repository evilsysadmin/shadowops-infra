"""Actual local Git tree tests; no network or installed-root mutations."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import project_registered_backend as backend
import project_registered_backend_snapshot as snapshot

PROJECT = "tactics-of-matthias"


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        (self.repo / "config").mkdir()
        for name in ("identity", "projects", "registered-backends"):
            (self.repo / "config" / name).mkdir()
        shutil.copyfile(ROOT / "config/identity/platform-contract.json",
                        self.repo / "config/identity/platform-contract.json")
        for group in ("projects", "registered-backends"):
            for path in (ROOT / "config" / group).glob("*.json"):
                shutil.copyfile(path, self.repo / "config" / group / path.name)
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Fixture")
        self.commit()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], stderr=subprocess.DEVNULL)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.sha = self.git("rev-parse", "HEAD").decode().strip()
        self.git("update-ref", snapshot.MAIN_REF, self.sha)

    def extract(self, sha=None):
        data = Path(tempfile.mkdtemp(dir=self.root))
        snapshot.extract(self.git, sha or self.sha, data)
        return data

    def test_exact_data_only_and_runtime_from_installed_parser(self):
        (self.repo / "untrusted.py").write_text("raise Exception('not executed')")
        self.commit()
        data = self.extract()
        self.assertFalse((data / "untrusted.py").exists())
        self.assertFalse((data / ".git").exists())
        self.assertEqual(backend.target(PROJECT, data)["loopback_port"], 18083)

    def test_new_main_stops_previous_candidate(self):
        old = self.sha
        (self.repo / "untrusted.py").write_text("fixture")
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "infra-revision-changed"):
            self.extract(old)

    def test_symlink_and_executable_rejected(self):
        path = self.repo / "config/registered-backends/tactics-of-matthias.json"
        path.chmod(0o755)
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "unreviewed-data-entry"):
            self.extract()
        path.unlink()
        path.symlink_to("../identity/platform-contract.json")
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "unreviewed-data-entry"):
            self.extract()

    def test_unexpected_and_oversize_data_refused(self):
        unexpected = self.repo / "config/projects/evil.py"
        unexpected.write_text("fixture")
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "unreviewed-data-entry"):
            self.extract()
        unexpected.unlink()
        (self.repo / "config/projects/huge.json").write_text("X" * (snapshot.MAX_BLOB + 1))
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "invalid-data-size"):
            self.extract()

    def test_installed_policy_matches_exact_main_source_bytes(self):
        import hashlib
        (self.repo/"scripts").mkdir()
        source=self.repo/"scripts/project_registered_backend.py"
        source.write_text("fixture trusted installed policy")
        self.commit()
        expected={"scripts/project_registered_backend.py":hashlib.sha256(source.read_bytes()).hexdigest()}
        calls=[]
        def substitute(repo,*args):
            calls.append(args)
            if args[0] in ("init","fetch"):return b""
            return self.git(*args)
        with snapshot.snapshot(PROJECT,self.sha,git_call=substitute,installed_hashes=expected) as data:
            self.assertFalse((data/"scripts").exists())
        source.write_text("changed remote policy")
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked,"installed-policy-source-changed"):
            with snapshot.snapshot(PROJECT,self.sha,git_call=substitute,installed_hashes=expected):
                self.fail("stale root policy allowed")

    def test_all_installed_wrapper_modules_have_valid_exact_git_paths(self):
        import ast, hashlib
        wrapper=ROOT/'host/registered-backend-staging.py'
        node=next(n for n in ast.parse(wrapper.read_text()).body if isinstance(n,ast.Assign)
                  and any(isinstance(t,ast.Name) and t.id=='MODULES' for t in n.targets))
        modules=ast.literal_eval(node.value.args[0])
        paths=['host/registered-backend-staging.py']+['scripts/'+name for name in sorted(modules)]+['scripts/a1_registered_operator.py','scripts/a1_registered_backup_operation.py']
        expected={}
        for name in paths:
            path=self.repo/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes((ROOT/name).read_bytes());expected[name]=hashlib.sha256(path.read_bytes()).hexdigest()
        self.commit()
        snapshot.match_installed_policy(self.git,self.sha,expected)
        with self.assertRaisesRegex(snapshot.SnapshotBlocked,'invalid-installed-policy'):
            snapshot.match_installed_policy(self.git,self.sha,{'scripts/other123.py':'a'*64})
        path=self.repo/'scripts/shared_a1_host_guard.py';path.write_text('fixture modified')
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked,'installed-policy-source-changed'):
            snapshot.match_installed_policy(self.git,self.sha,expected)

    def test_registered_release_full_bootstrap_manifest_matches_exact_snapshot(self):
        import ast, hashlib, json
        import a1_registered_policy_package as policy
        import a1_registered_policy_transition as transition

        # Generate the same closure as the installed registered root bridge,
        # rather than maintaining a second fixture-specific module list.
        wrapper = ROOT / "host/a1-registered-release-control.py"
        node = next(n for n in ast.parse(wrapper.read_text()).body if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "MODULES" for t in n.targets))
        modules = ast.literal_eval(node.value.args[0])
        self.assertEqual(set(modules), set(transition.MODULES))
        revision = "a" * 40
        generation = policy.generation(revision, lambda _, name: (ROOT / name).read_bytes())
        manifest = json.loads(generation["manifest.json"])
        expected = {**{"scripts/" + name: digest for name, digest in manifest["files"].items()},
                    "host/a1-registered-release-control.py": manifest["wrapper_sha256"],
                    "host/" + transition.LOCKFILE: manifest["dependency_sha256"]}
        for name in expected:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
        self.commit()

        def substitute(repo, *args):
            if args[0] in ("init", "fetch"):
                return b""
            return self.git(*args)

        for project in ("tactical-shadowops", "tactics-of-matthias"):
            with self.subTest(project=project):
                with snapshot.snapshot(project, self.sha, git_call=substitute, installed_hashes=expected) as data:
                    self.assertFalse((data / "scripts").exists())
                    self.assertFalse((data / "host").exists())
                    self.assertTrue(backend.target(project, data))

        # Keep the new numbered module names narrow; unknown names are not
        # admitted even if a matching normal Git blob is present.
        unknown = self.repo / "scripts/a1_unreviewed_probe.py"
        unknown.write_text("fixture")
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "invalid-installed-policy"):
            snapshot.match_installed_policy(self.git, self.sha,
                {"scripts/a1_unreviewed_probe.py": hashlib.sha256(unknown.read_bytes()).hexdigest()})

        path = self.repo / "scripts/a1_registered_auth_evidence.py"
        path.write_text("changed remote policy")
        self.commit()
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "installed-policy-source-changed"):
            snapshot.match_installed_policy(self.git, self.sha, expected)

    def test_fixed_fetch_and_invalid_request(self):
        calls = []
        def substitute(repo, *args):
            calls.append(args)
            if args[0] in ("init", "fetch"):
                return b""
            return self.git(*args)
        with snapshot.snapshot(PROJECT, self.sha, git_call=substitute) as data:
            self.assertEqual(backend.target(PROJECT, data)["database"], "shadowops_tactics_staging")
        self.assertFalse(data.exists())
        self.assertEqual(calls[0], ("init", "--bare", "--template="))
        self.assertEqual(calls[1][-2:], (snapshot.REMOTE, "refs/heads/main:" + snapshot.MAIN_REF))
        self.assertFalse(any(args[0] in ("checkout", "reset", "pull") for args in calls))
        with self.assertRaisesRegex(snapshot.SnapshotBlocked, "invalid-request"):
            with snapshot.snapshot("../evil", self.sha, git_call=substitute):
                self.fail("unexpected admission")


if __name__ == "__main__":
    unittest.main()
