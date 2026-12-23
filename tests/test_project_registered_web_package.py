"""Synthetic third project: descriptor to verified offline protected package."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_registered_web_package as registered
import project_identity_worker as workers
import project_release_manifest as manifest

SHA = "a"*40


class RegisteredPackageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        for project in ("example-game", "other-example"):
            proposal = onboarding.scaffold(project)
            identity["environments"]["staging"]["consumers"].append(
                proposal["identity_proposal"]["consumer"])
            (self.root / proposal["descriptor_path"]).write_text(json.dumps(proposal["descriptor"]))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(identity))
        self.zip = self.root / "source.zip"
        self.bundle = self.root / "bundle"

    def archive(self, extra=None, sha=SHA):
        with zipfile.ZipFile(self.zip, "w") as archive:
            for name, value in {"index.html": "<html></html>", "assets/app.js": "console.log(1)",
                                "release.json": json.dumps({"source_sha": sha}), **(extra or {})}.items():
                archive.writestr(name, value)
        return "sha256:" + hashlib.sha256(self.zip.read_bytes()).hexdigest()

    def prepare(self, digest, project="example-game"):
        return registered.prepare(project, self.zip, digest, SHA, self.bundle, root=self.root)

    def verify(self, digest, project="example-game"):
        return registered.verify(project, self.bundle, SHA, digest, root=self.root)

    def test_admitted_package_uses_only_exact_private_source_and_fences_main(self):
        digest = self.archive()
        proof = {"artifact_id": 17, "run_id": 23, "artifact_digest": digest}
        def fetch(policy, receipt, archive, *, token, directory):
            self.assertEqual(policy.repository, "evilsysadmin/example-game")
            self.assertEqual(receipt, proof)
            self.assertEqual(token, "fixture-source-reader")
            archive.write_bytes(self.zip.read_bytes())
        with patch.object(registered.admission, "admit", return_value=proof) as admit, \
             patch.object(registered.admission, "current_sha", return_value=SHA) as current, \
             patch.object(registered.admission, "GithubEvidenceReader") as factory:
            reader = factory.return_value
            kwargs = dict(root=self.root, private_token="fixture-source-reader",
                          public_token="unrelated-public-reader", reader_factory=factory, download=fetch)
            result = registered.prepare_admitted("example-game", SHA, self.bundle, **kwargs)
            self.assertEqual(result["source_artifact_id"], 17)
            self.assertFalse(result["publication_authorized"])
            self.verify(digest)
            factory.assert_called_once_with(admit.call_args.args[2], "fixture-source-reader", private=True)
            self.assertEqual(admit.call_args.args[:2], (reader, SHA))
            current.assert_called_once_with(reader, admit.call_args.args[2])
            current.return_value = "b"*40
            rejected = self.root / "superseded"
            with self.assertRaises(registered.admission.SourceSuperseded):
                registered.prepare_admitted("example-game", SHA, rejected, **kwargs)
            self.assertFalse(rejected.exists())
            kwargs["private_token"] = ""
            with self.assertRaises(registered.PackageError):
                registered.prepare_admitted("example-game", SHA, rejected, **kwargs)
            self.assertFalse(rejected.exists())

    def test_download_is_bounded_and_uses_only_admitted_artifact_id(self):
        policy = onboarding.release_policy("example-game", self.root)
        def runner(args, **kwargs):
            self.assertEqual(args, ["/usr/bin/prlimit", "--fsize=" + str(policy.max_zip),
                                    "--", "/usr/bin/gh", "api", "--hostname", "github.com",
                                    "repos/evilsysadmin/example-game/actions/artifacts/17/zip"])
            self.assertEqual(kwargs["env"]["GH_TOKEN"], "fixture-reader")
            self.assertEqual(kwargs["timeout"], 120)
            kwargs["stdout"].write(b"fixture")
            return SimpleNamespace(returncode=0)
        dest = self.root / "bounded.zip"
        registered.download_artifact(policy, {"artifact_id": 17}, dest,
                                     token="fixture-reader", directory=self.root, runner=runner)
        self.assertEqual(dest.read_bytes(), b"fixture")
        with self.assertRaises(registered.PackageError):
            registered.download_artifact(policy, {"artifact_id": "../foreign"}, self.root / "bad.zip",
                                         token="fixture-reader", directory=self.root, runner=runner)

    def test_first_publication_plan_and_bound_holding_use_exact_catalog_identity(self):
        import project_pages_publish as publisher
        import project_registered_holding as holding
        from copy import deepcopy
        digest = self.archive()
        self.prepare(digest)
        plan = publisher.plan_registered_upload("example-game", self.bundle, SHA, digest, root=self.root)
        self.assertEqual(plan["pages_project"], "example-game-staging")
        self.assertEqual(plan["environment"], "staging")
        self.assertFalse(plan["publication_authorized"])
        self.assertEqual(plan["argv"][plan["argv"].index("--project-name") + 1], "example-game-staging")
        with self.assertRaises(ValueError):
            publisher.plan_registered_upload("other-example", self.bundle, SHA, digest, root=self.root)
        policy = {"fail_open": False, "compatibility_flags": ["global_fetch_strictly_public"]}
        name = "SHADOWOPS_EXAMPLE_GAME_SERVICE_CREDENTIAL"
        snapshot = {"deployment_configs": {"production": {**policy, "env_vars": {
                    name: {"type": "secret_text"}}}, "preview": deepcopy(policy)}}
        ownership = {"project": "present", "domain": "present", "dns": "present"}
        with patch.object(holding.pages, "_inspect", return_value=(ownership, snapshot)):
            with self.assertRaises(holding.HoldingBlocked):
                holding.inventory("example-game", object(), root=self.root, empty=False, allow_routing=True)
            self.assertEqual(holding.inventory("example-game", object(), root=self.root, empty=False,
                                                allow_routing=True, bound=True)[0], "example-game-staging")
            for bad in ({"FOREIGN_CREDENTIAL": {"type": "secret_text"}},
                        {name: {"type": "plain_text"}}, {}):
                snapshot["deployment_configs"]["production"]["env_vars"] = bad
                with self.assertRaises(holding.HoldingBlocked):
                    holding.inventory("example-game", object(), root=self.root, empty=False,
                                      allow_routing=True, bound=True)
            snapshot["deployment_configs"]["production"]["env_vars"] = {name: {"type": "secret_text"}}
            snapshot["deployment_configs"]["preview"]["env_vars"] = {name: {"type": "secret_text"}}
            with self.assertRaises(holding.HoldingBlocked):
                holding.inventory("example-game", object(), root=self.root, empty=False,
                                  allow_routing=True, bound=True)

    def test_scaffold_to_package_and_verify_with_isolated_identity(self):
        digest = self.archive({"art/maps/level.webp": "image", "audio/sfx/step.wav": "sound"})
        with patch.object(onboarding.pages, "CloudflareClient") as cloud, \
             patch.object(onboarding.releases, "GithubEvidenceReader") as github:
            result = self.prepare(digest)
            self.assertEqual(self.verify(digest), result)
            cloud.assert_not_called()
            github.assert_not_called()
        self.assertEqual(result["application"], "example-game")
        self.assertEqual(result["authentication"], {"provider": "shadowops-id",
                                                    "audience": "example-game", "required": True})
        expected_worker = workers.render_registered("example-game", root=self.root)
        self.assertEqual((self.bundle / "_worker.js").read_bytes(), expected_worker)
        self.assertIn(b"SHADOWOPS_EXAMPLE_GAME_SERVICE_CREDENTIAL", expected_worker)
        self.assertEqual((self.bundle / "assets/app.js").read_text(), "console.log(1)")
        with self.assertRaises(registered.PackageError):
            self.verify(digest, "other-example")
        with self.assertRaises(registered.PackageError):
            self.prepare(digest)

    def test_source_cannot_supply_worker_config_or_unsafe_paths(self):
        for name in ("_worker.js", "_redirects", "_headers", "functions/a.js",
                     "assets/../escape.js", "assets//x.js", "assets/.hidden.js",
                     "art/active.html", "audio/sfx/active.js"):
            with self.subTest(name=name):
                digest = self.archive({name: "untrusted"})
                with self.assertRaises(registered.PackageError):
                    self.prepare(digest)
                self.assertFalse(self.bundle.exists())

    def test_wrong_digest_revision_unregistered_or_source_only_are_blocked(self):
        digest = self.archive(sha="b"*40)
        with self.assertRaises(registered.PackageError):
            self.prepare(digest)
        digest = self.archive()
        with self.assertRaises(registered.PackageError):
            self.prepare("sha256:"+"b"*64)
        for name in ("unknown", "matthias-bridge-squad", "tactical-shadowops"):
            with self.assertRaises(registered.PackageError):
                self.prepare(digest, name)
        self.assertFalse(self.bundle.exists())

    def test_bundle_rejects_replaced_worker_even_with_updated_manifest(self):
        digest = self.archive()
        value = self.prepare(digest)
        worker = workers.render_registered("other-example", root=self.root)
        (self.bundle / "_worker.js").write_bytes(worker)
        value["files"]["_worker.js"] = manifest.file_receipt(worker)
        manifest.write_manifest(self.bundle / "release.json", value)
        with self.assertRaises(registered.PackageError):
            self.verify(digest)

    def test_bundle_rejects_added_config_even_with_updated_manifest(self):
        digest = self.archive()
        value = self.prepare(digest)
        (self.bundle / "_redirects").write_bytes(b"/* /index.html 200")
        value["files"]["_redirects"] = manifest.file_receipt(b"/* /index.html 200")
        manifest.write_manifest(self.bundle / "release.json", value)
        with self.assertRaises(registered.PackageError):
            self.verify(digest)

    def test_catalog_zip_budget_is_enforced_before_output(self):
        path = self.root / "config/projects/example-game.json"
        value = json.loads(path.read_text())
        value["release"]["max_zip"] = 20
        path.write_text(json.dumps(value))
        digest = self.archive()
        with self.assertRaises(registered.PackageError):
            self.prepare(digest)
        self.assertFalse(self.bundle.exists())


if __name__ == "__main__":
    unittest.main()
