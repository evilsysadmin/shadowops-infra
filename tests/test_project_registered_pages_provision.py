"""Exercise scoped registered Pages reconciliation with a fake provider."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_registered_pages_provision as registered

ENV = {"CLOUDFLARE_ACCOUNT_ID": "a"*32, "CLOUDFLARE_API_TOKEN": "fixture"}
PROJECT = "example-game"
TARGET = PROJECT + "-staging"
HOST = "staging." + PROJECT + ".shadowops.dpdns.org"
BASE = {"identity_gate": "not-verified", "deployment": "not-verified"}


class FakeProvider:
    def __init__(self, state=registered.ABSENT):
        self.state = state
        self.writes = []
        self.deployments = []
        self.project = {"name": TARGET, "latest_deployment": None, "canonical_deployment": None, "deployment_configs": {
            "production": {"fail_open": True, "compatibility_flags": ["nodejs_compat"]},
            "preview": {"fail_open": False, "compatibility_flags": ["global_fetch_strictly_public"]}}}

    def snapshot(self, client, *, project_name, hostname):
        if (project_name, hostname) != (TARGET, HOST):
            raise AssertionError("Foreign target")
        return dict(BASE, **dict(zip(("project", "domain", "dns"), self.state))), (
            self.project if self.state[0] == "present" else None)

    def get(self, path):
        if path.endswith("/deployments?per_page=1&page=1"):
            return self.deployments
        if path != "/accounts/" + ENV["CLOUDFLARE_ACCOUNT_ID"] + "/pages/projects/" + TARGET:
            raise AssertionError("Unexpected path")
        return self.project

    def write(self, **args):
        method, value = args["method"], args["value"]
        self.writes.append((method, args["path"], value))
        if method == "POST":
            self.state = registered.EMPTY
            return {"name": TARGET}
        if method == "PATCH":
            self.project["deployment_configs"] = value["deployment_configs"]
            return self.project
        raise AssertionError("Unexpected mutation")


class RegisteredProvisionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        proposal = onboarding.scaffold(PROJECT)
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(proposal["descriptor"]))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(identity))

    def review(self, provider):
        client = registered.Client(ENV, PROJECT, root=self.root)
        with patch.object(registered.pages, "_inspect", side_effect=provider.snapshot), \
             patch.object(registered.Client, "get", side_effect=provider.get):
            return onboarding.pages_provision_plan(PROJECT, client=client, root=self.root)

    def reconcile(self, provider, status, digest=None):
        if digest is None:
            digest = self.review(provider).get("review_digest", "sha256:" + "0"*64)
        with patch.object(registered.pages, "_inspect", side_effect=provider.snapshot), \
             patch.object(registered.Client, "get", side_effect=provider.get), \
             patch.object(registered.provision, "write_authorized", side_effect=provider.write):
            return registered.reconcile(PROJECT, env=ENV, expected_status=status,
                                        expected_digest=digest, root=self.root)

    def test_first_activation_creates_only_exact_empty_project_and_policy(self):
        fake = FakeProvider()
        receipt = self.reconcile(fake, "review-first-activation")
        self.assertEqual([w[0] for w in fake.writes], ["POST", "PATCH"])
        self.assertEqual(fake.writes[0][2], {"name": TARGET, "production_branch": "main"})
        self.assertEqual(fake.writes[1][1], fake.writes[0][1] + "/" + TARGET)
        self.assertEqual(receipt["domain"], "absent")
        self.assertEqual(receipt["dns"], "absent")
        self.assertEqual(receipt["deployed"], "false")
        self.assertFalse(receipt["publication_authorized"])

    def test_policy_repair_preserves_flags_then_converges_without_writes(self):
        fake = FakeProvider(registered.OWNED)
        self.reconcile(fake, "review-policy-repair")
        self.assertEqual([w[0] for w in fake.writes], ["PATCH"])
        flags = fake.project["deployment_configs"]["production"]["compatibility_flags"]
        self.assertEqual(flags, ["global_fetch_strictly_public", "nodejs_compat"])
        self.assertEqual(self.reconcile(fake, "converged")["status"], "converged")
        self.assertEqual(len(fake.writes), 1)

    def test_resume_empty_project_rechecks_and_never_recreates(self):
        fake = FakeProvider(registered.EMPTY)
        plan = self.review(fake)
        self.assertEqual(plan["status"], "review-empty-policy-repair")
        self.reconcile(fake, plan["status"], plan["review_digest"])
        self.assertEqual([w[0] for w in fake.writes], ["PATCH"])
        self.assertEqual(self.review(fake)["status"], "empty-converged")
        self.reconcile(fake, "empty-converged")
        self.assertEqual(len(fake.writes), 1)

    def test_automatic_absent_then_empty_noop_preserves_scope(self):
        fake = FakeProvider()
        read_env = {**ENV, "CLOUDFLARE_API_TOKEN": "read-only"}
        with patch.object(registered.pages, "_inspect", side_effect=fake.snapshot), \
             patch.object(registered.Client, "get", side_effect=fake.get), \
             patch.object(registered.provision, "write_authorized", side_effect=fake.write):
            result = registered.reconcile_empty(PROJECT, read_env=read_env, write_env=ENV, root=self.root)
            self.assertEqual(result["status"], "project-policy-reconciled")
            self.assertEqual([w[0] for w in fake.writes], ["POST", "PATCH"])
            result = registered.reconcile_empty(PROJECT, read_env=read_env, write_env=ENV, root=self.root)
            self.assertEqual(result["status"], "converged")
            self.assertEqual(len(fake.writes), 2)

    def test_fresh_combined_scope_refuses_existing_or_nonlocked_project(self):
        read_env = {**ENV, "CLOUDFLARE_API_TOKEN": "read-only"}
        fake = FakeProvider()
        with patch.object(registered.pages, "_inspect", side_effect=fake.snapshot), \
             patch.object(registered.Client, "get", side_effect=fake.get), \
             patch.object(registered.provision, "write_authorized", side_effect=fake.write):
            with self.assertRaises(registered.ProvisionError):
                registered.reconcile_empty(PROJECT, read_env=read_env, write_env=ENV,
                                           root=self.root, fresh_only=True)
        self.assertEqual(fake.writes, [])
        path = self.root / ("config/projects/" + PROJECT + ".json")
        item = json.loads(path.read_text())
        item.pop("release")
        item["staging_domain"] = onboarding.LOCKED_DOMAIN
        path.write_text(json.dumps(item))
        with patch.object(registered.pages, "_inspect", side_effect=fake.snapshot), \
             patch.object(registered.Client, "get", side_effect=fake.get), \
             patch.object(registered.provision, "write_authorized", side_effect=fake.write):
            result = registered.reconcile_empty(PROJECT, read_env=read_env, write_env=ENV,
                                                root=self.root, fresh_only=True)
            self.assertEqual(result["status"], "project-policy-reconciled")
            self.assertEqual([w[0] for w in fake.writes], ["POST", "PATCH"])
            with self.assertRaises(registered.ProvisionError):
                registered.reconcile_empty(PROJECT, read_env=read_env, write_env=ENV,
                                           root=self.root, fresh_only=True)
        self.assertEqual(len(fake.writes), 2)

    def test_automatic_rejects_occupied_partial_and_shared_credentials_before_write(self):
        read_env = {**ENV, "CLOUDFLARE_API_TOKEN": "read-only"}
        for state, read in ((registered.OWNED, read_env),
                            (("present", "present", "absent"), read_env),
                            (registered.ABSENT, ENV)):
            fake = FakeProvider(state)
            with patch.object(registered.pages, "_inspect", side_effect=fake.snapshot), \
                 patch.object(registered.Client, "get", side_effect=fake.get), \
                 patch.object(registered.provision, "write_authorized", side_effect=fake.write):
                with self.assertRaises(registered.ProvisionError):
                    registered.reconcile_empty(PROJECT, read_env=read, write_env=ENV, root=self.root)
            self.assertEqual(fake.writes, [])

    def test_automatic_requires_unchanged_plan_before_first_write(self):
        fake = FakeProvider()
        original = fake.snapshot
        calls = 0
        def changed(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                fake.state = registered.EMPTY
            return original(*args, **kwargs)
        with patch.object(registered.pages, "_inspect", side_effect=changed), \
             patch.object(registered.Client, "get", side_effect=fake.get), \
             patch.object(registered.provision, "write_authorized", side_effect=fake.write):
            with self.assertRaises(registered.ProvisionError):
                registered.reconcile_empty(PROJECT, read_env={**ENV, "CLOUDFLARE_API_TOKEN": "read-only"},
                                           write_env=ENV, root=self.root)
        self.assertEqual(fake.writes, [])

    def test_automatic_does_not_repeat_an_unknown_create(self):
        fake = FakeProvider()
        def unknown(**kwargs):
            fake.writes.append(kwargs["method"])
            raise OSError("outcome unknown")
        with patch.object(registered.pages, "_inspect", side_effect=fake.snapshot), \
             patch.object(registered.Client, "get", side_effect=fake.get), \
             patch.object(registered.provision, "write_authorized", side_effect=unknown):
            with self.assertRaises(OSError):
                registered.reconcile_empty(PROJECT, read_env={**ENV, "CLOUDFLARE_API_TOKEN": "read-only"},
                                           write_env=ENV, root=self.root)
        self.assertEqual(fake.writes, ["POST"])

    def test_empty_project_with_deployment_or_unverified_inventory_is_blocked(self):
        fake = FakeProvider(registered.EMPTY)
        for value in ([{"id": "preview"}], None):
            fake.deployments = value
            self.assertEqual(self.review(fake)["status"], "blocked")
            with self.assertRaises(registered.ProvisionError):
                self.reconcile(fake, "review-empty-policy-repair")
        fake.deployments = []
        fake.project["canonical_deployment"] = {"id": "production"}
        self.assertEqual(self.review(fake)["status"], "blocked")
        self.assertEqual(fake.writes, [])

    def test_preview_appearing_after_review_blocks_policy_write(self):
        fake = FakeProvider(registered.EMPTY)
        plan = self.review(fake)
        original = fake.get
        calls = 0
        def get(path):
            nonlocal calls
            if path.endswith("/deployments?per_page=1&page=1"):
                calls += 1
                if calls >= 3:
                    return [{"id": "preview"}]
            return original(path)
        fake.get = get
        with self.assertRaises(ValueError):
            self.reconcile(fake, plan["status"], plan["review_digest"])
        self.assertEqual(fake.writes, [])

    def test_partial_ownership_and_stale_review_refuse_before_write(self):
        for state, status in ((registered.EMPTY, "review-first-activation"),
                              (registered.OWNED, "review-first-activation"),
                              (registered.ABSENT, "review-policy-repair")):
            fake = FakeProvider(state)
            with self.assertRaises(registered.ProvisionError):
                self.reconcile(fake, status)
            self.assertEqual(fake.writes, [])

    def test_drift_between_plan_and_mutation_refuses_before_write(self):
        fake = FakeProvider()
        original = fake.snapshot
        calls = 0
        def snapshot(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 3:
                fake.state = registered.EMPTY
            return original(*args, **kwargs)
        digest = self.review(fake)["review_digest"]
        fake.snapshot = snapshot
        with self.assertRaises(registered.ProvisionError):
            self.reconcile(fake, "review-first-activation", digest)
        self.assertEqual(fake.writes, [])

    def test_review_digest_rejects_same_status_policy_drift_and_foreign_digest(self):
        fake = FakeProvider(registered.OWNED)
        before = self.review(fake)
        self.assertEqual(self.review(fake), before)
        fake.project["deployment_configs"]["production"]["compatibility_flags"].append("another_flag")
        after = self.review(fake)
        self.assertEqual(before["status"], after["status"])
        self.assertNotEqual(before["review_digest"], after["review_digest"])
        for digest in (before["review_digest"], "sha256:"+"0"*64, "invalid"):
            with self.assertRaises(registered.ProvisionError):
                self.reconcile(fake, "review-policy-repair", digest)
        self.assertEqual(fake.writes, [])
        self.assertEqual(self.reconcile(fake, "review-policy-repair", after["review_digest"])["review_digest"],
                         after["review_digest"])

    def test_policy_changes_after_review_before_patch_are_refused(self):
        fake = FakeProvider(registered.OWNED)
        digest = self.review(fake)["review_digest"]
        original = fake.snapshot
        calls = 0
        def snapshot(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 3:
                fake.project["deployment_configs"]["production"]["compatibility_flags"].append("new_flag")
            return original(*args, **kwargs)
        fake.snapshot = snapshot
        with self.assertRaises(registered.ProvisionError):
            self.reconcile(fake, "review-policy-repair", digest)
        self.assertEqual(fake.writes, [])

    def test_client_refuses_foreign_paths_domains_secrets_and_arbitrary_policy(self):
        client = registered.Client(ENV, PROJECT, root=self.root)
        client.initial_state = registered.OWNED
        fake = FakeProvider(registered.OWNED)
        with patch.object(registered.pages, "_inspect", side_effect=fake.snapshot), \
             patch.object(registered.provision, "write_authorized") as write:
            for method, path, value in (
                    ("DELETE", client.path, {}),
                    ("POST", client.path + "/domains", {"name": HOST}),
                    ("PATCH", client.path + "/secrets", {}),
                    ("PATCH", client.path.replace(TARGET, "foreign-staging"), {}),
                    ("POST", client.collection, {"name": "foreign-staging", "production_branch": "main"}),
                    ("PATCH", client.path, {"deployment_configs": {}, "source": "foreign"})):
                with self.assertRaises(registered.ProvisionError):
                    client.write(method, path, value)
            write.assert_not_called()

    def test_apply_cli_requires_trusted_dispatch_opt_in_and_explicit_confirmation(self):
        env = {**ENV, "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
               "GITHUB_REF": "refs/heads/main", "REGISTERED_PAGES_APPLY_ENABLED": "enabled",
               "REGISTERED_PAGES_CONFIRM": registered.CONFIRM, "GH_TOKEN": "fixture-github"}
        args = ["apply", PROJECT, "review-first-activation", "sha256:"+"a"*64]
        with patch.object(registered, "reconcile", return_value={"deployed": "false"}) as apply:
            for field in ("GITHUB_EVENT_NAME", "GITHUB_REPOSITORY", "GITHUB_REF",
                          "REGISTERED_PAGES_APPLY_ENABLED", "REGISTERED_PAGES_CONFIRM"):
                self.assertEqual(registered.main(args, environ={**env, field: "invalid"}), 1)
            apply.assert_not_called()
            self.assertEqual(registered.main(args, environ=env), 0)
            apply.assert_called_once_with(PROJECT, env=ENV, expected_status=args[2],
                                          expected_digest=args[3])

    def test_automatic_cli_keeps_protected_workflow_fences(self):
        env = {**ENV, "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra", "GITHUB_REF": "refs/heads/main",
               "REGISTERED_PAGES_APPLY_ENABLED": "enabled", "REGISTERED_PAGES_CONFIRM": registered.CONFIRM,
               "CLOUDFLARE_INVENTORY_READ_TOKEN": "read-only"}
        with patch.object(registered, "reconcile_empty", return_value={"status": "converged"}) as apply:
            for field in ("GITHUB_EVENT_NAME", "GITHUB_REPOSITORY", "GITHUB_REF",
                          "REGISTERED_PAGES_APPLY_ENABLED", "REGISTERED_PAGES_CONFIRM"):
                self.assertEqual(registered.main(["reconcile-empty", PROJECT], environ={**env, field: "invalid"}), 1)
            apply.assert_not_called()
            self.assertEqual(registered.main(["reconcile-empty", PROJECT], environ=env), 0)
            apply.assert_called_once_with(PROJECT, write_env=ENV,
                read_env={**ENV, "CLOUDFLARE_API_TOKEN": "read-only"})

    def test_automatic_workflow_requires_main_and_scoped_staging_opt_in(self):
        workflow = (onboarding.ROOT / ".github/workflows/project-onboarding.yml").read_text()
        job = workflow.split("  registered-pages-reconcile-empty:", 1)[1].split("  registered-holding-shell:", 1)[0]
        for expected in ("github.event_name == 'workflow_dispatch'", "github.ref == 'refs/heads/main'",
                         "github.repository == 'evilsysadmin/shadowops-infra'",
                         "vars.SHADOWOPS_REGISTERED_PAGES_APPLY == 'enabled'",
                         "inputs.confirm == 'RECONCILE_REGISTERED_STAGING_PAGES'",
                         "environment:\n      name: staging", "CLOUDFLARE_INVENTORY_READ_TOKEN",
                         "project_registered_pages_provision.py reconcile-empty",
                         'onboarding_credential_name(sys.argv[1],"create")',
                         "secrets.SHADOWOPS_STAGING_ONBOARDING_TOKEN", "secrets.CLOUDFLARE_API_TOKEN"):
            self.assertIn(expected, job)
        self.assertLess(job.index("commits/main --jq .sha"), job.index("reconcile-empty \"$PROJECT\""))
        self.assertNotIn("wrangler", job)
        self.assertNotIn("secrets[", job)

    def test_workflow_manual_plan_and_apply_keep_credentials_separate(self):
        text = (onboarding.ROOT / ".github/workflows/project-onboarding.yml").read_text()
        contracts, rest = text.split("  registered-backend-plan:", 1)
        backend, rest = rest.split("  registered-staging-inspect:", 1)
        # Separate independent jobs: the contract job is credential-free;
        # the read-only backend job uses existing scoped Vault/Atlas custody,
        # with Cloudflare presence only and no publish/apply operation.
        self.assertIn("inputs.mode == 'backend-plan'", backend)
        self.assertIn("github.actor == 'github-actions[bot]'", backend)
        self.assertNotIn("TACTICS_STAGING_MONGO_URI", backend)
        self.assertIn("OCI_PRIVATE_KEY: ${{ secrets.OCI_PRIVATE_KEY }}", backend)
        self.assertIn("ATLAS_API_PRIVATE_KEY: ${{ secrets.IDENTITY_ATLAS_API_PRIVATE_KEY }}", backend)
        self.assertIn("setup-oci-sdk", backend)
        self.assertNotIn("CLOUDFLARE_API_TOKEN: ", backend)
        self.assertNotIn("wrangler", backend)
        self.assertNotIn("project_registered_pages_provision.py apply", backend)
        inspect, rest = rest.split("  registered-pages-plan:", 1)
        plan, apply = rest.split("  registered-pages-apply:", 1)
        apply = apply.split("  registered-pages-reconcile-empty:", 1)[0]
        self.assertNotIn("secrets.", contracts)
        for job in (inspect, plan, apply):
            self.assertIn("github.event_name == 'workflow_dispatch'", job)
            self.assertIn("github.ref == 'refs/heads/main'", job)
            self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", job)
            self.assertIn("needs: plan-contract", job)
            self.assertIn("persist-credentials: false", job)
        self.assertIn("inputs.mode == 'inspect'", inspect)
        public, ownership = inspect.split("      - name: Observe Pages and DNS ownership", 1)
        self.assertNotIn("secrets.", public)
        self.assertIn("--check-public", public)
        self.assertIn("--inspect-pages", ownership)
        self.assertIn("secrets.CLOUDFLARE_INVENTORY_READ_TOKEN", ownership)
        self.assertNotIn("secrets.CLOUDFLARE_API_TOKEN", inspect)
        self.assertNotIn("project_registered_pages_provision.py apply", inspect)
        self.assertIn("CLOUDFLARE_INVENTORY_READ_TOKEN", plan)
        self.assertNotIn("CLOUDFLARE_API_TOKEN", plan)
        self.assertIn("inputs.mode == 'apply'", apply)
        self.assertIn("vars.SHADOWOPS_REGISTERED_PAGES_APPLY == 'enabled'", apply)
        self.assertIn("inputs.confirm == 'RECONCILE_REGISTERED_STAGING_PAGES'", apply)
        self.assertIn("environment:\n      name: staging", apply)
        command = "project_registered_pages_provision.py apply"
        self.assertLess(apply.index('commits/main --jq .sha'), apply.index(command))
        self.assertNotIn(command, plan)
        self.assertNotIn("continue-on-error", apply)
        self.assertNotIn("wrangler", apply)

    def test_unregistered_source_only_and_legacy_adapter_are_not_eligible(self):
        for project in ("unknown", "matthias-bridge-squad", "tactical-shadowops"):
            with self.assertRaises(registered.ProvisionError):
                registered.Client(ENV, project, root=self.root)


if __name__ == "__main__":
    unittest.main()
