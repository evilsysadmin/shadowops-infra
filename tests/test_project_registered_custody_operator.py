"""Generic registered custody: synthetic dependencies, no cloud or host access."""
from copy import deepcopy
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import json
from pathlib import Path
import sys
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import identity_staging_bundle as bundle
import identity_staging_registered_reader_policy as readers
import portal_registered_host_readiness as readiness
import project_registered_custody_operator as operator
from project_registered_identity_transition import ReleasePolicy
from test_cyberradar_identity_custody import fixture, RadarCustodyTests, key

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "shadowops-black-protocol"
VAULT = "ocid1.vault.oc1.eu-frankfurt-1.aaaaaaaaaaaaaaaa"
A, B = "a" * 40, "b" * 40
ENV = {"GITHUB_SHA": A, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": operator.REPO,
       "GITHUB_REF": "refs/heads/main", "REGISTERED_CUSTODY_CONFIRM": operator.CONFIRM,
       "REGISTERED_PROJECT": PROJECT, "REGISTERED_READER_SHA": A, "REGISTERED_IDENTITY_SHA": B,
       "REGISTERED_READER_FILES": str(len(readers.REGISTERED_SOURCES) + len(readers.ROOT_ONLY_SOURCES))}


def validate(value):
    bundle.validate(value, registered_root=ROOT)


def load_host():
    loader = SourceFileLoader("registered_host_entry", str(ROOT / "host/identity-atlas-staging-cyberradar.py"))
    spec = spec_from_loader(loader.name, loader)
    host = module_from_spec(spec)
    loader.exec_module(host)
    return host


class CustodyOperatorTests(unittest.TestCase):
    def fixture(self):
        calls = []
        result = {"project": PROJECT, "status": "present", "version": 8, "changed": True,
                  "activation": "not-verified"}

        def write(sdk, settings, vault, compartment, project, *, root, readers_compatible):
            self.assertEqual((vault, compartment, project), ("fixture-vault", "fixture-compartment", PROJECT))
            self.assertTrue(readers_compatible())
            calls.append("cas")
            return result
        deps = dict(main_sha=lambda: A, public_read=lambda url, body: (200, json.dumps({
            "environment": "staging", "service": "shadowops-identity", "source_sha": B}).encode()),
            config=lambda *_: {"region": "eu-frankfurt-1"},
            host=lambda *_: ("fixture-compartment", "fixture-host"),
            vault_find=lambda *_: ("fixture-vault", "fixture-key", "fixture-compartment"),
            expected_digests=lambda _: ("fixture",),
            probe=lambda *_: calls.append("fresh-probe") or "PORTAL_REGISTERED_READERS_CURRENT",
            write=write, inspect=lambda *_a, **_k: {**result, "changed": False})
        return calls, deps

    def test_safe_finite_agent_and_vault_error_categories(self):
        for error, expected in (
            (operator.InventoryError("Host fingerprint execution timed out"), "agent-poll-timeout"),
            (operator.InventoryError("OCI Run Command plugin not healthy"), "agent-unhealthy"),
            (operator.InventoryError("Host fingerprint BAD_EXIT"), "agent-command-exit"),
            (operator.CustodyBlocked("Update not verified; inspect before retry"), "vault-update-unverified-inspect"),
            (operator.CustodyBlocked("Custody readback mismatch"), "vault-readback-mismatch-inspect"),
            (operator.InventoryError("synthetic private output"), "inventory-unclassified"),
            (operator.CustodyBlocked("synthetic private output"), "vault-unclassified"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(operator.blocked_reason(error), expected)

    def test_registered_project_gets_fresh_readers_before_single_cas(self):
        calls, deps = self.fixture()
        result = operator.execute(object(), ENV, **deps)
        self.assertEqual(calls, ["fresh-probe", "cas"])
        self.assertEqual((result["project"], result["reader_sha"], result["activation"]),
                         (PROJECT, A, "not-verified"))
        self.assertNotIn("fixture", str(result))

    def test_only_registered_project_names_are_admitted_before_cloud(self):
        for project in ("universe-portal", "blackprotocol", "tactical-shadowops", "pawn-action",
                        "unknown", "../foreign", "", "Shadowops-Black-Protocol"):
            calls, deps = self.fixture()
            with self.subTest(project=project), self.assertRaises(operator.RegisteredCustodyBlocked):
                operator.execute(object(), {**ENV, "REGISTERED_PROJECT": project}, **deps)
            self.assertEqual(calls, [])

    def test_context_and_root_receipt_are_exact(self):
        for key_, bad in (("GITHUB_EVENT_NAME", "push"), ("GITHUB_REF", "refs/heads/feature"),
                          ("GITHUB_REPOSITORY", "another/repo"), ("REGISTERED_READER_SHA", B),
                          ("REGISTERED_READER_FILES", "2"), ("REGISTERED_CUSTODY_CONFIRM", "REVIEW_ONLY"),
                          ("REGISTERED_CUSTODY_CONFIRM", "CREATE_PORTAL_STAGING_PROOF"),
                          ("REGISTERED_IDENTITY_SHA", "main")):
            calls, deps = self.fixture()
            with self.subTest(key=key_), self.assertRaises(operator.RegisteredCustodyBlocked):
                operator.execute(object(), {**ENV, key_: bad}, **deps)
            self.assertEqual(calls, [])

    def test_outdated_readers_or_moved_main_block_cas(self):
        calls, deps = self.fixture()
        deps["probe"] = lambda *_: "PORTAL_REGISTERED_READERS_OUTDATED"
        with self.assertRaises(ValueError):
            operator.execute(object(), ENV, **deps)
        self.assertNotIn("cas", calls)
        calls, deps = self.fixture()
        seq = iter((A, A, B))
        deps["main_sha"] = lambda: next(seq)
        with self.assertRaises(ValueError):
            operator.execute(object(), ENV, **deps)
        self.assertNotIn("cas", calls)

    def test_workflow_is_manual_main_only_and_static(self):
        workflow = (ROOT / ".github/workflows/project-registered-custody.yml").read_text()
        offline, live = workflow.split("\n  custody:\n", 1)
        self.assertNotIn("secrets.", offline)
        self.assertNotIn("\n  push:", offline)
        for required in ("github.event_name == 'workflow_dispatch'", "github.ref == 'refs/heads/main'",
                         "github.repository == 'evilsysadmin/shadowops-infra'",
                         "inputs.confirm == 'CREATE_REGISTERED_STAGING_PROOF'",
                         "group: shadowops-oci-host-operations", "cancel-in-progress: false",
                         "environment: staging"):
            self.assertIn(required, live)
        self.assertLess(live.index("Validate explicit root proof"), live.index("setup-oci-sdk"))
        self.assertNotIn("CLOUDFLARE", live)
        self.assertNotIn("secrets[", workflow)


class RegisteredReaderTests(unittest.TestCase):
    def test_catalog_pin_matches_the_reviewed_descriptors(self):
        # A new descriptor must be pinned here, or every custody probe breaks.
        self.assertEqual(list(readers.CATALOG),
                         sorted(p.name for p in (ROOT / "config/projects").glob("*.json")))

    def test_prospective_registered_config_is_in_memory_and_by_audience(self):
        active, _ = RadarCustodyTests().configs()
        raw = fixture()
        before = deepcopy((active, raw))
        self.assertEqual(readiness.prospective_registered_config(
            active, raw, root=ROOT, project=PROJECT, reader=validate),
            {"custody_present": False, "active": False})
        self.assertEqual((active, raw), before)
        raw["consumers"]["blackprotocol"] = "soc1_" + key(7)
        policy = ReleasePolicy(PROJECT, root=ROOT).consumer
        live = policy.candidate_config(active, bundle.service_config(raw, registered_root=ROOT))
        self.assertEqual(live["registered_origins"]["blackprotocol"],
                         "https://staging.blackprotocol.shadowops.dpdns.org")
        self.assertEqual(readiness.prospective_registered_config(
            live, raw, root=ROOT, project=PROJECT, reader=validate),
            {"custody_present": True, "active": True})
        bad = deepcopy(raw)
        bad["consumers"]["blackprotocol"] = "soc1_" + key(9)
        with self.assertRaises(ValueError):
            readiness.prospective_registered_config(live, bad, root=ROOT, project=PROJECT, reader=validate)

    def test_root_receipt_names_the_project_and_performs_nothing(self):
        active, _ = RadarCustodyTests().configs()
        raw = fixture()
        previous = {"source_sha": "a" * 40, "digest": "sha256:" + "b" * 64, "config": "/fixture"}
        observation = types.SimpleNamespace(observe=lambda: previous, public_sha=lambda: previous["source_sha"],
                                            callbacks_ready=lambda _: True)
        local = types.SimpleNamespace(read_bundle=lambda *a, **kw: deepcopy(raw))
        options = dict(vault=VAULT, local_reader=local, prepare=object(), root=ROOT,
                       verify_code=lambda _: {"source_sha": "c" * 40, "files": 34},
                       observer_factory=lambda *a, **kw: observation,
                       custody_factory=lambda *a, **kw: types.SimpleNamespace(load=lambda _: deepcopy(active)),
                       reader=validate)
        result = readiness.verify_registered_host_readers(PROJECT, **options)
        self.assertEqual((result["status"], result["project"]), ("registered-reader-compatible", PROJECT))
        self.assertFalse(result["activation_performed"])
        self.assertNotIn("soc1_", str(result))
        portal = readiness.verify_host_readers(**options)
        self.assertEqual(portal["status"], "portal-reader-compatible")
        self.assertNotIn("project", portal)


class RootOperatorTests(unittest.TestCase):
    def setUp(self):
        self.host = load_host()
        root = Path("/opt/shadowops-infra")
        self.policy = lambda project: (types.SimpleNamespace(
            project={"blackprotocol": PROJECT}.get(project, project)), root)

    def test_verify_registered_readers_is_root_exact_and_read_only(self):
        seen = []
        result = self.host.execute_registered_reader_verify(
            ["verify-registered-readers", PROJECT, VAULT], uid=lambda: 0, load=lambda *a: object(),
            policy_for=self.policy, verify=lambda project, **kw: seen.append((project, kw)) or {"ok": 1})
        self.assertEqual(result, {"ok": 1})
        self.assertEqual((seen[0][0], seen[0][1]["vault"]), (PROJECT, VAULT))
        for argv, uid in ((["verify-registered-readers", PROJECT, VAULT], 1000),
                          (["verify-registered-readers", "universe-portal", VAULT], 0),
                          (["verify-registered-readers", "blackprotocol", VAULT], 0),
                          (["verify-registered-readers", PROJECT, "ocid1.vault.oc1.us-ashburn-1.aaaaaaaaaaaa"], 0),
                          (["verify-registered-readers", PROJECT], 0),
                          (["verify-portal-readers", PROJECT, VAULT], 0),
                          (["verify-registered-readers", "../x", VAULT], 0)):
            with self.subTest(argv=argv, uid=uid), self.assertRaises(ValueError):
                self.host.execute_registered_reader_verify(
                    argv, uid=lambda: uid, load=lambda *a: object(), policy_for=self.policy,
                    verify=lambda *a, **kw: self.fail("verify must not run"))

    def test_reconcile_registered_loads_helpers_only_for_exact_project(self):
        seen, loaded = [], []
        load = lambda name, path: loaded.append(name) or object()
        self.host.execute_registered_operation(
            ["reconcile-registered", PROJECT, VAULT], uid=lambda: 0, load=load,
            policy_for=self.policy, operate=lambda project, **kw: seen.append((project, kw)))
        self.assertEqual(seen[0][0], PROJECT)
        self.assertEqual(set(loaded), set(self.host.HELPERS))
        loaded.clear()
        for argv in (["reconcile-registered", "universe-portal", VAULT],
                     ["reconcile-registered", "blackprotocol", VAULT],
                     ["reconcile-portal", VAULT], ["reconcile-registered", PROJECT, "wrong"]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                self.host.execute_registered_operation(
                    argv, uid=lambda: 0, load=load, policy_for=self.policy,
                    operate=lambda *a, **kw: self.fail("operate must not run"))
        self.assertEqual(loaded, [])

    def test_registered_exact_operation_passes_pinned_live_release(self):
        seen=[]
        source="a"*40
        digest="sha256:"+"b"*64
        argv=["reconcile-registered-exact",PROJECT,VAULT,source,digest]
        self.host.execute_registered_operation(argv,uid=lambda:0,load=lambda *a:object(),
            policy_for=self.policy,operate=lambda project,**kw:seen.append((project,kw)))
        self.assertEqual(seen[0][1]["expected_release"],(source,digest))
        for bad in (argv[:-1],argv+["/bin/sh"],argv[:-1]+["bad"],argv[:3]+["invalid",digest]):
            with self.assertRaises(ValueError):
                self.host.execute_registered_operation(bad,uid=lambda:0,load=lambda *a:self.fail("invalid loaded"),
                    policy_for=self.policy,operate=lambda *a,**kw:self.fail("invalid invoked"))

    def test_registered_image_upgrade_root_exact_pair(self):
        seen, loaded = [], []
        load = lambda name, path: loaded.append(name) or object()
        pair = ["a"*40, "sha256:"+"b"*64, "c"*40, "sha256:"+"d"*64]
        argv = ["upgrade-registered-image", PROJECT, VAULT, *pair]
        self.host.execute_registered_image_upgrade(argv, uid=lambda: 0, load=load,
            policy_for=self.policy, operate=lambda project, **kw: seen.append((project, kw)))
        self.assertEqual(seen[0][0], PROJECT)
        self.assertEqual(seen[0][1]["image_pair"], tuple(pair))
        self.assertEqual(set(loaded), set(self.host.HELPERS))
        loaded.clear()
        for bad, uid in ((argv, 1000), (argv[:-1], 0),
                         (["upgrade-registered-image", "blackprotocol", VAULT, *pair], 0),
                         (["upgrade-registered-image", PROJECT, "wrong", *pair], 0),
                         (["upgrade-registered-image", PROJECT, VAULT, *pair[:2], *pair[:2]], 0)):
            with self.subTest(bad=bad, uid=uid), self.assertRaises(ValueError):
                self.host.execute_registered_image_upgrade(bad, uid=lambda: uid, load=load,
                    policy_for=self.policy, operate=lambda *a, **k: self.fail("operate must not run"))
        self.assertEqual(loaded, [])

    def test_registered_image_upgrade_pins_black_protocol_mount(self):
        from unittest.mock import patch
        import radar_atlas_host_operator as operator
        from project_registered_identity_transition import ReleasePolicy
        policy = ReleasePolicy(PROJECT, root=ROOT)
        with patch.object(operator, "HostObservation") as observe, \
                patch.object(operator, "_update", return_value={"source_sha": "c"*40}) as update:
            observe.return_value.observe.return_value = {"config": policy.candidate_config,
                "source_sha":"a"*40, "digest":"sha256:"+"b"*64}
            operator.upgrade_registered_image(PROJECT, "a"*40, "sha256:"+"b"*64,
                 "c"*40, "sha256:"+"d"*64, root=ROOT, prepare=object(),
                 release_helper=object(), preflight=object(), backup=object(), vault_service=lambda:{})
            old, new = update.call_args.args
            self.assertEqual(old["config"], policy.candidate_config)
            self.assertEqual(new["config"], old["config"])
            self.assertEqual(update.call_args.kwargs["activation"].__name__, "activate_image")
            self.assertEqual(update.call_args.kwargs["checkpoint"].__name__, "image_checkpoint")

    def test_custody_reader_requires_project_proof_and_fences_installed_code(self):
        proof = {"status": "registered-reader-compatible", "project": PROJECT, "custody_present": True,
                 "reader_sha": "a" * 40, "reader_files": 34}
        code = {"source_sha": "a" * 40, "files": 34}
        local = types.SimpleNamespace(
            registered_service_config=lambda _: {"consumers": {"blackprotocol": "synthetic"}})
        args = dict(project=PROJECT, audience="blackprotocol", vault=VAULT, local_reader=local,
                    root=ROOT, verify_code=lambda _: code, catalog_root=lambda: ROOT)
        current = self.host.registered_custody_reader(proof=proof, **args)
        self.assertIn("blackprotocol", current()["consumers"])
        code["files"] = 33
        with self.assertRaises(ValueError):
            current()
        for bad in ({**proof, "custody_present": False}, {**proof, "project": "pawn-action"},
                    {**proof, "status": "portal-reader-compatible"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.host.registered_custody_reader(proof=bad, **args)
        code["files"] = 34
        empty = types.SimpleNamespace(registered_service_config=lambda _: {"consumers": {}})
        with self.assertRaises(ValueError):
            self.host.registered_custody_reader(proof=proof, **{**args, "local_reader": empty})()

    def test_blocked_reasons_are_fixed(self):
        for message in ("Registered custody and compatible readers required",
                        "Invalid registered project request"):
            self.assertNotEqual(self.host.blocked_reason(ValueError(message)), "unclassified-stop")


if __name__ == "__main__":
    unittest.main()
