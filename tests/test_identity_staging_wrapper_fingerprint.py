import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import identity_staging_wrapper_fingerprint as probe
from oci_control_plane import InventoryError

A = "a" * 64
B = "b" * 64
C = "c" * 64


def result(text, state="SUCCEEDED", exit_code=0):
    return SimpleNamespace(lifecycle_state=state, content=SimpleNamespace(text=text, exit_code=exit_code))


class FingerprintTests(unittest.TestCase):
    def test_workflow_sdk_reuse_preserves_protected_read_only_probe(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/identity-wrapper-fingerprint.yml").read_text()
        contracts, live = workflow.split("\n  probe:\n", 1)
        self.assertEqual(contracts.count("      - '.github/actions/setup-oci-sdk/**'"), 2)
        self.assertNotIn("uses: ./.github/actions/setup-oci-sdk", contracts)
        self.assertEqual(live.count("uses: ./.github/actions/setup-oci-sdk"), 1)
        self.assertNotIn("pip install", live)
        self.assertIn("github.event_name == 'workflow_dispatch' || github.event_name == 'push'", live)
        self.assertIn("github.ref == 'refs/heads/main'", live)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", live)
        self.assertIn("needs: contracts", live)
        self.assertIn("group: shadowops-oci-host-operations", live)
        self.assertIn("cancel-in-progress: false", live)
        order = ["Refuse superseded source", "uses: ./.github/actions/setup-oci-sdk",
                 "scripts/identity_staging_wrapper_fingerprint.py run",
                 "Recheck protected main"]
        positions = [live.index(item) for item in order]
        self.assertEqual(positions, sorted(positions))

    def test_only_expected_installed_code_counts_as_current(self):
        prefix = "IDENTITY_WRAPPER_FINGERPRINT_SHA256 "
        self.assertEqual(probe.verdict(prefix + A + " " + B, (A, B)),
                         "IDENTITY_WRAPPER_FINGERPRINT_CURRENT")
        self.assertEqual(probe.verdict(prefix + C + " " + B, (A, B)),
                         "IDENTITY_WRAPPER_FINGERPRINT_OUTDATED_WRAPPER")
        self.assertEqual(probe.verdict(prefix + A + " " + C, (A, B)),
                         "IDENTITY_WRAPPER_FINGERPRINT_OUTDATED_BUNDLE")
        self.assertEqual(probe.verdict(prefix + C + " " + C, (A, B)),
                         "IDENTITY_WRAPPER_FINGERPRINT_OUTDATED_BOTH")

    def test_missing_unsafe_and_untrusted_output(self):
        for label in probe.VERDICTS:
            self.assertEqual(probe.verdict(label, (A, B)), label)
        for text in ("", "private host output", "IDENTITY_WRAPPER_FINGERPRINT_SHA256 " + A,
                     "IDENTITY_WRAPPER_FINGERPRINT_SHA256 " + A + " " + B + "\nsecret",
                     "IDENTITY_WRAPPER_FINGERPRINT_SHA256 " + A + " " + B + " extra"):
            with self.subTest(text=text), self.assertRaises(InventoryError):
                probe.verdict(text, (A, B))
        with self.assertRaises(InventoryError):
            probe.verdict("IDENTITY_WRAPPER_FINGERPRINT_MISSING", ("oops", B))

    def test_trusted_digests_are_computed_from_exact_repo_files(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for i, (source, _, _) in enumerate(probe.SOURCES):
                file = root / source
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text("code-" + str(i))
            hashes = probe.trusted_digests(root)
            self.assertEqual(hashes, tuple(hashlib.sha256(("code-" + str(i)).encode()).hexdigest()
                                            for i in range(2)))
            (root / probe.SOURCES[0][0]).unlink()
            with self.assertRaises(InventoryError):
                probe.trusted_digests(root)

    def test_nonprivileged_fixed_observation_is_read_only_and_pinned(self):
        self.assertNotIn("sudo ", probe.OBSERVATION)
        self.assertNotIn("docker ", probe.OBSERVATION)
        self.assertNotIn("ssh ", probe.OBSERVATION)
        self.assertNotIn("secret", probe.OBSERVATION.lower())
        self.assertIn("/usr/local/sbin/shadowops-identity-staging", probe.OBSERVATION)
        self.assertIn("/usr/local/lib/shadowops/identity_staging_bundle.py", probe.OBSERVATION)
        self.assertIn("sha256sum", probe.OBSERVATION)

    def test_oci_execution_reports_only_bounded_verdict_and_never_host_output(self):
        captured = []
        def model(**kw):
            return SimpleNamespace(**kw)
        client = SimpleNamespace(
            create_instance_agent_command=lambda **kw: captured.append(kw) or SimpleNamespace(
                data=SimpleNamespace(id="command-1")
            ),
            get_instance_agent_command_execution=lambda **kw: SimpleNamespace(
                data=result("IDENTITY_WRAPPER_FINGERPRINT_SHA256 " + A + " " + B)
            ),
        )
        models = SimpleNamespace(**{name: model for name in (
            "InstanceAgentCommandContent", "InstanceAgentCommandSourceViaTextDetails",
            "InstanceAgentCommandOutputViaTextDetails", "CreateInstanceAgentCommandDetails",
            "InstanceAgentCommandTarget"
        )})
        sdk = SimpleNamespace(compute_instance_agent=SimpleNamespace(
            models=models, ComputeInstanceAgentClient=lambda _: client
        ))
        with patch.object(probe, "verified_run_command_host", return_value=("compartment", "host")):
            self.assertEqual(probe.diagnose(sdk, {}, (A, B)),
                             "IDENTITY_WRAPPER_FINGERPRINT_CURRENT")
        details = captured[0]["create_instance_agent_command_details"]
        self.assertEqual(details.target.instance_id, "host")
        self.assertEqual(details.content.source.text, probe.OBSERVATION)
        self.assertNotIn("sudo ", details.content.source.text)

    def test_failure_or_unexpected_remote_text_stays_private(self):
        def model(**kw):
            return SimpleNamespace(**kw)
        for state, code, output in [
            ("FAILED", 0, "secret-output"),
            ("SUCCEEDED", 1, "secret-output"),
            ("SUCCEEDED", None, "secret-output"),
            ("SUCCEEDED", 0, "secret-output"),
        ]:
            client = SimpleNamespace(
                create_instance_agent_command=lambda **kw: SimpleNamespace(
                    data=SimpleNamespace(id="id")
                ),
                get_instance_agent_command_execution=lambda **kw: SimpleNamespace(
                    data=result(output, state, code)
                ),
            )
            models = SimpleNamespace(**{name: model for name in (
                "InstanceAgentCommandContent", "InstanceAgentCommandSourceViaTextDetails",
                "InstanceAgentCommandOutputViaTextDetails", "CreateInstanceAgentCommandDetails",
                "InstanceAgentCommandTarget"
            )})
            sdk = SimpleNamespace(compute_instance_agent=SimpleNamespace(
                models=models, ComputeInstanceAgentCommandClient=None,
                ComputeInstanceAgentClient=lambda _: client
            ))
            with self.subTest(state=state, code=code), patch.object(
                probe, "verified_run_command_host", return_value=("compartment", "host")
            ), self.assertRaises(InventoryError) as err:
                probe.diagnose(sdk, {}, (A, B))
            self.assertNotIn("secret-output", str(err.exception))

    def test_registered_readers_fixed_inventory_and_redacted_verdict(self):
        expected = tuple(A for _ in probe.REGISTERED_SOURCES)
        prefix = "PORTAL_REGISTERED_READERS_DIGEST "
        digest = probe.registered_digest(expected)
        self.assertEqual(probe.registered_verdict(prefix+digest,expected),
                         "PORTAL_REGISTERED_READERS_CURRENT")
        self.assertEqual(probe.registered_verdict(prefix+probe.registered_digest((B,*expected[1:])),expected),
                         "PORTAL_REGISTERED_READERS_OUTDATED")
        for text in ("",prefix+digest[:-1],prefix+digest+"\nsecret",
                     prefix+digest+" "+A, "PORTAL_REGISTERED_READERS_SHA256 "+" ".join(expected)):
            with self.assertRaises(InventoryError):
                probe.registered_verdict(text,expected)
        for label in ("PORTAL_REGISTERED_READERS_MISSING","PORTAL_REGISTERED_READERS_UNSAFE"):
            self.assertEqual(probe.registered_verdict(label,expected),label)
        for unwanted in ("sudo ","docker ","ssh ","/etc/shadowops","/var/lib/shadowops"):
            self.assertNotIn(unwanted,probe.REGISTERED_OBSERVATION)
        for wanted in ("identity_staging_backup.py","identity_staging_host_catalog.py",
                       "platform-contract.json","shadowops-identity-atlas-backup"):
            self.assertIn(wanted,probe.REGISTERED_OBSERVATION)
        self.assertLessEqual(len(probe.REGISTERED_OBSERVATION.encode("utf-8")),4096)
        import subprocess
        fixture = " ".join(expected)
        shell = subprocess.run(["bash","-c", 'printf "%s" " $1" | sha256sum', "bash", fixture],
                               capture_output=True,text=True,check=True)
        self.assertEqual(shell.stdout.split()[0],digest)
        self.assertLess(len(prefix+digest),128)
        syntax = subprocess.run(["bash","-n"],input=probe.REGISTERED_OBSERVATION,
                                text=True,capture_output=True)
        self.assertEqual(syntax.returncode,0,syntax.stderr)

    def test_registered_sources_require_exact_catalog_inventory(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for i,(source,_,_) in enumerate(probe.REGISTERED_SOURCES):
                p=root/source;p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text("reader-"+str(i))
            expected=tuple(hashlib.sha256(("reader-"+str(i)).encode()).hexdigest()
                           for i in range(len(probe.REGISTERED_SOURCES)))
            self.assertEqual(probe.trusted_registered_digests(root),expected)
            (root/"config/projects/unknown.json").write_text("{}")
            with self.assertRaises(InventoryError):
                probe.trusted_registered_digests(root)

    def test_delayed_agent_poll_can_complete_without_resubmitting(self):
        expected = tuple(A for _ in probe.REGISTERED_SOURCES)
        now = [0]
        submissions = []
        def model(**kw):
            return SimpleNamespace(**kw)
        def execution(**kw):
            return SimpleNamespace(data=result(
                "PORTAL_REGISTERED_READERS_DIGEST " + probe.registered_digest(expected),
                "SUCCEEDED" if now[0] >= 260 else "ACCEPTED"))
        client = SimpleNamespace(
            create_instance_agent_command=lambda **kw: submissions.append(kw) or SimpleNamespace(
                data=SimpleNamespace(id="one-command")),
            get_instance_agent_command_execution=execution)
        models = SimpleNamespace(**{name:model for name in (
            "InstanceAgentCommandContent","InstanceAgentCommandSourceViaTextDetails",
            "InstanceAgentCommandOutputViaTextDetails","CreateInstanceAgentCommandDetails",
            "InstanceAgentCommandTarget")})
        sdk = SimpleNamespace(compute_instance_agent=SimpleNamespace(
            models=models, ComputeInstanceAgentClient=lambda _:client))
        def pause(seconds):
            now[0] += seconds
        with patch.object(probe, "verified_run_command_host", return_value=("compartment","host")):
            self.assertEqual(probe.diagnose_registered(sdk, {}, expected, pause=pause, clock=lambda:now[0]),
                             "PORTAL_REGISTERED_READERS_CURRENT")
            self.assertEqual(len(submissions), 1)
            self.assertEqual(submissions[0]["create_instance_agent_command_details"].execution_time_out_in_seconds, 90)
            now[0] = 0
            client.get_instance_agent_command_execution = lambda **kw: SimpleNamespace(data=result("", "ACCEPTED"))
            with self.assertRaisesRegex(InventoryError, "execution timed out"):
                probe.diagnose_registered(sdk, {}, expected, pause=pause, clock=lambda:now[0])
            self.assertEqual(now[0], probe.OBSERVATION_WAIT_SECONDS)
            self.assertEqual(len(submissions), 2)  # one submission per observation, no retries

    def test_registered_profile_reuses_pinned_nonprivileged_oci_transport(self):
        expected=tuple(A for _ in probe.REGISTERED_SOURCES)
        captured=[]
        def model(**kw): return SimpleNamespace(**kw)
        client=SimpleNamespace(
            create_instance_agent_command=lambda **kw: captured.append(kw) or SimpleNamespace(
                data=SimpleNamespace(id="command-1")),
            get_instance_agent_command_execution=lambda **kw: SimpleNamespace(
                data=result("PORTAL_REGISTERED_READERS_DIGEST "+probe.registered_digest(expected))))
        models=SimpleNamespace(**{name:model for name in (
            "InstanceAgentCommandContent","InstanceAgentCommandSourceViaTextDetails",
            "InstanceAgentCommandOutputViaTextDetails","CreateInstanceAgentCommandDetails",
            "InstanceAgentCommandTarget")})
        sdk=SimpleNamespace(compute_instance_agent=SimpleNamespace(
            models=models,ComputeInstanceAgentClient=lambda _:client))
        with patch.object(probe,"verified_run_command_host",return_value=("compartment","host")):
            self.assertEqual(probe.diagnose_registered(sdk,{},expected),"PORTAL_REGISTERED_READERS_CURRENT")
        details=captured[0]["create_instance_agent_command_details"]
        self.assertEqual(details.target.instance_id,"host")
        self.assertEqual(details.content.source.text,probe.REGISTERED_OBSERVATION)


if __name__ == "__main__":
    unittest.main()
