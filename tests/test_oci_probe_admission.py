"""Trusted-main-only, bounded manual host probe after accredited first run.
PRs must not execute OCI Run Command, even when the workflow changes.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from oci_host_probe import HOST_COMMAND

class LiveProbeAdmission(unittest.TestCase):
    def test_trusted_main_only_and_bounded(self):
        body = (ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        self.assertIn("if: github.event_name == 'workflow_dispatch'", body)
        self.assertIn("github.ref == 'refs/heads/main'", body)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", body)
        self.assertIn("needs: contracts", body)
        self.assertIn("paths:", body)
        self.assertIn("cancel-in-progress: false", body)
        self.assertIn("timeout-minutes: 12", body)
        self.assertIn("python scripts/oci_host_probe.py run", body)
        self.assertIn("permissions:\n  contents: read", body)
        self.assertNotIn("pull_request_target", body)
        self.assertNotIn("|| github.event_name == 'push'", body)

    def test_staging_runtime_pilot_is_owner_admitted_before_and_after(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Run the pinned disposable non-root runtime rehearsal on A1",1)[1]
        self.assertIn("if: inputs.probe == 'staging-runtime-pilot'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py runtime-pilot-admission"),2)
        before,command,after=step.index("scripts/staging_dispatch.py runtime-pilot-admission"),step.index("scripts/oci_host_probe.py runtime-pilot"),step.rindex("scripts/staging_dispatch.py runtime-pilot-admission")
        self.assertLess(before,command);self.assertLess(command,after)
        self.assertIn("SHADOWOPS_A1_STAGING_RUNTIME_PILOT_RECEIPT",step)
        dispatcher=(ROOT / ".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    def test_dedicated_entry_is_owner_admitted_before_and_after(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Run exact signed fixture pair through dedicated nonroot entry",1)[1]
        self.assertIn("if: inputs.probe == 'staging-runtime-dedicated'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py runtime-dedicated-admission"),2)
        self.assertLess(step.index("runtime-dedicated-admission"),step.index("scripts/oci_host_probe.py runtime-dedicated"))
        self.assertLess(step.index("scripts/oci_host_probe.py runtime-dedicated"),step.rindex("runtime-dedicated-admission"))
        self.assertIn("SHADOWOPS_A1_STAGING_DEDICATED_RECEIPT",step)
        self.assertIn('[[ "$status" == 0 ]] || exit 1',step)
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",(ROOT / ".github/workflows/staging-dispatcher.yml").read_text())

    def test_rootless_is_owner_admitted_and_checks_after_even_block(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Run exact signed rootless fixture pair in a bounded temporary user unit",1)[1]
        self.assertIn("if: inputs.probe == 'staging-runtime-rootless'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py runtime-rootless-admission"),2)
        before,command,after=step.index("runtime-rootless-admission"),step.index("scripts/oci_host_probe.py runtime-rootless"),step.rindex("runtime-rootless-admission")
        self.assertLess(before,command);self.assertLess(command,after)
        self.assertIn("|| status=$?",step)
        self.assertIn("SHADOWOPS_A1_STAGING_ROOTLESS_RECEIPT",step)
        self.assertNotIn("sudo",step)
        dispatcher=(ROOT / ".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    def test_staging_runtime_observation_is_bounded_owner_admitted_and_redacted(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Observe the fixed staging Tactics API locally without host mutation",1)[1]
        self.assertIn("if: inputs.probe == 'staging-runtime-observe'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py runtime-observe-admission"),2)
        before, command, after = step.index("scripts/staging_dispatch.py runtime-observe-admission"),step.index("scripts/oci_host_probe.py runtime-observe"),step.rindex("scripts/staging_dispatch.py runtime-observe-admission")
        self.assertLess(before,command);self.assertLess(command,after)
        self.assertIn("SHADOWOPS_A1_STAGING_RUNTIME_RECEIPT",step)
        self.assertIn("SHADOWOPS_A1_ROOTLESS_METADATA",step)
        self.assertIn('"$observation" "$capability"',step)
        self.assertIn('"$observation" | python3 -B scripts/a1_runtime_shadow.py',step)
        self.assertNotIn("sudo",step)
        self.assertIn("issues: read",body)
        dispatcher=(ROOT / ".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    def test_runtime_control_requires_owner_admission_before_and_after(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Observe registered predecessor through explicitly installed read-only control",1)[1]
        self.assertIn("if: inputs.probe == 'staging-runtime-control'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py runtime-control-admission"),2)
        self.assertLess(step.index("scripts/staging_dispatch.py runtime-control-admission"),
                        step.index("scripts/oci_host_probe.py runtime-control"))
        self.assertLess(step.index("scripts/oci_host_probe.py runtime-control"),
                        step.rindex("scripts/staging_dispatch.py runtime-control-admission"))
        self.assertIn("SHADOWOPS_RUNTIME_CONTROL_RECEIPT",step)
        self.assertIn("mutation_authorized=false",step)
        self.assertNotIn("install-a1-runtime-control",step)
        dispatcher=(ROOT / ".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    def test_chronicles_wrapper_probe_requires_manual_protected_main_and_fresh_sha(self):
        body = (ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        self.assertIn("options: [host, chronicles-wrapper, production-capacity, production-candidate, production-load, staging-runtime-observe, staging-runtime-pilot, staging-runtime-rootless, staging-runtime-dedicated, staging-runtime-control, staging-component-status, staging-fleet-census, staging-backup-inventory, staging-backup-access, staging-shared-gate-pilot, staging-runtime-control-v2]", body)
        self.assertIn("default: host", body)
        self.assertIn("if: inputs.probe == 'host'", body)
        self.assertIn("if: inputs.probe == 'chronicles-wrapper'", body)
        self.assertIn("CHRONICLES_WRAPPER_PROBE_SUPERSEDED_MAIN", body)
        self.assertIn('current="$(gh api repos/evilsysadmin/shadowops-infra/commits/main --jq .sha)"', body)
        self.assertIn('"$current" == "$GITHUB_SHA"', body)
        self.assertLess(body.index('Reject a superseded Infra main'),
                        body.index('Compare the installed Chronicles API wrapper'))
        self.assertIn("python scripts/oci_host_probe.py wrapper", body)
        self.assertIn("host/chronicles-api-deploy.py", body)
        self.assertNotIn("sudo --non-interactive", body)
        self.assertNotIn("pull_request_target", body)

    def test_backup_access_only_fixed_read_only_workflow_entry(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Verify the exact empty backup custody using the A1 instance principal (read-only)",1)[1]
        step=step.split("- name: Observe fixed public A1 component receipt",1)[0]
        self.assertIn("if: inputs.probe == 'staging-backup-access'",step)
        self.assertIn("run: python3 -B scripts/a1_registered_custody_host_probe.py",step)
        self.assertNotIn("sudo ",step)
        self.assertNotIn("inputs.command",step)

    def test_component_status_requires_fixed_owner_admission_before_and_after(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Observe fixed public A1 component receipt unprivileged",1)[1]
        self.assertIn("if: inputs.probe == 'staging-component-status'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py component-status-admission"),2)
        self.assertLess(step.index("component-status-admission"),step.index("scripts/oci_host_probe.py component-status"))
        self.assertLess(step.index("scripts/oci_host_probe.py component-status"),step.rindex("component-status-admission"))
        self.assertIn("mutation_authorized=false",step)
        self.assertNotIn("sudo",step)
        dispatcher=(ROOT / ".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    def test_runtime_control_v2_requires_owner_exact_main_and_read_only(self):
        body=(ROOT/".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Observe both staging runtimes through common V2 read-only control",1)[1].split("- name:",1)[0]
        self.assertIn("if: inputs.probe == 'staging-runtime-control-v2'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py runtime-control-v2-admission"),2)
        self.assertLess(step.index("runtime-control-v2-admission"),step.index("scripts/oci_host_probe.py runtime-control-v2"))
        self.assertLess(step.index("scripts/oci_host_probe.py runtime-control-v2"),step.rindex("runtime-control-v2-admission"))
        self.assertIn("mutation_authorized=false",step)
        self.assertNotIn("install-a1-runtime-control",step)
        dispatcher=(ROOT/".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    def test_fleet_census_requires_fixed_owner_admission_before_and_after(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Observe fixed staging fleet metadata without host writes",1)[1].split("- name:",1)[0]
        self.assertIn("if: inputs.probe == 'staging-fleet-census'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py fleet-census-admission"),2)
        self.assertLess(step.index("fleet-census-admission"),step.index("scripts/oci_host_probe.py fleet-census"))
        self.assertLess(step.index("scripts/oci_host_probe.py fleet-census"),step.rindex("fleet-census-admission"))
        self.assertIn("mutation_authorized=false",step)
        self.assertNotIn("sudo",step)
        dispatcher=(ROOT / ".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    def test_shared_gate_pilot_requires_fixed_owner_admission_before_and_after(self):
        body=(ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        step=body.split("- name: Rehearse shared staging gate in a private bounded fixture on actual A1",1)[1].split("- name:",1)[0]
        self.assertIn("if: inputs.probe == 'staging-shared-gate-pilot'",step)
        self.assertEqual(step.count("scripts/staging_dispatch.py shared-gate-pilot-admission"),2)
        self.assertLess(step.index("shared-gate-pilot-admission"),step.index("scripts/oci_host_probe.py shared-gate-pilot"))
        self.assertLess(step.index("scripts/oci_host_probe.py shared-gate-pilot"),step.rindex("shared-gate-pilot-admission"))
        self.assertIn("mutation_authorized=false",step)
        self.assertNotIn("sudo",step)
        dispatcher=(ROOT / ".github/workflows/staging-dispatcher.yml").read_text()
        self.assertIn("startsWith(github.event.comment.body, '/shadowops staging ')",dispatcher)

    @staticmethod
    def workflow_shell_step(name: str) -> str:
        text = (ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        marker = "      - name: " + name + "\n"
        start = text.index(marker) + len(marker)
        start = text.index("        run: |\n", start) + len("        run: |\n")
        end = text.find("      - name:", start)
        return textwrap.dedent(text[start:] if end < 0 else text[start:end])

    def test_wrapper_report_rejects_unknown_stdout_and_preserves_probe_exit(self):
        workflow = (ROOT / ".github/workflows/oci-host-probe.yml").read_text()
        self.assertIn("Recheck protected main after Chronicles wrapper observation", workflow)
        self.assertIn("if: inputs.probe == 'chronicles-wrapper' && success()", workflow)
        self.assertLess(workflow.index("Compare the installed Chronicles API wrapper"),
                        workflow.index("Recheck protected main after Chronicles wrapper"))
        shell = self.workflow_shell_step(
            "Compare the installed Chronicles API wrapper with protected source")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fake_python = root / "python"
            fake_python.write_text("#!/bin/sh\n"
                                   "printf '%s' \"$PROBE_OUTPUT\"\n"
                                   "exit \"$PROBE_EXIT\"\n")
            fake_python.chmod(0o755)
            summary = root / "summary"
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       GITHUB_SHA="a" * 40, GITHUB_STEP_SUMMARY=str(summary))
            for value, exitcode, ok, summary_expected in (
                ("CHRONICLES_API_WRAPPER_CURRENT", 0, True, True),
                ("CHRONICLES_API_WRAPPER_CURRENT", 1, False, True),
                ("CHRONICLES_API_WRAPPER_OUTDATED", 1, False, True),
                ("CHRONICLES_API_WRAPPER_MISSING", 1, False, True),
                ("CHRONICLES_API_WRAPPER_UNSAFE", 1, False, True),
                ("CHRONICLES_API_WRAPPER_OUTDATED", 0, False, True),
                ("CHRONICLES_API_WRAPPER_CURRENT\nSECRET=hidden", 0, False, False),
                ("CHRONICLES_API_WRAPPER_CURRENT extra", 0, False, False),
                ("", 0, False, False),
            ):
                with self.subTest(status=value[:35], exit=exitcode):
                    summary.unlink(missing_ok=True)
                    result = subprocess.run(["bash", "-c", shell], env=dict(
                        env, PROBE_OUTPUT=value, PROBE_EXIT=str(exitcode)),
                        text=True, capture_output=True)
                    self.assertEqual(result.returncode == 0, ok, result.stderr)
                    self.assertEqual(summary.exists(), summary_expected)
                    self.assertNotIn("SECRET=hidden", result.stdout + result.stderr)
                    if summary.exists():
                        report = summary.read_text()
                        self.assertIn(value, report)
                        self.assertIn("Host mutations: none", report)
                        self.assertIn("a" * 40, report)
                        self.assertNotIn("SECRET=hidden", report)

    def test_wrapper_late_main_check_fails_on_supersession_or_bad_response(self):
        script = self.workflow_shell_step(
            "Recheck protected main after Chronicles wrapper observation")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            gh = root / "gh"
            gh.write_text("#!/bin/sh\nprintf '%s\n' \"$MOCK_MAIN\"\n")
            gh.chmod(0o755)
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
                       GITHUB_SHA="a" * 40, GITHUB_STEP_SUMMARY=str(root / "summary"))
            for main, ok in (("a" * 40, True), ("b" * 40, False),
                             ("bad", False), ("", False)):
                with self.subTest(main=main[:10]):
                    result = subprocess.run(["bash", "-c", script],
                                            env=dict(env, MOCK_MAIN=main),
                                            text=True, capture_output=True)
                    self.assertEqual(result.returncode == 0, ok, result.stderr)
                    if not ok:
                        self.assertIn("CHRONICLES_WRAPPER_PROBE_SUPERSEDED_MAIN_AFTER_OBSERVATION",
                                      result.stderr)
                        self.assertIn("Verification invalidated",
                                      (root / "summary").read_text())

    def test_capacity_exact_sha_guards_before_and_after_one_fixed_probe(self):
        self.assert_fixed_planning_probe("Observe existing A1 production capacity without privileged access",
                                         "scripts/oci_host_probe.py capacity")

    def test_production_candidate_exact_sha_guards(self):
        self.assert_fixed_planning_probe("Observe dedicated production A1 placement without allocating compute",
                                         "scripts/oci_production_host_candidate.py")

    def test_production_load_exact_sha_guards(self):
        self.assert_fixed_planning_probe("Observe existing A1 historical load without host access",
                                         "scripts/oci_production_host_load.py")

    def assert_fixed_planning_probe(self, name, command):
        script=self.workflow_shell_step(name)
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); log=root/"calls"
            gh=root/"gh";gh.write_text("#!/bin/sh\nprintf '%s\n' \"$MOCK_MAIN\"\n");gh.chmod(0o755)
            py=root/"python";py.write_text("#!/bin/sh\nprintf '%s\n' \"$*\" >> \"$CALL_LOG\"\n");py.chmod(0o755)
            env=dict(os.environ,PATH=str(root)+os.pathsep+os.environ["PATH"],CALL_LOG=str(log),
                     GITHUB_RUN_ATTEMPT="1",REQUEST_ID="123",INFRA_SHA="a"*40,GITHUB_SHA="a"*40,MOCK_MAIN="a"*40)
            result=subprocess.run(["bash","-c",script],env=env,text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(log.read_text().splitlines(),[command])
            self.assertIn("request_id=123 infra_sha="+("a"*40),result.stdout)
            log.unlink()
            for mutation in ({"MOCK_MAIN":"b"*40},{"REQUEST_ID":"123;id"},{"INFRA_SHA":"b"*40},{"GITHUB_RUN_ATTEMPT":"2"}):
                result=subprocess.run(["bash","-c",script],env=env|mutation,text=True,capture_output=True)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse(log.exists())

    def test_fixed_host_command_remains_nonprivileged(self):
        for forbidden in ("sudo", "docker compose up", "docker compose down",
                          "systemctl restart", "terraform", "ssh ", "git fetch",
                          "OCI_PRIVATE_KEY", "JWT_SECRET"):
            self.assertNotIn(forbidden, HOST_COMMAND)
        self.assertIn("http://127.0.0.1:4000/api/ready", HOST_COMMAND)

if __name__ == "__main__":
    unittest.main()
