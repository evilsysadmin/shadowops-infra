"""Pages must pass real browser login and safe-update UI before release receipt."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / ".github/workflows/chronicles-pages-release.yml"


class PublicBrowserWorkflow(unittest.TestCase):
    def test_every_infra_main_push_retries_staging_convergence(self):
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        events = workflow["on"]
        self.assertEqual(events["push"]["branches"], ["main"])
        self.assertNotIn("paths", events["push"])
        self.assertIn("paths", events["pull_request"])
        candidate = next(s["run"] for s in workflow["jobs"]["staging-candidate"]["steps"]
                         if s.get("id") == "check")
        self.assertEqual(candidate, "bash scripts/chronicles_pages_candidate.sh")
        script = (ROOT / "scripts/chronicles_pages_candidate.sh").read_text(encoding="utf-8")
        self.assertIn("chronicles_source_ci.py", script)
        self.assertIn("chronicles_pages_verified_receipt.py", script)
        self.assertIn("publish=false", script)
        self.assertEqual(workflow["jobs"]["release"]["if"],
                         "needs.api-ready.outputs.publish == 'true'")
        self.assertIn("inputs.environment != 'production'",
                      workflow["jobs"]["staging-candidate"]["if"])

    def test_api_ready_skips_obsolete_infra_owner_before_pages_release(self):
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        jobs = workflow['jobs']
        gate = next(s for s in jobs['api-ready']['steps'] if s.get('id') == 'gate')
        self.assertEqual(gate['run'], 'bash scripts/chronicles_pages_api_gate.sh')
        self.assertEqual(gate['env']['ADMITTED_SHA'],
                         "${{ needs.staging-candidate.outputs.source_sha }}")
        script = (ROOT / 'scripts/chronicles_pages_api_gate.sh').read_text(encoding='utf-8')
        self.assertIn('chronicles_api_before_pages.py', script)
        self.assertIn('repos/evilsysadmin/shadowops-infra/commits/main', script)
        self.assertIn('CHRONICLES_PAGES_INFRA_SUPERSEDED_BEFORE_RELEASE', script)
        self.assertIn('CHRONICLES_PAGES_INVALID_INFRA_SHA', script)
        self.assertIn('CHRONICLES_PAGES_SOURCE_SUPERSEDED_AFTER_API', script)
        self.assertIn('CHRONICLES_PAGES_INVALID_SOURCE_SHA', script)
        self.assertLess(script.index('owner_main='), script.index('source_main='))
        self.assertLess(script.index('source_main='), script.index("echo 'publish=true'"))
        self.assertEqual(jobs['release']['if'], "needs.api-ready.outputs.publish == 'true'")
        # The independent owner admission is still required before any Pages mutation.
        self.assertIn('pages_owner_admission.py',
                      next(s['run'] for s in jobs['release']['steps']
                           if s.get('name') == 'Require protected mains and single Pages owner before any mutations'))

    def test_post_api_gate_only_skips_proven_stale_source_or_infra_main(self):
        # Run the *real* workflow Bash with a fake API gate and a GitHub CLI
        # stub. An outage, malformed SHA or failed admission must fail closed.
        flow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        command = next(s['run'] for s in flow['jobs']['api-ready']['steps']
                       if s.get('id') == 'gate')
        self.assertEqual(command, 'bash scripts/chronicles_pages_api_gate.sh')
        owner_sha, admitted = 'a' * 40, 'c' * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh = root / 'gh'
            gh.write_text(
                '#!/bin/sh\n'
                'case "$*" in\n'
                '  *shadowops-infra/commits/main*)\n'
                '    if [ "$FAKE_GH_FAIL" = owner ]; then exit 7; fi\n'
                '    printf "%s\\n" "$FAKE_OWNER_MAIN";;\n'
                '  *chronicles-of-matthias/commits/main*)\n'
                '    if [ "$FAKE_GH_FAIL" = source ]; then exit 7; fi\n'
                '    printf "%s\\n" "$FAKE_SOURCE_MAIN";;\n'
                '  *) exit 80;;\n'
                'esac\n'
            )
            gh.chmod(0o755)
            py = root / 'python3'
            py.write_text('#!/bin/sh\nexit "${FAKE_API_STATUS:-0}"\n')
            py.chmod(0o755)
            scenarios = (
                # owner, source, failure, expected exit, output, log marker
                (owner_sha, admitted, '', 0, 0, 'publish=true', ''),
                ('b' * 40, admitted, '', 0, 0, 'publish=false',
                 'INFRA_SUPERSEDED_BEFORE_RELEASE'),
                (owner_sha, 'd' * 40, '', 0, 0, 'publish=false',
                 'SOURCE_SUPERSEDED_AFTER_API'),
                ('bad-owner', admitted, '', 0, 64, '', 'INVALID_INFRA_SHA'),
                (owner_sha, 'bad-source', '', 0, 64, '', 'INVALID_SOURCE_SHA'),
                (owner_sha, admitted, 'owner', 0, 7, '', ''),
                (owner_sha, admitted, 'source', 0, 7, '', ''),
                (owner_sha, admitted, '', 1, 1, '', 'API gate failed for current SHA'),
                (owner_sha, 'd' * 40, '', 1, 0, 'publish=false', 'SUPERSEDED_BEFORE_RELEASE'),
                # A malformed GitHub reply after a failed API wait is NOT
                # positive evidence of supersession; fail closed.
                (owner_sha, 'bad-source', '', 1, 64, '', 'INVALID_SOURCE_SHA_AFTER_API_FAILURE'),
                (owner_sha, '', '', 1, 64, '', 'INVALID_SOURCE_SHA_AFTER_API_FAILURE'),
                (owner_sha, 'A' * 40, '', 1, 64, '', 'INVALID_SOURCE_SHA_AFTER_API_FAILURE'),
                (owner_sha, admitted, 'source', 1, 7, '', ''),
            )
            for owner, source, failure, api_status, code, publish, marker in scenarios:
                with self.subTest(owner=owner, source=source, failure=failure):
                    output = root / 'output'
                    output.write_text('')
                    env = dict(os.environ,
                               PATH=f"{root}{os.pathsep}{os.environ.get('PATH', '')}",
                               ADMITTED_SHA=admitted, GITHUB_SHA=owner_sha,
                               FAKE_OWNER_MAIN=owner, FAKE_SOURCE_MAIN=source,
                               FAKE_GH_FAIL=failure, FAKE_API_STATUS=str(api_status),
                               GITHUB_OUTPUT=str(output))
                    run = subprocess.run(['bash', str(ROOT / 'scripts/chronicles_pages_api_gate.sh')],
                                         cwd=ROOT, env=env,
                                         capture_output=True, text=True, check=False)
                    self.assertEqual(run.returncode, code, run.stderr)
                    self.assertEqual(output.read_text().strip(), publish)
                    if marker:
                        self.assertIn(marker, run.stdout + run.stderr)

    def test_browsers_are_live_public_and_after_http_smokes(self):
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        jobs = workflow["jobs"]
        steps = jobs["release"]["steps"]
        names = [s.get("name", "") for s in steps]
        browser = "Real public browser smoke (desktop, mobile, login, update deferral)"
        self.assertLess(names.index("Prove the public update manifest serves the exact SHA"),
                        names.index(browser))
        self.assertLess(names.index(browser),
                        names.index("Record the verified Chronicles Pages source generation"))
        action = next(s for s in steps if s.get("name") == browser)
        self.assertIn("smoke/public-staging.mjs", action["run"])
        self.assertIn("smoke/public-staging-journey.mjs", action["run"])
        self.assertIn("smoke/public-staging-combat.mjs", action["run"])
        self.assertLess(action["run"].index("smoke/public-staging.mjs"),
                        action["run"].index("smoke/public-staging-journey.mjs"))
        self.assertIn("chronicles-journey-*.png", PATH.read_text())
        self.assertIn("chronicles-combat-*.png", PATH.read_text())
        self.assertIn('"public_combat_smoke_passed": True', PATH.read_text())
        self.assertIn("bash smoke/ensure-chromium.sh", action["run"])
        self.assertNotIn("playwright install --with-deps", action["run"])
        self.assertEqual(action["env"]["CHRONICLES_SOURCE_SHA"],
                         "${{ steps.source.outputs.sha }}")
        self.assertEqual(action["env"]["CHRONICLES_STAGING_INVITE_CODE"],
                         "${{ secrets.CHRONICLES_STAGING_INVITE_CODE }}")
        self.assertEqual(action["env"]["CHRONICLES_PARALLEL_PUBLIC_COMBAT"], "1")
        self.assertLess(action["run"].index('wait "$journey_pid"'),
                        action["run"].index("node smoke/public-staging-combat.mjs"),
                        "Two independent initial public journeys must settle first")
        self.assertEqual(jobs["release"]["environment"]["name"], "staging")
        screenshot = next(step for step in steps if step.get("name") ==
                          "Preserve public-browser screenshots as deployment evidence")
        self.assertIn("always()", screenshot["if"])
        self.assertIn("steps.entry_freshness.outputs.fresh == 'true'", screenshot["if"])
        self.assertNotIn("environment=production", action["run"])


    def test_public_browser_journeys_overlap_and_combat_is_mandatory(self):
        # Exercise the workflow's actual shell with a fake Node. The first two
        # journeys must overlap; combat runs only after both have completed.
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        steps = workflow["jobs"]["release"]["steps"]
        browser = next(step for step in steps if step.get("name") ==
                       "Real public browser smoke (desktop, mobile, login, update deferral)")
        # Preserve the timing variables while replacing only the real
        # Playwright bootstrap: the fake subprocess must not download Chromium.
        command = browser["run"].replace("bash smoke/ensure-chromium.sh\n",
                                         ": # mocked Chromium bootstrap\n", 1)
        self.assertIn('wait "$public_pid"', command)
        self.assertIn('wait "$journey_pid"', command)
        self.assertIn("node smoke/public-staging-combat.mjs || combat_rc=$?", command)
        self.assertIn("public_rc == 0 && journey_rc == 0 && combat_rc == 0", command)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake = root / "node"
            fake.write_text("""#!/bin/sh
case "$1" in
 *public-staging-journey.mjs) id=journey; peer=public;;
 *public-staging.mjs) id=public; peer=journey;;
 *public-staging-combat.mjs) id=combat; peer=;;
 *) exit 90;;
esac
touch "$BROWSER_TEST_DIR/$id.started"
if [ -n "$peer" ]; then
  i=0
  while [ ! -f "$BROWSER_TEST_DIR/$peer.started" ]; do
    i=$((i + 1))
    [ "$i" -lt 80 ] || exit 91
    sleep 0.02
  done
fi
touch "$BROWSER_TEST_DIR/$id.finished"
if [ "$FAIL_BROWSER" = "$id" ]; then exit 17; fi
exit 0
""")
            fake.chmod(0o755)
            summary = root / "step-summary.md"
            for failing in ("", "public", "journey", "combat"):
                summary.write_text("", encoding="utf-8")
                with self.subTest(failing=failing):
                    for file in root.glob("*.started"):
                        file.unlink()
                    for file in root.glob("*.finished"):
                        file.unlink()
                    env = {**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"],
                           "BROWSER_TEST_DIR": str(root), "FAIL_BROWSER": failing,
                           "GITHUB_STEP_SUMMARY": str(summary)}
                    run = subprocess.run(["bash", "-euo", "pipefail", "-c", command],
                                         cwd=root, env=env, capture_output=True, text=True,
                                         timeout=10)
                    self.assertEqual(run.returncode == 0, not failing, run.stderr)
                    self.assertTrue((root / "public.finished").exists())
                    self.assertTrue((root / "journey.finished").exists())
                    self.assertEqual((root / "combat.finished").exists(),
                                     failing not in ("public", "journey"))
                    self.assertIn("CHRONICLES_PUBLIC_SMOKE_RESULTS", run.stdout)
                    report = summary.read_text(encoding="utf-8")
                    self.assertIn("Chronicles public browser smoke duration", report)
                    self.assertIn("| Chromium bootstrap | Public + journey", report)
                    self.assertNotIn("CHRONICLES_STAGING_INVITE_CODE", report)
                    # Timings must be recorded on success AND failure without
                    # turning a failed required browser journey into a pass.
                    self.assertRegex(run.stdout,
                        r"CHRONICLES_PUBLIC_SMOKE_TIMINGS bootstrap=\d+s pair=\d+s combat=\d+s total=\d+s")
                    if failing in ("public", "journey"):
                        self.assertIn("CHRONICLES_PUBLIC_COMBAT_SKIPPED", run.stdout)
                        self.assertIn("combat=125", run.stdout)
                    elif failing == "combat":
                        self.assertIn("combat=17", run.stdout)
                    else:
                        self.assertIn("combat=0", run.stdout)

    def test_public_browser_duration_report_is_nonblocking_and_safe(self):
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        browser = next(step for step in workflow["jobs"]["release"]["steps"]
                       if step.get("name") ==
                       "Real public browser smoke (desktop, mobile, login, update deferral)")
        command = browser["run"]
        self.assertIn("smoke_started=$SECONDS", command)
        self.assertIn("pair_seconds=$((SECONDS - pair_started))", command)
        self.assertIn("combat_seconds=$((SECONDS - combat_started))", command)
        self.assertIn("total_seconds=$((SECONDS - smoke_started))", command)
        self.assertIn("CHRONICLES_PUBLIC_SMOKE_TIMINGS", command)
        self.assertIn("GITHUB_STEP_SUMMARY:-", command)
        self.assertNotIn("CHRONICLES_STAGING_INVITE_CODE", command)
        self.assertLess(command.index("CHRONICLES_PUBLIC_SMOKE_TIMINGS"),
                        command.index("CHRONICLES_PUBLIC_SMOKE_RESULTS"))
        self.assertLess(command.index("CHRONICLES_PUBLIC_SMOKE_RESULTS"),
                        command.index("(( public_rc == 0 && journey_rc == 0 && combat_rc == 0 ))"))

    def test_same_sha_can_retry_public_smokes_without_redeployment(self):
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        steps = workflow["jobs"]["release"]["steps"]
        named = {step.get("name", ""): step for step in steps}
        def gated(predicate):
            return "steps.entry_freshness.outputs.fresh == 'true' && (" + predicate + ")"
        live = named["Check whether exact SHA is already publicly deployed"]
        self.assertIn("--live-only", live["run"])
        self.assertIn("FORCE_PUBLISH", live["env"])
        self.assertIn("workflow_dispatch", live["env"]["FORCE_PUBLISH"])
        self.assertIn("only_if_new", live["env"]["FORCE_PUBLISH"])
        self.assertLess(steps.index(live),
                        steps.index(named["Build the game against its own API"]))
        build = named["Build the game against its own API"]
        # A smoke-only retry does not re-publish, but it MUST build the
        # expected index.html used to catch stale public JS/CSS.
        self.assertEqual(build["if"], "steps.entry_freshness.outputs.fresh == 'true'")
        self.assertIn("bash ../../scripts/chronicles_frontend_artifacts.sh staging", build["run"])
        artifact_guard = (ROOT / "scripts/chronicles_frontend_artifacts.sh").read_text()
        self.assertIn("dist/index.html", artifact_guard)
        self.assertIn("dist/release.json", artifact_guard)
        self.assertLess(steps.index(build), steps.index(named[
            "Real public browser smoke (desktop, mobile, login, update deferral)"]))
        # Existing public builds can retry the smoke without re-publishing;
        # obsolete source builds exit cleanly but cannot run downstream smokes
        # or accidentally record a trusted staging receipt.
        for name in (
            "Assemble static root",
            "Reject foreign hostname ownership before any mutations",
            "Skip superseded source before Pages mutations",
        ):
            self.assertEqual(named[name]["if"],
                             gated("steps.live.outputs.already_published != 'true'"))
        for name in (
            "Reconcile independent Chronicles Pages project",
            "Publish exact source SHA to the isolated Pages project",
        ):
            self.assertEqual(named[name]["if"],
                             gated("steps.live.outputs.already_published != 'true' && "
                                   "steps.source_pre_publish.outputs.fresh == 'true'"))
        self.assertEqual(
            named["Reconcile the exact domain without overwriting other DNS"]["if"],
            gated("steps.deploy.outputs.published == 'true'"))
        self.assertEqual(named["Skip superseded source before Pages mutations"]["id"],
                         "source_pre_publish")
        self.assertEqual(named["Publish exact source SHA to the isolated Pages project"]["id"],
                         "deploy")
        # HTTPS and real-browser smokes are compulsory only when this run
        # already finds the exact build public or publishes it successfully.
        for name in (
            "Prove the public game build at root",
            "Prove the public update manifest serves the exact SHA",
            "Verify lockfile-pinned Playwright browser harness",
            "Cache exact Chromium browser binaries",
            "Real public browser smoke (desktop, mobile, login, update deferral)",
            "Reject superseded source before writing verified receipt",
        ):
            self.assertEqual(
                named[name]["if"],
                gated("steps.live.outputs.already_published == 'true' || "
                      "steps.deploy.outputs.published == 'true'"))
        self.assertEqual(named["Record the verified Chronicles Pages source generation"]["if"],
                         gated("steps.source_freshness.outputs.fresh == 'true'"))
        self.assertEqual(named["Save verified Pages receipt for idempotent hourly sync"]["if"],
                         gated("steps.source_freshness.outputs.fresh == 'true'"))
        self.assertIn("ALREADY_PUBLISHED",
                      named["Record the verified Chronicles Pages source generation"]["env"])


    def test_superseded_post_smoke_is_neutral_but_never_writes_receipts(self):
        flow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        steps = flow["jobs"]["release"]["steps"]
        named = {step.get("name", ""): step for step in steps}
        gate = named["Reject superseded source before writing verified receipt"]
        self.assertEqual(gate["id"], "source_freshness")
        self.assertLess(steps.index(named[
            "Real public browser smoke (desktop, mobile, login, update deferral)"]),
            steps.index(gate))
        self.assertLess(steps.index(gate), steps.index(named[
            "Record the verified Chronicles Pages source generation"]))
        self.assertEqual(gate["run"],
                         "bash scripts/chronicles_pages_source_freshness.sh after-smoke")
        helper = (ROOT / "scripts/chronicles_pages_source_freshness.sh").read_text()
        self.assertIn("CHRONICLES_PAGES_SUPERSEDED_AFTER_SMOKE", helper)
        self.assertIn("fresh=false", helper)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh = root / "gh"
            gh.write_text("""#!/bin/sh
[ "$FAKE_GH_FAIL" != "true" ] || exit 7
printf '%s\\n' "$FAKE_SOURCE_MAIN"
""")
            gh.chmod(0o755)
            main = "a" * 40
            newer = "b" * 40
            for admitted, current, fails, expected_rc, expected_output in (
                (main, main, False, 0, "fresh=true"),
                (main, newer, False, 0, "fresh=false"),
                (main, "not-a-sha", False, 65, ""),
                (main, main, True, 7, ""),
                ("not-a-sha", main, False, 64, ""),
            ):
                with self.subTest(admitted=admitted, current=current, fails=fails):
                    out = root / "github_output"
                    summary = root / "github_summary"
                    out.write_text("")
                    summary.write_text("")
                    env = {**os.environ,
                           "PATH": str(root) + os.pathsep + os.environ["PATH"],
                           "GITHUB_OUTPUT": str(out),
                           "GITHUB_STEP_SUMMARY": str(summary),
                           "ADMITTED_SHA": admitted,
                           "FAKE_SOURCE_MAIN": current,
                           "FAKE_GH_FAIL": "true" if fails else "false"}
                    result = subprocess.run(["bash", "-euo", "pipefail", "-c", gate["run"]],
                                            cwd=ROOT, env=env, capture_output=True,
                                            text=True, timeout=10)
                    self.assertEqual(result.returncode, expected_rc, result.stderr)
                    self.assertEqual(out.read_text().strip(), expected_output)
                    if expected_output == "fresh=false":
                        self.assertIn("superseded", summary.read_text())
                        self.assertNotIn("verified", out.read_text())


    def test_playwright_version_step_runs_in_real_bash_and_exports_version(self):
        # Exercise the real shell with pinned and mismatched dependencies.
        flow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        harness = next(step for step in flow["jobs"]["release"]["steps"]
                       if step.get("name") == "Verify lockfile-pinned Playwright browser harness")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake = root / "node"
            fake.write_text("#!/bin/sh\ncase \"$*\" in\n  *devDependencies.playwright*) echo \"${DECLARED_VERSION}\" ;;\n  *) echo 1.64.1 ;;\nesac\n")
            fake.chmod(0o755)
            output_file = root / "github_output"
            base_env = {**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"],
                        "GITHUB_OUTPUT": str(output_file)}
            for declared, valid in (("1.64.1", True), ("1.64.0", False)):
                with self.subTest(declared=declared):
                    output_file.write_text("")
                    result = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", harness["run"]],
                        cwd=root, env={**base_env, "DECLARED_VERSION": declared},
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode == 0, valid, result.stderr)
                    self.assertEqual(output_file.read_text().splitlines(),
                                     ["version=1.64.1"] if valid else [])

    def test_pr_contract_checks_never_occupy_the_staging_publish_lock(self):
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        group = workflow["concurrency"]["group"]
        self.assertIn("github.event_name == 'pull_request'", group)
        self.assertIn("shadowops-chronicles-pages-pr-{0}", group)
        self.assertIn("github.event.pull_request.number", group)
        self.assertIn("shadowops-cloudflare-chronicles-pages-{0}", group)
        self.assertIn("inputs.environment || 'staging'", group)
        self.assertEqual(workflow["concurrency"]["cancel-in-progress"],
                         "${{ github.event_name == 'pull_request' }}")
        # PRs only test contracts; all Cloudflare mutation jobs stay gated
        # away from pull_request events.
        jobs = workflow["jobs"]
        self.assertNotIn("schedule", workflow["on"])
        self.assertNotIn("github.event_name == 'schedule'",
                         jobs["staging-candidate"]["if"])
        self.assertIn("github.event_name == 'push'",
                      jobs["staging-candidate"]["if"])
        self.assertIn("workflow_dispatch", jobs["production"]["if"])


    def test_staging_uses_lockfile_keyed_npm_cache_without_skipping_ci(self):
        workflow = yaml.load(PATH.read_text(), Loader=yaml.BaseLoader)
        steps = workflow["jobs"]["release"]["steps"]
        setup = next(step for step in steps
                     if step.get("name") == "Prepare pinned Node.js for the Chronicles frontend")
        self.assertEqual(setup["with"]["cache"], "npm")
        self.assertEqual(setup["with"]["cache-dependency-path"],
                         "chronicles-source/frontend/package-lock.json")
        build = next(step for step in steps
                     if step.get("name") == "Build the game against its own API")
        self.assertIn("npm ci --ignore-scripts", build["run"])
        self.assertEqual(build["if"], "steps.entry_freshness.outputs.fresh == 'true'")
        browser = next(step for step in steps
                       if step.get("name") == "Real public browser smoke (desktop, mobile, login, update deferral)")
        harness = next(step for step in steps
                       if step.get("name") == "Verify lockfile-pinned Playwright browser harness")
        cache = next(step for step in steps
                     if step.get("name") == "Cache exact Chromium browser binaries")
        self.assertLess(steps.index(harness), steps.index(cache))
        self.assertLess(steps.index(cache), steps.index(browser))
        self.assertEqual(harness["id"], "playwright")
        self.assertNotIn("npm install", harness["run"])
        self.assertIn("devDependencies.playwright", harness["run"])
        self.assertIn("node_modules/playwright/package.json", harness["run"])
        self.assertEqual(cache["uses"], "actions/cache@v4")
        self.assertEqual(cache["with"]["path"], "~/.cache/ms-playwright")
        self.assertIn("steps.playwright.outputs.version", cache["with"]["key"])
        self.assertIn("runner.os", cache["with"]["key"])
        self.assertIn("runner.arch", cache["with"]["key"])
        self.assertNotIn("npm install --no-save", browser["run"])
        self.assertIn("bash smoke/ensure-chromium.sh", browser["run"])
        self.assertNotIn("install --with-deps", browser["run"])
        production = workflow["jobs"]["production"]["steps"]
        prod_setup = next(step for step in production
                          if step.get("name") == "Prepare pinned Node.js for the Chronicles frontend")
        self.assertNotIn("cache", prod_setup["with"])


if __name__ == "__main__":
    unittest.main()
