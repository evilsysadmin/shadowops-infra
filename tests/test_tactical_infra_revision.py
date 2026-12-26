import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_infra_revision as revision
A, B, C = "a"*40, "b"*40, "c"*40

def evidence(files, **changes):
    return {"status":"ahead","ahead_by":1,"behind_by":0,
            "base_commit":{"sha":A},"merge_base_commit":{"sha":A},
            "files":files,**changes}

def doc(path="docs/project-onboarding.md", **changes):
    return {"filename":path,"status":"modified",**changes}

class Reader:
    def __init__(self, heads, changes=None):
        self.heads=iter(heads)
        self.changes=changes
        self.calls=[]
    def __call__(self,path):
        self.calls.append(path)
        if path.endswith("/commits/main"):
            return {"sha":next(self.heads)}
        if path.endswith("/compare/"+A+"..."+B+"?per_page=1"):
            return self.changes
        raise AssertionError(path)

class InfraRevisionTests(unittest.TestCase):
    def test_exact_head_requires_no_compare(self):
        reader=Reader([A])
        self.assertEqual(revision.fence(reader,A),"exact")
        self.assertEqual(len(reader.calls),1)

    def test_docs_only_advancement(self):
        reader=Reader([B,B],evidence([doc()]))
        self.assertEqual(revision.fence(reader,A),"docs-only")

    def test_pawn_worker_only_refresh_does_not_invalidate_tactical_checkout(self):
        # Exact changed-file inventory from Infra #1070, which aborted an
        # otherwise admitted Tactical release before any write.
        files = [
            ".github/workflows/pawn-action-private-release.yml",
            "scripts/pawn_action_first_cutover.py",
            "tests/pawn_action_browser_auth.test.mjs",
            "tests/pawn_action_private_delivery.test.mjs",
            "tests/test_pawn_action_first_cutover.py",
            "workers/pawn-action-staging/browser-auth.mjs",
            "workers/pawn-action-staging/private-delivery.mjs",
        ]
        rows = [doc(path) for path in files]
        self.assertEqual(revision.fence(Reader([B,B],evidence(rows)), A),
                         "project-isolated")
        self.assertFalse(revision.docs_only(evidence(rows), A, B))
        self.assertEqual(revision.fence(Reader([B,B],evidence([doc(),*rows])), A),
                         "project-isolated")
        with self.assertRaisesRegex(revision.RevisionBlocked,"advanced during"):
            revision.fence(Reader([B,C],evidence(rows)), A)

    def test_isolated_changes_cannot_hide_shared_or_unknown_changes(self):
        isolated = doc("workers/pawn-action-staging/private-delivery.mjs")
        for other in (
            doc("scripts/project_pages_publish.py"),
            doc("scripts/project_release_admission.py"),
            doc("scripts/identity_staging_provision.py"),
            doc("edge/protected-web-identity-gate.template.mjs"),
            doc("config/projects/pawn-action.json"),
            doc("scripts/tactical_infra_revision.py"),
            doc("scripts/pawn_action_new.py"),
            doc("workers/pawn-action-staging/new.mjs"),
            doc("workers/pawn-action-staging/browser-auth.mjs",status="added"),
            doc("workers/pawn-action-staging/browser-auth.mjs",status="removed"),
            doc("workers/pawn-action-staging/browser-auth.mjs",status="renamed",
                previous_filename="edge/tactical-identity-gate.mjs"),
            doc("docs/tactical-staging.md",status="renamed",
                previous_filename="workers/pawn-action-staging/browser-auth.mjs"),
            isolated,
        ):
            with self.subTest(other=other), self.assertRaises(revision.RevisionBlocked):
                revision.fence(Reader([B,B],evidence([isolated,other])),A)

    def test_registered_holding_maintenance_does_not_stop_tactical(self):
        # Infra #1210 advanced during a Tactical deployment and changed only
        # the registered-domain holding operator and its workflow and tests.
        rows = [doc(path) for path in (
            '.github/workflows/project-onboarding.yml',
            'scripts/project_registered_holding.py',
            'tests/test_project_registered_holding.py',
        )]
        self.assertEqual(revision.fence(Reader([B,B], evidence(rows)), A), 'project-isolated')
        for unsafe in (doc('scripts/project_onboarding.py'),
                       doc('scripts/project_registered_holding.py', status='added'),
                       doc('scripts/project_registered_holding.py', status='renamed', previous_filename='scripts/tactical_staging_publish.py')):
            with self.subTest(unsafe=unsafe), self.assertRaises(revision.RevisionBlocked):
                revision.fence(Reader([B,B], evidence([rows[0],unsafe])), A)

    def test_runtime_changes_and_renames_block(self):
        for row in (doc("scripts/project_onboarding.py"),
                    doc(".github/workflows/tactical-staging.yml"),
                    doc("config/projects/tactical-shadowops.json"),
                    doc("tests/test_tactical.py"),
                    doc("docs/tool.py"),
                    doc(status="renamed",previous_filename="scripts/old.py")):
            with self.subTest(row=row), self.assertRaises(revision.RevisionBlocked):
                revision.fence(Reader([B,B],evidence([doc(),row])),A)

    def test_incomplete_or_divergent_comparison_blocks(self):
        for comparison in (None,evidence([]),evidence([doc()]*300),
                evidence([doc()],status="diverged",behind_by=1),
                evidence([doc()],merge_base_commit={"sha":C}),
                evidence([doc()],ahead_by=True)):
            with self.subTest(comparison=str(comparison)[:100]), self.assertRaises(revision.RevisionBlocked):
                revision.fence(Reader([B,B],comparison),A)

    def test_head_advances_during_comparison_blocks(self):
        with self.assertRaisesRegex(revision.RevisionBlocked,"advanced during"):
            revision.fence(Reader([B,C],evidence([doc()])),A)

    def test_only_confirmed_stable_advancement_identifies_fresh_run(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from unittest.mock import patch
        change = doc("scripts/project_pages_publish.py")
        for heads, comparison, recoverable in (
            ([B, B], evidence([change]), True),
            ([B, C], evidence([change]), False),
            ([B], evidence([change], status="diverged", behind_by=1), False),
            ([B], None, False),
        ):
            with self.subTest(heads=heads, recoverable=recoverable):
                err = StringIO()
                with patch.dict(revision.os.environ, {"GITHUB_SHA": A}), \
                        patch.object(revision, "read_api", Reader(heads, comparison)), \
                        redirect_stderr(err):
                    self.assertEqual(revision.main(), 1)
                self.assertIn("TACTICAL_INFRA_REVISION_BLOCKED", err.getvalue())
                hint = f"TACTICAL_INFRA_FRESH_RUN_REQUIRED reviewed={A} observed_main={B}"
                self.assertEqual(hint in err.getvalue(), recoverable)

    def test_recovery_output_is_opt_in_for_the_pre_write_fence(self):
        import tempfile
        from contextlib import redirect_stderr
        from io import StringIO
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for flag, heads, changes, expected in (
                ("", [B, B], evidence([doc("scripts/project_pages_publish.py")]), ""),
                ("1", [B, C], evidence([doc("scripts/project_pages_publish.py")]), ""),
                ("1", [B, B], evidence([doc("scripts/project_pages_publish.py")]), f"fresh_infra_sha={B}\n"),
            ):
                output.write_text("")
                env = {"GITHUB_SHA": A, "GITHUB_OUTPUT": str(output), "TACTICAL_RECOVERY_OUTPUT": flag}
                with patch.dict(revision.os.environ, env), patch.object(revision, "read_api", Reader(heads, changes)), redirect_stderr(StringIO()):
                    self.assertEqual(revision.main(), 1)
                self.assertEqual(output.read_text(), expected)

    def test_recovery_dispatch_is_exact_and_never_retried(self):
        import os
        import subprocess
        import tempfile
        import textwrap
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/tactical-staging.yml").read_text()
        job = workflow.split("\n  recover-infra-revision:", 1)[1]
        for guard in ("needs.publish.result == 'failure'", "github.run_attempt == 1",
                      "inputs.request_id == ''", "inputs.recovery_from == ''",
                      "inputs.recovery_infra_sha == ''", "inputs.recovery_source_sha == ''", "inputs.mode == 'release'"):
            self.assertIn(guard, job)
        self.assertIn('[[ "$GITHUB_SHA" == "$RECOVERY_INFRA_SHA" ]]', workflow)
        self.assertIn('"$sha" == "$RECOVERY_SOURCE_SHA"', workflow)
        shell = textwrap.dedent(job.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gh = root / "gh"
            gh.write_text("""#!/bin/bash
if [[ "$*" == 'api repos/evilsysadmin/shadowops-infra/commits/main --jq .sha' ]]; then
    printf '%s\\n' "$CURRENT"
elif [[ "$*" == "workflow run tactical-staging.yml --repo evilsysadmin/shadowops-infra --ref main -f mode=release -f recovery_from=123 -f recovery_infra_sha=$FRESH_SHA -f recovery_source_sha=$SOURCE_SHA" ]]; then
    echo sent >> "$CALLS"
    exit "$DISPATCH_RESULT"
elif [[ "$*" == "workflow run tactical-staging.yml --repo evilsysadmin/shadowops-infra --ref main -f mode=release -f recovery_from=123 -f recovery_infra_sha=$FRESH_SHA -f recovery_source_sha=$SOURCE_SHA -f source_sha=$SOURCE_SHA" ]]; then
    echo sent >> "$CALLS"
    exit "$DISPATCH_RESULT"
else
    exit 97
fi
""")
            gh.chmod(0o755)
            for fresh, current, source, queued, dispatch, rc, sent in (
                (B, B, C, "", "0", 0, "sent\n"),
                (B, B, C, C, "0", 0, "sent\n"),
                (B, B, C, A, "0", 1, ""),
                (B, C, C, "", "0", 0, ""),
                (A, A, C, "", "0", 1, ""),
                ("bad", B, C, "", "0", 1, ""),
                (B, B, "bad", "", "0", 1, ""),
                (B, B, C, "", "1", 1, "sent\n"),
            ):
                with self.subTest(fresh=fresh, current=current, source=source, dispatch=dispatch):
                    calls = root / "calls"
                    calls.write_text("")
                    env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"],
                               GITHUB_SHA=A, GITHUB_RUN_ID="123", FRESH_SHA=fresh,
                               CURRENT=current, CALLS=str(calls), DISPATCH_RESULT=dispatch,
                               SOURCE_SHA=source, QUEUED_SOURCE_SHA=queued)
                    result = subprocess.run(["bash", "-c", shell], env=env, text=True,
                                            capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, rc, result.stderr)
                    self.assertEqual(calls.read_text(), sent)

    def test_both_workflow_fences_remain(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml").read_text()
        self.assertEqual(workflow.count("python3 scripts/tactical_infra_revision.py"),2)
        self.assertLess(workflow.index("python3 scripts/tactical_infra_revision.py"),
                        workflow.index("tactical_pages_provision.py project"))
        self.assertLess(workflow.rindex("python3 scripts/tactical_infra_revision.py"),
                        workflow.index("project_pages_publish.py tactical-staging"))

    def test_delivery_requests_are_queued_separately_from_pr_and_verify(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml").read_text()
        concurrency=workflow.split("\nconcurrency:\n",1)[1].split("\njobs:\n",1)[0]
        for token in ("tactical-staging-delivery", "tactical-staging-verify",
                      "format('tactical-staging-pr-{0}', github.run_id)",
                      "cancel-in-progress: false", "queue: max"):
            self.assertIn(token, concurrency)

    def test_recovery_source_resolution_refuses_a_different_game_revision(self):
        import os
        import subprocess
        import tempfile
        import textwrap
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/tactical-staging.yml").read_text()
        step = workflow.split("name: Resolve current private Tactical main (read-only)", 1)[1]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1].split("\n      - ", 1)[0])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gh = root / "gh"
            gh.write_text('#!/bin/bash\nif [[ "$2" == *"/compare/"* ]]; then printf "%s\\n" "$ANCESTOR"; else printf "%s\\n" "$CURRENT"; fi\n')
            gh.chmod(0o755)
            output = root / "output"
            for expected, queued, ancestor, rc, target in ((A, '', 'true', 0, A), (B, '', 'true', 1, ''), ('', '', 'true', 0, A), (B, B, 'true', 0, B), (A, B, 'true', 1, ''), ('', B, 'true', 0, B), ('', B, 'false', 1, '')):
                with self.subTest(expected=expected, queued=queued, ancestor=ancestor):
                    output.write_text('')
                    env = dict(os.environ, PATH=directory + os.pathsep + os.environ['PATH'],
                               GH_TOKEN='test-token', CURRENT=A, RECOVERY_SOURCE_SHA=expected,
                               GITHUB_OUTPUT=str(output), QUEUED_SOURCE_SHA=queued, ANCESTOR=ancestor)
                    result = subprocess.run(['bash', '-c', script], env=env, text=True,
                                            capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, rc, result.stderr)
                    self.assertEqual(output.read_text(), 'sha='+target+'\n' if rc == 0 else '')

    def test_exact_source_input_is_valid_only_for_release_mode(self):
        import os
        import subprocess
        import textwrap
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/tactical-staging.yml').read_text()
        step = workflow.split('name: Validate optional operator correlation ID', 1)[1]
        script = textwrap.dedent(step.split('        run: |\n', 1)[1].split('\n      - ', 1)[0])
        for mode, queued, rc in (('release', A, 0), ('release', 'bad', 1),
                                 ('verify', A, 1), ('publish', A, 1), ('', '', 0)):
            with self.subTest(mode=mode, queued=queued):
                env = dict(os.environ, REQUEST_ID='', RECOVERY_FROM='', RECOVERY_INFRA_SHA='',
                           RECOVERY_SOURCE_SHA='', QUEUED_SOURCE_SHA=queued, MODE=mode)
                result = subprocess.run(['bash','-c',script], env=env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, rc, result.stderr)

if __name__=="__main__":
    unittest.main()
