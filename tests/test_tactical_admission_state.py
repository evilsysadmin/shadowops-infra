"""Read-only admission must distinguish transient and terminal outcomes."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_release_admission as shared

SHA = "a" * 40
POLICY = shared.profile_policy("protected-web-v1", "evilsysadmin/tactical-shadowops", "tactical-staging", 1000)
BASE = dict(head_sha=SHA, head_branch="main", event="push",
            head_repository={"full_name": POLICY.repository}, id=1)

class Reader:
    def __init__(self, runs, main=SHA):
        self.runs, self.main = runs, main
    def get(self, path):
        if path.endswith("/commits/main"):
            return {"sha": self.main}
        if "/workflows/" in path:
            return {"workflow_runs": self.runs}
        raise AssertionError("Transient or rejected evidence must not reach jobs or artifacts")

class TacticalAdmissionStateTests(unittest.TestCase):
    def test_pending_or_absent_ci_defers(self):
        for runs in ([], [dict(BASE, status="queued", conclusion=None)],
                     [dict(BASE, status="in_progress", conclusion=None)]):
            with self.subTest(runs=runs), self.assertRaises(shared.SourceCIPending):
                shared.admit(Reader(runs), SHA, POLICY)

    def test_superseded_source_defers(self):
        with self.assertRaises(shared.SourceSuperseded):
            shared.admit(Reader([], main="b"*40), SHA, POLICY)

    def test_failed_cancelled_or_untrusted_ci_remains_hard_failure(self):
        for run in (dict(BASE, status="completed", conclusion="failure"),
                    dict(BASE, status="completed", conclusion="cancelled"),
                    dict(BASE, status="queued", conclusion=None, head_repository={}),
                    dict(BASE, status="queued", conclusion=None, head_sha="b"*40)):
            with self.subTest(run=run):
                with self.assertRaises(shared.AdmissionError) as raised:
                    shared.admit(Reader([run]), SHA, POLICY)
                self.assertNotIsInstance(raised.exception, shared.AdmissionDeferred)
