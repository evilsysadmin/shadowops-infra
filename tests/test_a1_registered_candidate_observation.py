"""No credentialed execution, provider writes, or driver calls."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import a1_registered_candidate_observation as p
A = "a" * 40
B = "b" * 40

RAW = (ROOT / "config/a1-releases/registered-tactical.json").read_bytes()


class ObserverTests(unittest.TestCase):
    def test_exact_or_changed_and_racing_main(self):
        for state, expected in (
            ("exact-main", "desired-inputs-current"),
            ("backend-compatible-ancestor", "desired-inputs-equivalent"),
            ("backend-inputs-changed", "backend-change-observed"),
        ):
            with self.subTest(state=state):
                reader = self.reader()
                with patch.object(p.lineage, "classify", return_value=state) as classify:
                    self.assertEqual(p.observe(RAW, reader), expected)
                    self.assertEqual(classify.call_args.args[2], B)
                    self.assertEqual(reader.call_count, 3)
        reader = self.reader(race=True)
        with patch.object(p.lineage, "classify", return_value="backend-compatible-ancestor"):
            self.assertEqual(p.observe(RAW, reader), "source-advanced")

    def reader(self, race=False):
        repo = {"id": 1470036027, "full_name": p.REPO, "private": False, "default_branch": "main"}
        ref = lambda sha: {"ref": "refs/heads/main", "object": {"type": "commit", "sha": sha}}
        return Mock(side_effect=[repo, ref(B), ref(A if race else B)])

    def test_wrong_repository_ref_or_descriptor_fails_closed(self):
        for raw, reader in (
            (b"{}", self.reader()),
            (RAW, Mock(return_value={"id": 1})),
            (RAW, Mock(side_effect=[{"id": 1470036027, "full_name": p.REPO,
                                    "private": False, "default_branch": "main"}, {"object": {}}])),
        ):
            with self.assertRaises((ValueError, KeyError)):
                p.observe(raw, reader)

    def test_route_allowlist_fixes_repo_and_read_shapes(self):
        import re
        reader = p.Reader(None, "fixture", private=True)
        for route in ("", "/git/ref/heads/main", "/git/commits/"+A, "/git/trees/"+B,
                      "/compare/"+A+"..."+B+"?per_page=1"):
            self.assertIsNotNone(re.fullmatch(reader._allowed_route(), p.PREFIX+route))
        for route in ("/issues", "/actions/runs", "/git/trees/"+A+"?recursive=1",
                      "/git/ref/heads/other", "/contents/server"):
            self.assertIsNone(re.fullmatch(reader._allowed_route(), p.PREFIX+route))
        self.assertIsNone(re.fullmatch(reader._allowed_route(), "/repos/another/repo/git/ref/heads/main"))


if __name__ == "__main__":
    unittest.main()
