import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_infra_revision as gate

OLD, NEW = "a" * 40, "b" * 40


def evidence(paths, **overrides):
    return {"status": "ahead", "ahead_by": 1, "behind_by": 0,
            "base_commit": {"sha": OLD}, "merge_base_commit": {"sha": OLD},
            "files": [{"filename": p, "status": "modified"} for p in paths],
            **overrides}


class RevisionTests(unittest.TestCase):
    def test_actual_unrelated_oci_advancement_does_not_abort(self):
        row = evidence([".github/workflows/oci-chronicles-ports.yml",
                        ".github/workflows/oci-host-probe.yml",
                        "tests/test_oci_inventory_workflow.py"])
        def read(path):
            if path.endswith("/commits/main"):
                return {"sha": NEW}
            self.assertTrue(path.endswith(f"/compare/{OLD}...{NEW}?per_page=1"))
            return row
        self.assertEqual(gate.fence(read, OLD), "project-isolated")

    def test_shared_runtime_unknown_and_pawn_paths_fail_closed(self):
        for path in ["scripts/pawn_action_first_cutover.py",
                     "scripts/identity_staging_provision.py",
                     "scripts/chronicles_api_provision.py",
                     "scripts/cloudflare_control_plane.py",
                     "workers/pawn-action-staging/edge.mjs", "unknown.py"]:
            with self.subTest(path=path):
                self.assertFalse(gate.confirmed_safe(evidence([path]), OLD))

    def test_ambiguous_lineage_and_incomplete_comparison_fail_closed(self):
        for row in [evidence(["docs/foo.md"], status="diverged"),
                    evidence(["docs/foo.md"], merge_base_commit={"sha": NEW}),
                    evidence(["docs/foo.md"], files=[]),
                    evidence(["docs/foo.md"], files=[{"filename":"docs/foo.md","status":"modified"}] * 300),
                    evidence(["docs/foo.md"], files=[{"filename":"docs/foo.md","status":"renamed","previous_filename":"scripts/shared.py"}])]:
            self.assertFalse(gate.confirmed_safe(row, OLD))

    def test_docs_and_exact_current_revision(self):
        self.assertTrue(gate.confirmed_safe(evidence(["docs/foo.md"]), OLD))
        self.assertEqual(gate.fence(lambda _: {"sha": OLD}, OLD), "exact")

    def test_other_game_scope_is_not_generic_wildcard(self):
        self.assertTrue(gate.confirmed_safe(evidence([".github/workflows/football-pages-staging.yml"]), OLD))
        self.assertFalse(gate.confirmed_safe(evidence([".github/workflows/football-new-shared.yml"]), OLD))


if __name__ == "__main__":
    unittest.main()
