"""Synthetic canonical migration tests; no Docker, cloud or Mongo access."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import identity_staging_atlas_canonical_release as release


def fixture():
    uri = "mongodb+srv://{}:synthetic@fixture.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin"
    return {
        "environment": "staging", "mongo_privilege_mode": "database-scoped",
        "mongo_ca_pem": "", "mongo_uri": uri.format("runtime"),
        "admin_inventory_mongo_uri": uri.format("inventory"),
        "consumers": {"chronicles": "soc1_" + "A" * 43, "bridgesquad": "soc1_" + "B" * 43},
    }


class Journal:
    def __init__(self):
        self.pending = None
    def begin(self, previous, candidate):
        if self.pending is not None:
            raise release.AtlasTransitionBlocked("pending")
        self.pending = deepcopy((previous, candidate))
    def clear(self, previous, candidate):
        if self.pending != (previous, candidate):
            raise release.AtlasTransitionBlocked("mismatch")
        self.pending = None


class CanonicalReleaseTests(unittest.TestCase):
    def setUp(self):
        self.previous = {"config": release.pawn.bridge.BRIDGESQUAD_CONFIG,
                         "digest": "sha256:" + "a" * 64, "source_sha": "b" * 40}
        self.candidate = {**self.previous, "config": release.CANONICAL}
        self.files = {Path(self.previous["config"]): fixture(),
                      Path(self.candidate["config"]): fixture()}
        self.registered = frozenset({"chronicles", "bridgesquad"})
        self.journal = Journal()
        self.calls = []

    def load(self, path):
        return deepcopy(self.files[path])

    def execute(self, admission=lambda *_: True, verify=lambda _: True):
        release.guarded_release(self.previous, self.candidate, journal=self.journal,
                                activate=lambda item: self.calls.append(item),
                                verify=verify, load=self.load,
                                registered=self.registered, admission=admission)

    def test_all_known_atlas_predecessors_only(self):
        for path in release.PREDECESSORS:
            with self.subTest(path=path):
                release.check_pair({**self.previous, "config": path}, self.candidate)
        for path in (release.inventory.ROOT + "service.json", release.CANONICAL, "/foreign"):
            with self.subTest(path=path):
                with self.assertRaises(release.AtlasTransitionBlocked):
                    release.check_pair({**self.previous, "config": path}, self.candidate)

    def test_no_image_or_source_change(self):
        for changed in ({"digest": "sha256:" + "c" * 64}, {"source_sha": "d" * 40}):
            with self.assertRaises(release.AtlasTransitionBlocked):
                release.check_pair(self.previous, {**self.candidate, **changed})

    def test_success_and_rollback(self):
        self.execute()
        self.assertEqual(self.calls, [self.candidate])
        self.assertIsNone(self.journal.pending)
        self.calls.clear()
        with self.assertRaises(release.AtlasTransitionBlocked):
            self.execute(verify=lambda item: item == self.previous)
        self.assertEqual(self.calls, [self.candidate, self.previous])
        self.assertIsNone(self.journal.pending)

    def test_failed_rollback_retains_journal(self):
        with self.assertRaisesRegex(release.AtlasTransitionBlocked, "rollback unverified"):
            self.execute(verify=lambda _: False)
        self.assertEqual(self.calls, [self.candidate, self.previous])
        self.assertEqual(self.journal.pending, (self.previous, self.candidate))

    def test_unadmitted_release_has_no_mutation(self):
        for result in (False, None, 1):
            with self.assertRaises(release.AtlasTransitionBlocked):
                self.execute(admission=lambda *_: result)
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.journal.pending)

    def test_missing_consumer_or_changed_secret_blocks(self):
        for patch in ({"consumers": {"chronicles": "soc1_" + "A" * 43}},
                      {"mongo_uri": fixture()["mongo_uri"].replace("synthetic", "changed")},
                      {"extra": True}):
            self.files[Path(release.CANONICAL)] = {**fixture(), **patch}
            with self.assertRaises(release.AtlasTransitionBlocked):
                self.execute()
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.journal.pending)

    def test_recheck_after_admission(self):
        def admission(*_):
            self.files[Path(release.CANONICAL)]["extra"] = True
            return True
        with self.assertRaises(release.AtlasTransitionBlocked):
            self.execute(admission=admission)
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.journal.pending)


if __name__ == "__main__":
    unittest.main()
