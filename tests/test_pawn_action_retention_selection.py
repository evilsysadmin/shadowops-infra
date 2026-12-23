from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_retention_selection as sel
import pawn_action_release_receipt as receipt
import pawn_action_private_r2_publish as pub
from pawn_action_source_admission import AdmissionError


def make(index, previous=None):
    rev, sha = format(index, "016x"), format(index, "040x")
    manifest = {"release": rev, "sourceSha": sha,
                "sourceArtifact": {"runId": index, "artifactId": index, "digest": "sha256:" + "a"*64},
                "files": {name: {"key": pub.PREFIX + rev + "/" + name,
                                 "bytes": 100, "sha256": "b"*64} for name in pub.REQUIRED}}
    audit = {"host": receipt.HOST, "sourceSha": sha, "release": rev,
             "deploymentId": "deployment-" + str(index), "guestChecks": 10,
             "authenticatedGameplay": "not-tested"}
    return receipt.build_receipt(manifest, audit, source_sha=sha,
                                 infra_sha="c"*40, run_id=index, attempt=1,
                                 previous_sha=previous["sourceSha"] if previous else "",
                                 previous_release=previous["release"] if previous else "")


def fixture():
    chain = []
    for i in [8, 2, 9, 3, 5]:
        chain.append(make(i, chain[-1] if chain else None))
    existing = {f["key"]: f["bytes"] for row in chain for f in row["files"]}
    existing.update({f["key"]: f["bytes"] for f in make(7)["files"]})
    candidate = make(12)
    entries = {f["key"]: (None, f) for f in candidate["files"]}
    anchor = {k: chain[-1][k] for k in ("release", "sourceSha", "deploymentId")}
    options = dict(anchor=anchor, candidate=candidate["release"],
                   source_sha=candidate["sourceSha"], receipts=list(reversed(chain)))
    return chain, existing, entries, options


class SelectionTests(unittest.TestCase):
    def test_selects_oldest_by_lineage_not_digest_and_no_authority(self):
        chain, existing, entries, opts = fixture()
        with patch.object(pub, "MAX_BYTES", 2500):
            result = sel.preview(existing, entries, **opts)
        self.assertEqual(result["protectedReleases"][:3], [r["release"] for r in chain[-1:-4:-1]])
        self.assertEqual(result["suggestedRetireReleases"], [chain[0]["release"]])
        self.assertEqual(result["reclaimBytes"], 400)
        self.assertFalse(result["deletionAuthorized"])
        self.assertEqual(result["writes"], 0)
        self.assertNotIn("confirmation", result)

    def test_no_pressure_or_insufficient_evidence_never_suggests_partial_cleanup(self):
        chain, existing, entries, opts = fixture()
        self.assertEqual(sel.preview(existing, entries, **opts)["status"], "capacity-ok")
        with patch.object(pub, "MAX_BYTES", 100):
            result = sel.preview(existing, entries, **opts)
        self.assertEqual(result["status"], "insufficient-evidenced-capacity")
        self.assertEqual(result["suggestedRetireReleases"], [])

    def test_untracked_or_changed_old_release_is_never_selected(self):
        chain, existing, entries, opts = fixture()
        existing[chain[0]["files"][0]["key"]] += 1
        with patch.object(pub, "MAX_BYTES", 2500):
            result = sel.preview(existing, entries, **opts)
        self.assertEqual(result["suggestedRetireReleases"], [chain[1]["release"]])
        with patch.object(pub, "MAX_BYTES", 2000):
            result = sel.preview(existing, entries, **opts)
        self.assertEqual(result["suggestedRetireReleases"], [])

    def test_fails_closed_on_missing_rollback_anchor_or_duplicate(self):
        chain, existing, entries, opts = fixture()
        for change in (
            {"receipts": [chain[-1], chain[-2]]},
            {"receipts": opts["receipts"] + [chain[0]]},
            {"anchor": {**opts["anchor"], "deploymentId": "different"}},
            {"receipts": [{**chain[-1], "deletionAuthorized": True}, *chain[:-1]]},
        ):
            with self.subTest(change=change), self.assertRaises(AdmissionError):
                sel.preview(existing, entries, **{**opts, **change})
        del existing[chain[-2]["files"][0]["key"]]
        with self.assertRaises(AdmissionError):
            sel.preview(existing, entries, **opts)


class TwoReleasePolicyTests(unittest.TestCase):
    def test_proactive_selection_with_capacity_to_spare(self):
        chain, existing, _, opts = fixture()
        result = sel.cleanup_preview(existing, anchor=opts["anchor"], receipts=opts["receipts"], readback_limit=10000)
        self.assertEqual(result["protectedReleases"], [r["release"] for r in chain[-1:-3:-1]])
        self.assertEqual(result["suggestedRetireReleases"], [r["release"] for r in chain[:3]])
        self.assertEqual(result["remainingBytes"], 1200)  # two protected plus untracked
        self.assertFalse(result["deletionAuthorized"])
        self.assertNotIn("confirmation", result)

    def test_bounded_batch_and_unknown_or_changed_objects(self):
        chain, existing, _, opts = fixture()
        existing[chain[0]["files"][0]["key"]] += 1
        result = sel.cleanup_preview(existing, anchor=opts["anchor"], receipts=opts["receipts"], readback_limit=1200)
        self.assertEqual(result["suggestedRetireReleases"], [chain[1]["release"]])
        self.assertEqual(result["reclaimBytes"], 400)
        with self.assertRaises(AdmissionError):
            sel.cleanup_preview(existing, anchor=opts["anchor"], receipts=[chain[-1]], readback_limit=10000)
        del existing[chain[-2]["files"][0]["key"]]
        with self.assertRaises(AdmissionError):
            sel.cleanup_preview(existing, anchor=opts["anchor"], receipts=opts["receipts"], readback_limit=10000)
