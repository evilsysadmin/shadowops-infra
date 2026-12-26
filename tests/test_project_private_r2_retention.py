"""Offline retention: fake S3, no network."""
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_private_r2_publish as publish
import project_private_r2_retention as retention

LIVE_SHA = "a" * 40
SIZE = 100


def rid(n):
    return format(n, "016x")


class FakeS3:
    def __init__(self, releases, live=None, fail_delete=False, form=0):
        self.objects, self.times, self.deleted, self.reads = {}, {}, [], 0
        self.fail_delete = fail_delete
        for n in releases:
            stamp = retention.live_markers(LIVE_SHA if n == live else format(n, "040x"))[form]
            for name, data in (("index.html", stamp.ljust(SIZE, b" ")), ("index.pck", b"p" * SIZE)):
                key = "releases/" + rid(n) + "/" + name
                self.objects[key], self.times[key] = data, n

    def list_objects_v2(self, **args):
        return {"IsTruncated": False, "Contents": [
            {"Key": k, "Size": len(v), "LastModified": self.times[k]} for k, v in sorted(self.objects.items())]}

    def get_object(self, Bucket, Key):
        self.reads += 1
        return {"Body": io.BytesIO(self.objects[Key])}

    def delete_object(self, Bucket, Key):
        if self.fail_delete:
            raise RuntimeError("secret provider detail")
        self.deleted.append(Key)
        del self.objects[Key]


MANIFEST = {"profile": "private-r2-godot-v1", "release": rid(99)}
ENTRIES = {"releases/" + rid(99) + "/" + n: (None, {"bytes": SIZE}) for n in ("index.html", "index.pck")}


class RetentionTests(unittest.TestCase):
    def run_retire(self, s3, budget, guard=None):
        with patch.object(publish, "MAX_BUCKET_BYTES", budget), \
             patch.object(publish, "require_private"):
            return retention.retire(s3, Mock(bucket="b"), MANIFEST, ENTRIES, LIVE_SHA,
                                    guard=guard or Mock())

    def gone(self, s3):
        return sorted({key.split("/")[1] for key in s3.deleted})

    def test_nothing_is_read_or_deleted_while_everything_fits(self):
        s3 = FakeS3([1, 2, 3], live=3)
        self.assertEqual(self.run_retire(s3, 8 * SIZE), [])
        self.assertEqual((s3.deleted, s3.reads), ([], 0))

    def test_only_the_oldest_releases_the_candidate_needs(self):
        s3 = FakeS3([1, 2, 3, 4, 5], live=5)
        self.assertEqual(self.run_retire(s3, 10 * SIZE), [rid(1)])
        self.assertEqual(self.gone(s3), [rid(1)])

    def test_an_old_live_release_and_the_two_newest_others_stay(self):
        s3 = FakeS3([1, 2, 3, 4, 5], live=1)
        self.assertEqual(self.run_retire(s3, 8 * SIZE), [rid(2), rid(3)])
        self.assertEqual(sorted({k.split("/")[1] for k in s3.objects}), [rid(1), rid(4), rid(5)])

    def refused(self, s3, budget, **kwargs):
        with self.assertRaises(retention.RetentionError):
            self.run_retire(s3, budget, **kwargs)
        self.assertEqual(s3.deleted, [])

    def test_the_stamps_the_game_writes_are_recognised(self):
        bare = 'mountReleaseNotice("' + LIVE_SHA + '");'
        noted = 'mountReleaseNotice("' + LIVE_SHA + '",document,window,[{"id":"a"}]);'
        for stamp in (bare, noted):
            self.assertTrue(any(m in stamp.encode() for m in retention.live_markers(LIVE_SHA)), stamp)

    def test_a_live_release_with_player_notes_is_kept(self):
        s3 = FakeS3([1, 2, 3, 4, 5], live=1, form=1)
        self.assertEqual(self.run_retire(s3, 8 * SIZE), [rid(2), rid(3)])

    def test_unknown_live_release_deletes_nothing(self):
        self.refused(FakeS3([1, 2, 3, 4, 5]), 8 * SIZE)

    def test_a_plan_that_would_still_not_fit_deletes_nothing(self):
        self.refused(FakeS3([1, 2, 3, 4, 5], live=5), 6 * SIZE)

    def test_drift_stops_before_the_first_delete(self):
        with self.assertRaises(ValueError):
            self.run_retire(s3 := FakeS3([1, 2, 3, 4, 5], live=5), 10 * SIZE,
                            guard=Mock(side_effect=ValueError("moved")))
        self.assertEqual(s3.deleted, [])

    def test_failed_delete_stops_without_leaking_provider_detail(self):
        with self.assertRaises(retention.RetentionError) as caught:
            self.run_retire(FakeS3([1, 2, 3, 4, 5], live=5, fail_delete=True), 10 * SIZE)
        self.assertNotIn("secret", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
