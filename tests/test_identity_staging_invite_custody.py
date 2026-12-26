"""Offline initial invitation custody; no real Vault or secret material."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import identity_staging_invite_custody as op
from test_radar_identity_vault import Fake

class InviteCustodyTests(unittest.TestCase):
    def write(self, fake, code, compatible=True):
        return op.write_invite(fake.sdk, {}, "vault", "compartment", op.PROJECT,
            root=op.ROOT, readers_compatible=lambda:compatible, digest=op.code_digest(code), sleep=lambda _:None)

    def test_exact_digest_only_and_idempotent(self):
        fake = Fake()
        before = deepcopy(fake.bundle)
        code = "synthetic-operator-invite-2026"
        first = self.write(fake, code)
        self.assertTrue(first["changed"])
        self.assertEqual(fake.bundle, {**before, op.FIELD: op.code_digest(code)})
        self.assertNotIn(code, str(fake.bundle))
        self.assertNotIn(op.code_digest(code), str(first))
        self.assertFalse(self.write(fake, code)["changed"])
        self.assertEqual(len(fake.writes), 1)
        with self.assertRaises(ValueError):
            self.write(fake, "changed-synthetic-invite-2026")
        self.assertEqual(len(fake.writes), 1)

    def test_bad_input_or_unverified_reader_blocks(self):
        for code in ("", "short", " whitespace-is-not-valid", "x"*129):
            fake=Fake()
            with self.assertRaises(ValueError):
                self.write(fake,code)
            self.assertFalse(fake.writes)
        fake=Fake()
        with self.assertRaises(ValueError):
            self.write(fake, "synthetic-operator-invite", compatible=False)
        self.assertFalse(fake.writes)

    def test_cas_conflict_does_not_retry_write(self):
        fake = Fake()
        fake.reject_update = True
        with self.assertRaises(Exception):
            self.write(fake, "synthetic-operator-invite")
        self.assertEqual(len(fake.writes), 1)

    def test_operator_requires_protected_exact_context_and_reviewed_image(self):
        source, identity = "a"*40, op.MIN_IMAGE
        base = {"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":op.REPO,
                "GITHUB_REF":"refs/heads/main","GITHUB_SHA":source,
                "INVITE_READER_SHA":source,"INVITE_READER_FILES":str(len(op.REGISTERED_SOURCES)+len(op.ROOT_ONLY_SOURCES)),
                "INVITE_IDENTITY_SHA":identity,"INVITE_CONFIRM":op.CONFIRM,
                op.SECRET:"synthetic-operator-invite"}
        for change in ({"GITHUB_EVENT_NAME":"push"},{"INVITE_CONFIRM":"REVIEW_ONLY"},
                       {"GITHUB_REF":"refs/heads/work"},{"INVITE_READER_SHA":"b"*40}):
            with self.assertRaises(ValueError):
                op.admitted({**base, **change})
        with self.assertRaises(ValueError):
            op.execute(None, base, image_check=lambda _:False,
                       reconcile=lambda *a, **k:self.fail("must not write"))
        result = op.execute(None, base, image_check=lambda _:True,
                            reconcile=lambda *a, **k:{"version":8,"changed":True})
        self.assertEqual(result["status"],"present")
        self.assertNotIn(base[op.SECRET],str(result))
        self.assertNotIn(op.code_digest(base[op.SECRET]),str(result))
