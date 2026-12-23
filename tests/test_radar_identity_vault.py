import base64
from copy import deepcopy
import json
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_cyberradar_identity_custody import fixture, key
import radar_identity_vault as op


class Fake:
    def __init__(self):
        self.bundle = fixture()
        self.version = 7
        self.rows = [NS(id="fixture-id", lifecycle_state="ACTIVE")]
        self.writes = []
        self.reads = 0
        self.change_on_read = False
        self.reject_update = False
        self.bad_readback = False
        self.sdk = NS(vault=NS(VaultsClient=lambda _: self,
                              models=NS(Base64SecretContentDetails=NS, UpdateSecretDetails=NS)),
                      secrets=NS(SecretsClient=lambda _: self),
                      pagination=NS(list_call_get_all_results=lambda *a, **k: NS(data=self.rows)),
                      retry=NS(NoneRetryStrategy=lambda: "no-retry"))

    def list_secrets(self):
        raise AssertionError("Use pagination")

    def get_secret(self, secret_id):
        assert secret_id == "fixture-id"
        self.reads += 1
        if self.change_on_read and self.reads == 2:
            self.version += 1
        return NS(data=NS(id=secret_id, secret_name=op.SECRET_NAME, vault_id="vault",
                          compartment_id="compartment", lifecycle_state="ACTIVE",
                          current_version_number=self.version),
                  headers={"etag":str(self.version)})

    def get_secret_bundle(self, secret_id, stage):
        assert stage == "CURRENT"
        return NS(data=NS(secret_id=secret_id, version_number=self.version,
                          secret_bundle_content=NS(content=base64.b64encode(
                              json.dumps(self.bundle).encode()).decode())))

    def update_secret(self, secret_id, details, **kwargs):
        assert secret_id == "fixture-id"
        assert kwargs == {"if_match":str(self.version), "retry_strategy":"no-retry"}
        self.writes.append(kwargs)
        if self.reject_update:
            raise RuntimeError("conflict")
        self.bundle = json.loads(base64.b64decode(details.secret_content.content))
        self.version += 1
        if self.bad_readback:
            self.bundle["consumers"].pop("cyberradar")

    def run(self, mode="check", version=None):
        return op.operate(self.sdk, {}, "vault", "compartment", mode, version,
                          sleep=lambda _: None)


class RadarVaultTests(unittest.TestCase):
    def test_check_enable_and_retry(self):
        f=Fake()
        old=deepcopy(f.bundle)
        self.assertEqual(f.run(), {"status":"absent","version":7,"changed":False})
        self.assertFalse(f.writes)
        with patch("identity_staging_bundle.random32", return_value=key(5)):
            self.assertEqual(f.run("enable",7), {"status":"present","version":8,"changed":True})
            self.assertEqual(f.run("enable",8), {"status":"present","version":8,"changed":False})
        old["consumers"]["cyberradar"]="soc1_"+key(5)
        self.assertEqual(f.bundle,old)
        self.assertEqual(len(f.writes),1)

    def test_missing_ambiguous_stale_and_concurrent_custody_no_writes(self):
        for mutate in (lambda f:f.rows.clear(),
                       lambda f:f.rows.append(f.rows[0]),
                       lambda f:setattr(f,"version",8),
                       lambda f:setattr(f,"change_on_read",True),
                       lambda f:f.bundle.update(environment="production")):
            f=Fake()
            mutate(f)
            with self.assertRaises(ValueError):
                f.run("enable",7)
            self.assertFalse(f.writes)

    def test_failed_cas_and_readback_never_retry_write(self):
        for flag,error in (("reject_update",RuntimeError),("bad_readback",op.CustodyBlocked)):
            f=Fake()
            setattr(f,flag,True)
            with self.assertRaises(error):
                f.run("enable",7)
            self.assertEqual(len(f.writes),1)

    def test_post_cas_data_plane_lag_retries_readback_only(self):
        f = Fake()
        orig = f.get_secret_bundle
        stale = orig("fixture-id", "CURRENT")
        reads = []
        def lag(secret_id, stage):
            if f.writes and len(reads) < 3:
                reads.append(True)
                return stale
            return orig(secret_id, stage)
        f.get_secret_bundle = lag
        with patch("identity_staging_bundle.random32", return_value=key(5)):
            self.assertEqual(f.run("enable", 7), {"status":"present","version":8,"changed":True})
        self.assertEqual(len(f.writes), 1)
        self.assertEqual(len(reads), 3)

    def test_persistent_post_cas_lag_fails_without_second_write(self):
        f = Fake()
        stale = f.get_secret_bundle("fixture-id", "CURRENT")
        f.get_secret_bundle = lambda *_a, **_kw: stale
        with patch("identity_staging_bundle.random32", return_value=key(5)):
            with self.assertRaisesRegex(op.CustodyBlocked, "Update not verified"):
                f.run("enable", 7)
        self.assertEqual(len(f.writes), 1)

    def test_wrong_secret_id_after_cas_is_not_lag(self):
        f = Fake()
        orig = f.get_secret_bundle
        def wrong(secret_id, stage):
            result = orig(secret_id, stage)
            if f.writes:
                result.data.secret_id = "foreign"
            return result
        f.get_secret_bundle = wrong
        with patch("identity_staging_bundle.random32", return_value=key(5)):
            with self.assertRaisesRegex(op.CustodyBlocked, "Current secret identity changed"):
                f.run("enable", 7)
        self.assertEqual(len(f.writes), 1)

    def test_shared_commit_rejects_bad_candidate_or_missing_snapshot_before_write(self):
        for version, etag, valid in ((7, "7", False), (True, "7", True),
                                     (7, "", True), (7, None, True)):
            with self.subTest(version=version, etag=etag, valid=valid):
                f = Fake()
                candidate = deepcopy(f.bundle)
                if not valid:
                    candidate["environment"] = "production"
                with self.assertRaises(ValueError):
                    op.commit_candidate(f.sdk, f, f, "fixture-id", "vault", "compartment",
                                        candidate, version=version, etag=etag, sleep=lambda _: None)
                self.assertEqual(f.writes, [])

    def test_invalid_mode_or_version_before_sdk_access(self):
        for mode,version in (("production",7),("enable",None),("enable",True),("check",7)):
            with self.assertRaises(op.CustodyBlocked):
                op.operate(None,{},None,None,mode,version)


if __name__ == "__main__":
    unittest.main()
