import base64
import datetime as dt
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_budget as b
import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate

NOW=dt.datetime(2026,12,29,7,0,tzinfo=dt.timezone.utc)
INFRA="a"*40
A={"generation":1,"source_sha":"b"*40,"image_digest":"sha256:"+"b"*64,"contract_digest":"sha256:"+"c"*64}
B=dict(A,generation=2,source_sha="d"*40,image_digest="sha256:"+"d"*64)
TX=gate.transaction("registered-tactical",B,A)
def token(row):return base64.urlsafe_b64encode(component.canonical(row)).decode().rstrip("=")


class Budget(unittest.TestCase):
    def setUp(self):
        self.row={"schema":1,"environment":"staging","lane":TX["lane"],"transaction":TX["id"],
                  "infra_sha":INFRA,"bucket":b.BUCKET,"issued_at":"2026-12-29T07:00:00Z",
                  "expires_at":"2026-12-29T07:20:00Z","month":"2026-12","storage_bound":"under-1GiB",
                  "reported_request_bound":10000,"max_new_bytes":b.MAX_OBJECT,"max_bucket_bytes":b.MAX_BUCKET,
                  "owner_scope_verified":True,"complete_usage_verified":True}
        self.now=Mock(return_value=NOW);self.main=Mock(return_value=INFRA)
        self.sign=Mock(return_value=True);self.fetch=Mock(return_value=b"fixture")
    def verify(self,row=None):
        return b.admit(token(row or self.row),TX,INFRA,main=self.main,clock=self.now,fetch=self.fetch,verify=self.sign)
    def test_exact_signed_budget_cap_and_freshness(self):
        allow=self.verify();self.assertTrue(allow(b.MAX_OBJECT));self.assertFalse(allow(b.MAX_OBJECT+1))
        self.assertFalse(allow(0));self.assertFalse(allow(True))
        raw=component.canonical(self.row)
        self.sign.assert_called_once_with(raw,b"fixture",INFRA,b.SIGNER)
        self.now.return_value=NOW+b.TTL
        with self.assertRaises(pkg.Blocked):allow(1)
    def test_distinct_free_tier_v2_receipt_keeps_v1_strict(self):
        row=dict(self.row,schema=2,free_tier_no_upgrade=True,reported_window_end="2026-12-29T00:00:00Z")
        del row["complete_usage_verified"]
        allow=self.verify(row)
        self.assertTrue(allow(b.MAX_OBJECT))
        self.assertFalse(allow(b.MAX_OBJECT+1))
        self.assertLessEqual(len(token(row)),950)
        for changes in ({"free_tier_no_upgrade":False},{"free_tier_no_upgrade":"true"},
                        {"storage_bound":"under-10GiB"},{"reported_window_end":"2026-12-28T00:00:00Z"},
                        {"reported_window_end":"2026-12-29T03:00:00Z"},{"complete_usage_verified":True},
                        {"schema":1},{"reported_request_bound":25001}):
            with self.assertRaises(pkg.Blocked):self.verify(dict(row,**changes))
        with self.assertRaises(pkg.Blocked):
            self.verify(dict(row,issued_at="2026-12-31T23:50:00Z",expires_at="2027-01-01T00:10:00Z",
                             reported_window_end="2026-12-31T00:00:00Z"))

    def test_no_inferred_zero_or_ambiguous_usage_or_user_only_assertion(self):
        for changed in ({"reported_request_bound":0},{"reported_request_bound":25001},{"storage_bound":"unverified"},
                        {"owner_scope_verified":False},{"complete_usage_verified":False},{"bucket":"foreign"},
                        {"environment":"production"},{"lane":"registered-tactics"},{"transaction":"e"*64},
                        {"expires_at":"2026-12-29T07:21:00Z"}):
            with self.assertRaises(pkg.Blocked):self.verify(dict(self.row,**changed))
        self.sign.return_value=False
        with self.assertRaises(pkg.Blocked):self.verify()
        self.sign.return_value=True;self.main.return_value="e"*40
        with self.assertRaises(pkg.Blocked):self.verify()


if __name__=="__main__":unittest.main()
