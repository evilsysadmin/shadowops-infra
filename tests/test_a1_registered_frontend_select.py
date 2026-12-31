import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_frontend_select as selector
import staging_dispatch as dispatch
from project_release_admission import AdmissionError

A="a"*40; B="b"*40; C="c"*40; I="d"*40

class SelectTests(unittest.TestCase):
    def setUp(self):
        self.reader=Mock()
        self.reader.get.return_value={"workflow_runs":[{"id":22,"run_attempt":1},{"id":21,"run_attempt":1}]}
        self.receipt={"schema":1,"application":"tactical-shadowops","environment":"staging",
                      "authority":"publisher-receipt-not-runtime-attestation","infra_sha":I,
                      "infra_run_id":21,"infra_run_attempt":1,"source_sha":B}

    def test_backend_read_is_fixed_and_bounded(self):
        import base64
        repo="evilsysadmin/tactical-shadowops"
        raw="https://raw.githubusercontent.com/"+repo+"/"+A+"/server/Dockerfile"
        call=Mock(return_value={"type":"file","path":"server/Dockerfile","encoding":"base64",
                                "size":3,"content":base64.b64encode(b"abc").decode()})
        self.assertEqual(dispatch.train_backend_read(raw,3,call=call),b"abc")
        call.assert_called_once_with("repos/"+repo+"/contents/server/Dockerfile?ref="+A)
        for url in (raw+"/other",raw.replace(repo,"other/repo"),
                    "https://api.github.com/repos/"+repo+"/actions/secrets"):
            with self.assertRaises(dispatch.Blocked): dispatch.train_backend_read(url,3,call=call)
        with self.assertRaises(dispatch.Blocked): dispatch.train_backend_read(raw,2,call=call)

    def test_selects_fresh_published_witness_when_main_contains_later_gameplay(self):
        with patch.object(selector.consumer,"read_publisher_receipt",side_effect=[AdmissionError("no publish"),(self.receipt,I)]) as read:
            compatible=Mock()
            self.assertEqual(selector.select(self.reader,A,C,I,compatible=compatible),B)
            self.assertEqual([x.args for x in compatible.call_args_list],[(A,B),(B,C)])
            self.assertEqual(read.call_count,2)

    def test_outside_anchor_or_main_fails_closed(self):
        for effects in ([dispatch.Blocked("diverged")],[None,dispatch.Blocked("backend changed")]):
            with patch.object(selector.consumer,"read_publisher_receipt",side_effect=[AdmissionError("no publish"),(self.receipt,I)]):
                with self.assertRaises(dispatch.Blocked):
                    selector.select(self.reader,A,C,I,compatible=Mock(side_effect=effects))

    def test_rejects_mismatched_receipt_or_unverified_publication(self):
        for change in ({"source_sha":"x"*40},{"infra_run_id":99},{"environment":"production"},{"authority":"runtime"}):
            with patch.object(selector.consumer,"read_publisher_receipt",side_effect=[AdmissionError("no publish"),({**self.receipt,**change},I)]):
                with self.assertRaises(dispatch.Blocked):
                    selector.select(self.reader,A,C,I,compatible=Mock())
        with patch.object(selector.consumer,"read_publisher_receipt",side_effect=AdmissionError("no publish")):
            with self.assertRaises(dispatch.Blocked): selector.select(self.reader,A,C,I,compatible=Mock())

if __name__ == "__main__": unittest.main()
