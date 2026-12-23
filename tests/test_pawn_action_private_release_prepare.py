"""Offline transport, admission and exact-byte tests for private release preparation."""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_private_release_prepare as prep

SHA = "a" * 40
URL = "https://productionresultssa1.blob.core.windows.net/results/archive?sig=private"


def fixture():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in ("index.html", "index.js", "index.wasm", "index.pck"):
            archive.writestr(name, b"fixture")
    payload = buffer.getvalue()
    return payload, {"artifact_id": 42, "artifact_digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
                     "run_id": 41, "source_sha": SHA}


def client_for(payload, *, url=URL):
    opener = Mock()
    response = Mock()
    response.status = 200
    response.geturl.return_value = url
    response.read.side_effect = [payload, b""]
    context = Mock()
    # HTTP response context-manager protocol.
    from unittest.mock import MagicMock
    context = MagicMock()
    context.__enter__.return_value = response
    opener.open.side_effect = [
        urllib.error.HTTPError("https://api.github.com", 302, "redirect",
                              {"Location": url}, io.BytesIO()),
        context,
    ]
    return opener


class PreparationTests(unittest.TestCase):
    def test_signed_destination_rejects_non_https_or_foreign_hosts(self):
        for url in ("http://productionresultssa1.blob.core.windows.net/x?sig=x",
                    "https://blob.core.windows.net.evil.example/x?sig=x",
                    "https://user@productionresultssa1.blob.core.windows.net/x?sig=x",
                    "https://productionresultssa1.blob.core.windows.net:123/x?sig=x",
                    "https://productionresultssa1.blob.core.windows.net/x",
                    "https://productionresultssa1.blob.core.windows.net/x?sig=x#fragment"):
            with self.subTest(url=url), self.assertRaises(prep.AdmissionError):
                prep.signed_url(url)
        self.assertEqual(prep.signed_url(URL), URL)

    def test_download_uses_exact_artifact_and_does_not_forward_token(self):
        payload, receipt = fixture()
        opener = client_for(payload)
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "web.zip"
            prep.download("source-token", receipt, output, opener=opener)
            self.assertEqual(output.read_bytes(), payload)
        first, second = [call.args[0] for call in opener.open.call_args_list]
        self.assertEqual(first.full_url, "https://api.github.com/repos/evilsysadmin/pawn-action/actions/artifacts/42/zip")
        self.assertEqual(first.get_header("Authorization"), "Bearer source-token")
        self.assertEqual(second.full_url, URL)
        self.assertIsNone(second.get_header("Authorization"))

    def test_wrong_digest_and_size_fail_without_retaining_artifact(self):
        payload, receipt = fixture()
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "web.zip"
            for altered, limit in ((dict(receipt, artifact_digest="sha256:" + "f"*64), prep.MAX_ZIP),
                                   (receipt, len(payload)-1)):
                with patch.object(prep, "MAX_ZIP", limit), self.assertRaises(prep.AdmissionError):
                    prep.download("source-token", altered, output, opener=client_for(payload))
                self.assertFalse(output.exists())

    def test_foreign_redirect_refused_before_second_request(self):
        payload, receipt = fixture()
        opener = client_for(payload, url="https://evil.example/archive?sig=x")
        with tempfile.TemporaryDirectory() as d, self.assertRaises(prep.AdmissionError):
            prep.download("source-token", receipt, Path(d) / "web.zip", opener=opener)
        self.assertEqual(opener.open.call_count, 1)

    def test_existing_output_never_replaced(self):
        payload, receipt = fixture()
        opener = client_for(payload)
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "web.zip"
            output.write_bytes(b"existing")
            with self.assertRaises(prep.AdmissionError):
                prep.download("source-token", receipt, output, opener=opener)
            self.assertEqual(output.read_bytes(), b"existing")
        opener.open.assert_not_called()

    def test_failed_admission_never_downloads_or_creates_workspace(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d) / "release"
            with patch.object(prep, "admit", side_effect=prep.AdmissionError("not current main")), \
                 patch.object(prep, "download") as download, self.assertRaises(prep.AdmissionError):
                prep.prepare(SHA, directory, "source-token")
            download.assert_not_called()
            self.assertFalse(directory.exists())

    def test_prepare_produces_offline_candidate_and_exact_confirmation(self):
        payload, receipt = fixture()
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d) / "release"
            def download(token, admitted, output):
                self.assertEqual(admitted, receipt)
                output.write_bytes(payload)
            with patch.object(prep, "admit", return_value=receipt), patch.object(prep, "download", side_effect=download):
                result = prep.prepare(SHA, directory, "source-token")
            manifest = prep.pkg.validate(directory / "candidate", SHA)
            self.assertEqual(result["confirmation"], "pawn-action/releases/" + manifest["release"])
            self.assertEqual(result["writes"], 0)
            self.assertFalse(manifest["publishAuthorized"])


if __name__ == "__main__":
    unittest.main()
