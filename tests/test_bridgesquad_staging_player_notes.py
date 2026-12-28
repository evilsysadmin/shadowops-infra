import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import bridgesquad_staging as staging
import bridgesquad_staging_player_notes as notes

SHA = 'a' * 40
HTML = b'<!doctype html><html><title>Matthias Bridge Squad</title><body>Fixture for exact staging release</body></html>'
JOURNAL = b'[{"id":"n1","kind":"new","text":"Novedades"}]'


class Notes(unittest.TestCase):
    def test_exact_package_and_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'new'
            staging.package(SHA, out, fetch=lambda _: HTML, fetch_notes=lambda _: JOURNAL)
            manifest = json.loads((out/'release.json').read_text())
            raw = (out/'release-notes.json').read_bytes()
            self.assertEqual(manifest['player_notes'],notes.receipt(raw))
            self.assertEqual(manifest['source_index_sha256'],notes.digest(HTML))
            self.assertEqual(notes.recover((out/'index.html').read_bytes(),raw,SHA),HTML)
            self.assertEqual(manifest['player_notice'],notes.receipt(notes.trusted_script()))
            staging.verify_package(out,SHA)
            (out/'release-notes.json').write_bytes(raw+b' ')
            with self.assertRaises(staging.StagingError): staging.verify_package(out,SHA)
            old = Path(tmp)/'old'
            staging.package(SHA, old, fetch=lambda _: HTML, fetch_notes=lambda _: None)
            self.assertEqual((old/'index.html').read_bytes(), HTML)
            self.assertEqual({x.name for x in old.iterdir()},{'index.html','_worker.js','release.json'})

    def test_invalid_fails_before_writes_and_wrong_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'bad'
            for journal in (b'{', b'[]'+b' '*4096, b'[{"id":"bad","kind":"new","text":"<x>"}]'):
                with self.assertRaises(ValueError):
                    staging.package(SHA, out, fetch=lambda _: HTML, fetch_notes=lambda _: journal)
                self.assertFalse(out.exists())
            staging.package(SHA, out, fetch=lambda _: HTML, fetch_notes=lambda _: JOURNAL)
            script=out/notes.SCRIPT
            script.write_bytes(script.read_bytes()+b'\n// tampered')
            with self.assertRaises(staging.StagingError): staging.verify_package(out,SHA)

    def test_pinned_https_fetch_no_redirects(self):
        from unittest.mock import Mock
        client=Mock(); connect=Mock(return_value=client)
        response=client.getresponse.return_value; response.status=200; response.read.return_value=JOURNAL
        self.assertEqual(notes.fetch_journal(SHA,connect=connect),JOURNAL)
        self.assertEqual(connect.call_args.args,('raw.githubusercontent.com',))
        self.assertEqual(client.request.call_args.args,('GET','/evilsysadmin/matthias-bridge-squad/'+SHA+'/player-release-journal.json'))
        response.read.assert_called_once_with(4097)
        response.status=404; self.assertIsNone(notes.fetch_journal(SHA,connect=connect))
        response.status=302
        with self.assertRaises(ValueError): notes.fetch_journal(SHA,connect=connect)
        with self.assertRaises(ValueError): notes.fetch_journal('https://invalid',connect=connect)
        self.assertEqual(connect.call_count,3)

    def test_injection_is_unique(self):
        stamp=notes.stamp(JOURNAL,SHA)
        for bad in (HTML+b'</body>', HTML.replace(b'</body>',b''), HTML.replace(b'</body>',b'player-release-notice.js</body>')):
            with self.assertRaises(ValueError): notes.inject(bad,stamp,SHA)


if __name__ == '__main__': unittest.main()
