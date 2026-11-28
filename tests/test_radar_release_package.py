import json
from pathlib import Path
import tempfile
import unittest
from test_radar_source_admission import make_zip, SHA
import radar_release_package as pkg
import radar_source_admission as src

class ReleasePackageTests(unittest.TestCase):
    def test_exact_bytes_and_trusted_worker(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            z=root/"source.zip"
            digest=make_zip(z)
            out=root/"out"
            receipt=pkg.prepare(z,SHA,digest,out)
            self.assertEqual(receipt["authentication"],pkg.AUTH)
            self.assertEqual(receipt["host"],pkg.HOST)
            self.assertEqual((out/"_worker.js").read_bytes(),pkg.EDGE.read_bytes())
            self.assertEqual(pkg.verify(z,SHA,digest,out),receipt)
            with self.assertRaises(FileExistsError):
                pkg.prepare(z,SHA,digest,out)
            for name in ("index.html","_worker.js","release.json"):
                p=out/name
                original=p.read_bytes()
                p.write_bytes(original+b"tampered")
                with self.assertRaises(src.AdmissionError):
                    pkg.verify(z,SHA,digest,out)
                p.write_bytes(original)
            (out/"review.html").write_text("not allowed")
            with self.assertRaises(src.AdmissionError):
                pkg.verify(z,SHA,digest,out)

    def test_reject_source_worker_and_bad_digest_without_output(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            z=root/"source.zip"
            out=root/"out"
            digest=make_zip(z,extra="_worker.js")
            with self.assertRaises(src.AdmissionError):
                pkg.prepare(z,SHA,digest,out)
            self.assertFalse(out.exists())
            make_zip(z)
            with self.assertRaises(src.AdmissionError):
                pkg.prepare(z,SHA,"sha256:"+"0"*64,out)
            self.assertFalse(out.exists())

if __name__ == "__main__":
    unittest.main()
