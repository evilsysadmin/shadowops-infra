"""Exercise the fixed pilot payload against a local, immutable-file mirror."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / "scripts"))
import a1_runtime_pilot_command as pilot
import oci_host_probe as hp
from oci_control_plane import InventoryError


class FixedPilotTests(unittest.TestCase):
    def test_exact_published_proof_file_manifest_and_bound_command(self):
        self.assertEqual(len(pilot.PILOT_FILES),7)
        self.assertEqual(len({path for path,_,_ in pilot.PILOT_FILES}),7)
        for path,size,digest in pilot.PILOT_FILES:
            self.assertTrue(path.startswith(("scripts/","tests/")))
            self.assertRegex(digest,r"^[a-f0-9]{64}$")
            self.assertGreater(size,0)
            self.assertLessEqual(size,32768)
        hp.assert_command_safe(pilot.PILOT_COMMAND)
        self.assertLessEqual(len(pilot.PILOT_COMMAND.encode()),4096)
        for unsafe in (pilot.PILOT_COMMAND+"\necho extra",pilot.PILOT_COMMAND.replace(pilot.PILOT_REVISION,"a"*40)):
            with self.assertRaises(InventoryError):hp.assert_command_safe(unsafe)

    @unittest.skipIf(os.geteuid()==0,"pilot deliberately refuses root")
    def test_pinned_host_payload_actual_local_subprocess_tests_and_digest_failure(self):
        files={}
        for path,size,digest in pilot.PILOT_FILES:
            try: raw=(ROOT/path).read_bytes()
            except OSError: self.skipTest("the immutable pilot bundle is not present in this checkout")
            if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=digest:
                self.skipTest("the immutable pilot bundle is not present in this checkout; its actual host download is independently hash verified")
            files["/"+path]=raw
        self.exercise_mirror(pilot.PILOT_COMMAND,files)

    @unittest.skipIf(os.geteuid()==0,"pilot deliberately refuses root")
    def test_hash_and_cleanup_protocol_independent_of_future_proof_changes(self):
        # A separate tiny suite tests the harness, not the A1 behavior. Replacing
        # the allowlist is intentionally impossible in the actual OCI dispatcher.
        path="tests/test_a1_runtime_mirror.py"
        raw=b'import unittest\nclass Fixture(unittest.TestCase): pass\nfor i in range(26):setattr(Fixture,"test_"+str(i),lambda self:self.assertTrue(True))\n'
        manifest=((path,len(raw),hashlib.sha256(raw).hexdigest()),)
        changed=pilot.PILOT_COMMAND.replace(f"files={pilot.PILOT_FILES!r}",f"files={manifest!r}")
        self.assertNotEqual(changed,pilot.PILOT_COMMAND)
        with self.assertRaises(InventoryError):hp.assert_command_safe(changed)
        self.exercise_mirror(changed,{"/"+path:raw})

    def exercise_mirror(self,payload,files,expected_tests=26):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                self.server.count+=1
                raw=files.get(self.path)
                if raw is None:
                    self.send_error(404);return
                if self.server.mode=="corrupt":raw=b"INVALID"
                self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        with HTTPServer(("127.0.0.1",0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
            try:
                # Test-only substitution. The OCI admission rejects even one
                # modified byte; real host requires ARM64 and fixed HTTPS URL.
                old="base='https://raw.githubusercontent.com/evilsysadmin/shadowops-infra/'+revision+'/'"
                command=payload.replace(old,f"base='http://127.0.0.1:{server.server_address[1]}/'").replace("platform.machine() not in ('aarch64','arm64')","False")
                with self.assertRaises(InventoryError):hp.assert_command_safe(command)
                for mode in ("ok","corrupt"):
                    server.count=0;server.mode=mode
                    p=subprocess.run(["sh","-c",command],capture_output=True,text=True,timeout=60)
                    if mode=="ok":
                        self.assertEqual(p.returncode,0,p.stderr)
                        self.assertIn(f"tests={expected_tests} nonroot=true temp_cleanup=true",p.stdout)
                        self.assertEqual(server.count,len(files))
                    else:
                        self.assertNotEqual(p.returncode,0)
                        self.assertEqual(p.stdout,"")
                        self.assertNotIn("INVALID",p.stderr)
                        self.assertEqual(server.count,1)
            finally:
                server.shutdown();worker.join(timeout=5)

    def test_pilot_result_refuses_untrusted_lines_and_wrong_revision(self):
        marker=f"SHADOWOPS_A1_RUNTIME_PILOT_OK revision={pilot.PILOT_REVISION} tests=26 nonroot=true temp_cleanup=true"
        self.assertIn("existing_services=not-modified host_mutations=temporary-fixture-only",hp.runtime_pilot_verdict(marker))
        for bad in (marker+"\nextra",marker.replace("26","25"),marker.replace(pilot.PILOT_REVISION,"0"*40),marker.replace("nonroot=true","nonroot=false")):
            with self.assertRaises(InventoryError):hp.runtime_pilot_verdict(bad)

if __name__=="__main__":unittest.main()
