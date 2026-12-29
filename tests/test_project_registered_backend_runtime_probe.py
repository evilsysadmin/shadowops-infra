"""Fixed nonprivileged local HTTP probe contract."""
from pathlib import Path
from types import SimpleNamespace
import http.server
import json
import subprocess
import sys
import threading
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import project_registered_backend_runtime_probe as p
SOURCE='a'*40

class RuntimeProbeTests(unittest.TestCase):
    def test_real_loopback_gets_no_credentials_or_writes(self):
        seen=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def do_GET(self):
                seen.append((self.path,self.headers.get('Authorization'),self.headers.get('Cookie')))
                values={'/api/ready':{'ok':True},'/api/release':{'service':'tactical-api','environment':'staging','source_sha':SOURCE}}
                if self.path=='/api/save':
                    self.send_response(401);self.end_headers();return
                self.send_response(200);self.end_headers();self.wfile.write(json.dumps(values[self.path]).encode())
        server=http.server.HTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            cmd=p.command(SOURCE)
            self.assertNotIn('sudo',cmd);self.assertNotIn('docker',cmd)
            result=subprocess.run(['sh','-c',cmd.replace('127.0.0.1:18084','127.0.0.1:'+str(server.server_port))],capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            value=p.receipt('SUCCEEDED',SimpleNamespace(text=result.stdout,exit_code=0))
            self.assertEqual(value,{'status':'observed','ready':True,'release_matches':True,'guest_denied':True,
                'writes':0,'image_digest_verified':False,'publication_authorized':False})
            self.assertEqual(seen,[('/api/ready',None,None),('/api/release',None,None),('/api/save',None,None)])
        finally:server.shutdown();server.server_close();thread.join()
    def test_receipt_rejects_raw_data_and_nonzero_status(self):
        for value in ({'ready':True,'release_matches':True,'guest_denied':True,'private':'SECRET_FIXTURE'},
                      {'ready':1,'release_matches':True,'guest_denied':True}):
            with self.assertRaises(p.Blocked):
                p.receipt('SUCCEEDED',SimpleNamespace(text=p.MARKER+json.dumps(value),exit_code=0))
        with self.assertRaises(p.Blocked):
            p.receipt('FAILED',SimpleNamespace(text='SECRET_FIXTURE',exit_code=1))

if __name__=='__main__':unittest.main()
