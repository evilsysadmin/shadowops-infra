"""Disposable CI image entrypoint, no real users or credentials."""
import hashlib
import json
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys

variant=Path('/app/variant').read_text().strip()
if variant not in ('a','b'):
    raise SystemExit(1)
# This is a fixed test-only session identifier, not a credential for any app.
with sqlite3.connect('/data/fixture.sqlite') as db:
    db.executescript('CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, subject TEXT NOT NULL); CREATE TABLE IF NOT EXISTS saves(subject TEXT PRIMARY KEY,version INTEGER NOT NULL,payload TEXT NOT NULL);')
    for token,subject in (('fixture-pilot-only','pilot'),('fixture-other-only','other')):
        db.execute('INSERT OR IGNORE INTO sessions VALUES(?,?)',(hashlib.sha256(token.encode()).hexdigest(),subject))
release={'generation':1 if variant=='a' else 2,'source_sha':variant*40,'image_digest':'sha256:'+variant*64,'contract_digest':'sha256:'+'f'*64}
child=subprocess.Popen([sys.executable,'-I','-B','/app/application.py','/data/fixture.sqlite',json.dumps(release),'ok' if variant=='a' else 'fail-journey'],stdout=subprocess.PIPE,text=True)
def stop(*_):
    child.terminate()
signal.signal(signal.SIGTERM,stop)
signal.signal(signal.SIGINT,stop)
try:
    port=int(child.stdout.readline().strip())
    if not 1024<=port<=65535:raise ValueError()
    Path('/tmp/pilot-port').write_text(str(port))
    raise SystemExit(child.wait())
finally:
    if child.poll() is None:
        child.terminate()
        try:child.wait(timeout=3)
        except subprocess.TimeoutExpired:child.kill();child.wait()
