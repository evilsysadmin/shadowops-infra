"""One fixed, disposable, non-root A1 rehearsal; no live service adapter."""

# Immutable reviewed #1362. No caller-supplied commit, URL, filenames, code,
# tokens, deployment command, runtime settings or host paths are accepted.
PILOT_REVISION = "72fdb3ca5fe5ca4787bf978f9855f3e51e1b9a3e"
PILOT_FILES = (
    ("scripts/a1_runtime_reconcile.py", 8966, "ba9762109e7e9c8738ab17dddf696fb865d0eee96a0cfda84e2c1fd4884911bf"),
    ("scripts/a1_runtime_rehearsal.py", 6258, "4b1050966f2aeceef050d61e9d8e37d45b85b0aa6b108c7323e2116f7b22e275"),
    ("tests/test_a1_runtime_reconcile.py", 8064, "f27bdb3533818c0e4c458fd3669458c8fa61b6ef970c70a4087f898d251310cd"),
    ("tests/test_a1_runtime_journal.py", 5809, "149cc0c9767ffd5f24607d192732afecc8996fc512ef2c8f0ed44882efa5ba95"),
    ("tests/test_a1_runtime_http_journey.py", 6713, "777317909d055859f6baee945255ca74e6f99e242bb65ede162f3984f7e7f27f"),
    ("tests/fixtures/a1-runtime/prepare.json", 3049, "5cde087bb25206ba4412cdab6b90f6f54eee9b37d9b1b3e64e8a4dcb7a22fa3c"),
    ("tests/fixtures/a1-runtime/application.py", 3765, "7dc5e8c4bc3b022f1bdd8acfc6e383c5f36d66c2e4d03cb6810984942e53e101"),
)
# OCI inline commands are limited to 4 KiB. Keep the payload fixed and small;
# source files are separately bounded and SHA-256 verified before any test runs.
PILOT_COMMAND = """set -eu
/usr/bin/python3 -I - <<'PY'
import hashlib,os,platform,re,resource,shutil,signal,subprocess,tempfile,urllib.request
from pathlib import Path
revision=%r
files=%r
base='https://raw.githubusercontent.com/evilsysadmin/shadowops-infra/'+revision+'/'
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**kw): return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def run():
 if os.geteuid()==0 or platform.machine() not in ('aarch64','arm64'): raise ValueError()
 rows=Path('/proc/meminfo').read_text().splitlines()
 mem=int(next(row.split()[1] for row in rows if row.startswith('MemAvailable:')))
 if mem<2048*1024 or shutil.disk_usage('/tmp').free<512*1024**2: raise ValueError()
 with tempfile.TemporaryDirectory(prefix='shadowops-a1-pilot-',dir='/tmp') as tmp:
  root=Path(tmp)
  for name,size,digest in files:
   with opener.open(base+name,timeout=4) as resp:
    data=resp.read(size+1)
    if resp.status!=200 or len(data)!=size or hashlib.sha256(data).hexdigest()!=digest: raise ValueError()
   path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
  def limits():
   for kind,value in ((resource.RLIMIT_AS,256*1024**2),(resource.RLIMIT_CPU,10),(resource.RLIMIT_FSIZE,2*1024**2),(resource.RLIMIT_NOFILE,64)):
    resource.setrlimit(kind,(value,value))
  with (root/'test-log').open('w+b') as out:
   env={'PATH':'/usr/bin:/bin','HOME':tmp,'TMPDIR':tmp,'LANG':'C.UTF-8'}
   p=subprocess.Popen(['/usr/bin/python3','-I','-B','-m','unittest','discover','-s','tests','-p','test_a1_runtime_*.py','-q'],cwd=tmp,env=env,stdout=out,stderr=out,start_new_session=True,preexec_fn=limits)
   try: status=p.wait(timeout=40)
   except subprocess.TimeoutExpired:
    os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5);raise ValueError() from None
   try: os.killpg(p.pid,0)
   except ProcessLookupError: pass
   else: raise ValueError()
   out.seek(0);log=out.read(2*1024**2+1)
   if status!=0 or len(log)>2*1024**2 or not re.search(rb'(?:^|\\n)Ran 26 tests in [0-9.]+s(?:\\n|$)',log): raise ValueError()
 if os.path.exists(tmp): raise ValueError()
 print('SHADOWOPS_A1_RUNTIME_PILOT_OK revision='+revision+' tests=26 nonroot=true temp_cleanup=true')
try: run()
except Exception: raise SystemExit(1) from None
PY
""" % (PILOT_REVISION, PILOT_FILES)
