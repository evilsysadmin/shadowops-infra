"""One fixed rootless signed-fixture pilot; no user-supplied code or arguments."""
from a1_runtime_rootless_pilot import ACK, BLOCK_REASONS
from a1_runtime_podman_pilot import PODMAN_ACK, PREFIX as PODMAN_BLOCKED, REASONS as PODMAN_REASONS

# Reviewed implementation revision; pinned to a protected-main merge.
ROOTLESS_REVISION = "eeabe0628d03ba92098ad66469aa71daf5027dce"
ROOTLESS_FILES = (
    ("scripts/a1_runtime_rootless_pilot.py", 15187, "f6511ed197111e67194e9bb45700c1381c3e2424bef1f0687451151f26c27563"),
    ("scripts/a1_runtime_container_lab.py", 9073, "f2a27c57cc3a59d95a7ab2db599560d6ad5f16f457ddcdbd5523b284336a6b08"),
    ("scripts/a1_runtime_reconcile.py", 8966, "ba9762109e7e9c8738ab17dddf696fb865d0eee96a0cfda84e2c1fd4884911bf"),
    ("scripts/a1_runtime_rehearsal.py", 6258, "4b1050966f2aeceef050d61e9d8e37d45b85b0aa6b108c7323e2116f7b22e275"),
)
ROOTLESS_BLOCKED = "A1_ROOTLESS_PILOT_BLOCKED reason="
# Keep the inline nonroot command below OCI's 4 KiB limit. It fetches only
# content from these four exact reviewed repository-relative paths.
ROOTLESS_COMMAND = """set -eu
/usr/bin/python3 -I - <<'PY'
import hashlib,os,platform,subprocess,tempfile,urllib.request
from pathlib import Path
revision=%r
files=%r
ack=%r
reasons=%r
prefix='A1_ROOTLESS_PILOT_BLOCKED reason='
base='https://raw.githubusercontent.com/evilsysadmin/shadowops-infra/'+revision+'/'
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**kw): return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def run():
 if os.geteuid()==0 or platform.machine() not in ('aarch64','arm64'):raise ValueError()
 with tempfile.TemporaryDirectory(prefix='shadowops-a1-signed-source-',dir='/tmp') as tmp:
  root=Path(tmp)
  for name,size,digest in files:
   with opener.open(base+name,timeout=5) as resp:
    data=resp.read(size+1)
    if resp.status!=200 or len(data)!=size or hashlib.sha256(data).hexdigest()!=digest:raise ValueError()
   path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
  env={'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':tmp,'LANG':'C.UTF-8'}
  p=subprocess.run(['/usr/bin/python3','-I','-B',str(root/'scripts/a1_runtime_rootless_pilot.py')],env=env,capture_output=True,text=True,timeout=310)
  lines=p.stdout.splitlines()
  if p.returncode==0 and lines==[ack]:
   result=ack
  elif p.returncode==1 and len(lines)==1 and lines[0].startswith(prefix) and lines[0][len(prefix):] in reasons:
   result=lines[0]
  else:raise ValueError()
 if os.path.exists(tmp):raise ValueError()
 print(result)
 return 0 if result==ack else 1
try:code=run()
except Exception:
 print(prefix+'fixed-command-blocked');code=1
raise SystemExit(code)
PY
""" % (ROOTLESS_REVISION, ROOTLESS_FILES, ACK, tuple(sorted(BLOCK_REASONS)))

def classify(output, state, code):
    lines = output.splitlines()
    if type(code) is int and code == 0 and state == "SUCCEEDED" and lines == [ACK]:
        return ACK, True
    if type(code) is int and code == 1 and state in ("FAILED", "SUCCEEDED") and len(lines) == 1:
        line = lines[0]
        if line.startswith(ROOTLESS_BLOCKED) and line[len(ROOTLESS_BLOCKED):] in (BLOCK_REASONS | {"fixed-command-blocked"}):
            return line, False
    raise ValueError("untrusted-rootless-result")

# Explicitly separate from the original OCI-user temporary pilot. The only
# transition is to a reviewed dedicated uid, never root. The bootstrap's exact
# installed wrapper is checked before invoking its no-argument sudo rule.
DEDICATED_ENTRY_SHA256 = "dbb6fe12da008ea421a99f145884d4815b520deb1b2d35be601ae0965ec9b5bf"
DEDICATED_COMMAND = """set -eu
/usr/bin/python3 -I - <<'PYTHON'
import hashlib,os,platform,pwd,stat,subprocess
from pathlib import Path
entry=Path('/usr/local/sbin/shadowops-a1-runtime-pilot')
digest=%r
ack=%r
reasons=%r
prefix='A1_PODMAN_PILOT_BLOCKED reason='
def run():
 if os.geteuid()==0 or pwd.getpwuid(os.geteuid()).pw_name!='ocarun' or platform.machine() not in ('aarch64','arm64'):raise ValueError()
 for p in (entry,*entry.parents):
  info=p.lstat()
  if info.st_uid or info.st_mode&0o022 or stat.S_ISLNK(info.st_mode):raise ValueError()
  if p==entry:
   if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError()
  elif not stat.S_ISDIR(info.st_mode):raise ValueError()
 if hashlib.sha256(entry.read_bytes()).hexdigest()!=digest:raise ValueError()
 result=subprocess.run(['/usr/bin/sudo','-n','-u','shadowops-runtime','--',str(entry)],env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},capture_output=True,text=True,timeout=320)
 lines=result.stdout.splitlines()
 if result.returncode==0 and lines==[ack]:
  print(ack);return 0
 if result.returncode==1 and len(lines)==1 and lines[0].startswith(prefix) and lines[0][len(prefix):] in reasons:
  print(lines[0]);return 1
 raise ValueError()
try:code=run()
except Exception:
 print(prefix+'fixed-command-blocked');code=1
raise SystemExit(code)
PYTHON
""" % (DEDICATED_ENTRY_SHA256, PODMAN_ACK, tuple(sorted(PODMAN_REASONS | {"fixed-command-blocked"})))


def classify_dedicated(output, state, code):
    lines = output.splitlines()
    if type(code) is int and code == 0 and state == "SUCCEEDED" and lines == [PODMAN_ACK]:
        return PODMAN_ACK, True
    if type(code) is int and code == 1 and state in ("FAILED", "SUCCEEDED") and len(lines) == 1:
        line = lines[0]
        if line.startswith(PODMAN_BLOCKED) and line[len(PODMAN_BLOCKED):] in (PODMAN_REASONS | {"fixed-command-blocked"}):
            return line, False
    raise ValueError("untrusted-dedicated-podman-result")
