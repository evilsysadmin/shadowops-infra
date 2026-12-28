"""Fixed nonprivileged observation of the public, bounded component receipt."""
import datetime as dt
import json
import re

# Open only the reviewed public status file, with directory and inode checks.
# Never enter private component slots, Docker, Vault, or root control.
COMMAND = """set -eu
/usr/bin/python3 -I - <<'PYHOST'
import json,os,stat,subprocess
dirs=['/var','/var/lib','/var/lib/shadowops','/var/lib/shadowops/a1-components-status']
for path in dirs:
 s=os.lstat(path)
 if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:raise SystemExit(1)
d=os.open(dirs[-1],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
 f=os.open('receipt.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
 try:
  s=os.fstat(f)
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o644 or not 1<=s.st_size<=4096:raise SystemExit(1)
  data=os.read(f,4097)
  if len(data)!=s.st_size:raise SystemExit(1)
 finally:os.close(f)
finally:os.close(d)
active=subprocess.run(['/usr/bin/systemctl','is-active','--quiet','shadowops-a1-components.timer'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0
print(json.dumps({'timer_active':active,'receipt_text':data.decode('utf-8')},separators=(',',':')))
PYHOST
"""
SHA=re.compile(r"[a-f0-9]{40}\Z")
DIGEST=re.compile(r"sha256:[a-f0-9]{64}\Z")
REASON=re.compile(r"[a-z0-9-]{1,80}\Z")


def unique(pairs):
    row={}
    for key,value in pairs:
        if key in row:raise ValueError("duplicate receipt key")
        row[key]=value
    return row


def classify(output,expected_digest,*,now=None):
    if len(output.encode())>6144 or not DIGEST.fullmatch("sha256:"+expected_digest):
        raise ValueError("invalid bounded receipt")
    row=json.loads(output,object_pairs_hook=unique)
    if set(row)!={"timer_active","receipt_text"} or type(row["timer_active"]) is not bool:
        raise ValueError("invalid timer receipt")
    receipt=json.loads(row["receipt_text"],object_pairs_hook=unique)
    if (not isinstance(receipt,dict) or set(receipt)!={"schema","environment","runtime_mutation","observed_at","components"}
            or type(receipt["schema"]) is not int or receipt["schema"]!=1 or receipt["environment"]!="staging"
            or receipt["runtime_mutation"] is not False or not isinstance(receipt["components"],list)
            or len(receipt["components"])!=1):
        raise ValueError("invalid component status")
    stamp=dt.datetime.fromisoformat(receipt["observed_at"])
    instant=now or dt.datetime.now(dt.timezone.utc)
    if stamp.tzinfo is None or stamp.utcoffset()!=dt.timedelta(0):
        raise ValueError("invalid receipt time")
    age=(instant-stamp).total_seconds()
    component=receipt["components"][0]
    if not isinstance(component,dict) or component.get("component")!="chronicles-api-wrapper":
        raise ValueError("unknown component")
    prefix="A1_COMPONENT_STATUS_OBSERVED component=chronicles-api-wrapper "
    if component.get("status")=="blocked":
        if set(component)!={"component","status","reason"} or not REASON.fullmatch(component["reason"]):
            raise ValueError("invalid blocked status")
        return prefix+"status=blocked reason="+component["reason"]+" host_mutations=none",False
    if (set(component)!={"component","status","payload","source_sha"}
            or component.get("status") not in ("activated","already-current")
            or not DIGEST.fullmatch(component["payload"]) or not SHA.fullmatch(component["source_sha"])):
        raise ValueError("invalid successful status")
    result=("current" if row["timer_active"] and -60<=age<=2700
            and component["payload"]=="sha256:"+expected_digest else
            "timer-inactive" if not row["timer_active"] else "stale" if not -60<=age<=2700 else "outdated")
    return (prefix+"status="+result+" payload="+component["payload"]+" source_sha="+component["source_sha"]
            +" host_mutations=none",result=="current")
