#!/usr/bin/python3 -I
"""Common bounded A1 staging component receiver and atomic generation store.

Only an owner-installed, root-owned policy may invoke the live entry point.
The initial allowlist admits one component; no caller supplies a path, URL,
command, permission, deployment environment or data. No service is restarted.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

# Installed adjacent to this trusted module by the eventual owner bootstrap.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import a1_component_package as pkg

REPO = "evilsysadmin/shadowops-infra"
SIGNER = REPO + "/.github/workflows/a1-component-package.yml"
ROOT = Path("/var/lib/shadowops/a1-components")
STATUS = Path("/var/lib/shadowops/a1-components-status")
GH = Path("/usr/bin/gh")
NAMES = ("component.json", "component.sigstore.jsonl")
BUNDLE_LIMIT = 512 * 1024
ASSET_HOSTS = frozenset({"release-assets.githubusercontent.com", "objects.githubusercontent.com"})
TAG = re.compile(r"a1-staging-components-([a-f0-9]{40})\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
VAULT = re.compile(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}\Z")
LEGACY_BLOCKED = re.compile(r"CHRONICLES_API_OCI_DEPLOY_BLOCKED type=[A-Za-z]{1,40} reason=[A-Za-z0-9 ,./:()'_-]{0,120}\Z")
# Future components must be explicitly admitted in the owner-reviewed policy.
APPROVED = {pkg.COMPONENT: pkg.SOURCE}


class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        pkg.require(old.hostname in {"github.com"} | ASSET_HOSTS and
                    new.scheme == "https" and new.hostname in ASSET_HOSTS
                    and new.port in (None, 443) and not new.username and not new.password,
                    "untrusted-download-redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_public(url, limit, *, asset=False):
    """Fixed callers only; no token, cookie, proxy or caller-supplied endpoint."""
    initial = urllib.parse.urlsplit(url)
    allowed = {"github.com"} if asset else {"api.github.com", "raw.githubusercontent.com"}
    pkg.require(initial.scheme == "https" and initial.hostname in allowed
                and initial.port in (None, 443) and not initial.username and not initial.password,
                "untrusted-download-origin")
    handler = RestrictedRedirect() if asset else urllib.request.HTTPRedirectHandler()
    # Non-asset responses must not redirect to ANY other origin/path.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise pkg.Blocked("unexpected-redirect")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         handler if asset else NoRedirect())
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json" if initial.hostname == "api.github.com" else "application/octet-stream",
                                     "User-Agent": "shadowops-a1-components/1"})
    with opener.open(request, timeout=20) as response:
        final = urllib.parse.urlsplit(response.geturl())
        pkg.require(response.status == 200 and final.scheme == "https"
                    and ((asset and final.hostname in {"github.com"} | ASSET_HOSTS)
                         or (not asset and response.geturl() == url)), "untrusted-download-response")
        raw = response.read(limit + 1)
    pkg.require(0 < len(raw) <= limit, "download-size-invalid")
    return raw


def desired(component, get=read_public):
    pkg.require(component in APPROVED, "component-not-admitted")
    raw = get("https://api.github.com/repos/" + REPO + "/git/ref/heads/main", 32768)
    data = json.loads(raw, object_pairs_hook=pkg.unique)
    head = data.get("object", {})
    pkg.require(data.get("ref") == "refs/heads/main" and head.get("type") == "commit"
                and isinstance(head.get("sha"), str) and pkg.SHA.fullmatch(head["sha"]),
                "protected-main-unverified")
    source = get("https://raw.githubusercontent.com/" + REPO + "/" + head["sha"] + "/"
                 + APPROVED[component], pkg.MAX_SOURCE)
    return head["sha"], pkg.digest(source)


def trusted_path(path, uid, mode=None, *, directory=False):
    # All actual paths are beneath a bootstrap-installed root-owned 0700 store.
    for obj in (path, *path.parents):
        info = obj.lstat()
        if obj != path or directory:
            pkg.require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                        and (info.st_uid == uid or (uid != 0 and obj != path and info.st_uid == 0))
                        and (not info.st_mode & 0o022 or
                             (uid != 0 and obj != path and info.st_mode & stat.S_ISVTX)),
                        "unsafe-store-directory")
        else:
            pkg.require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and
                        info.st_nlink == 1 and not info.st_mode & 0o022, "unsafe-store-file")
    if mode is not None:
        pkg.require(stat.S_IMODE(path.lstat().st_mode) == mode, "unsafe-store-mode")


def read_file(path, uid, limit, mode=0o400):
    trusted_path(path, uid, mode)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(limit+1)
    pkg.require(0 < len(raw) <= limit, "file-size-invalid")
    return raw


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, raw, mode, *, replace=False):
    fd, filename = tempfile.mkstemp(prefix=".component-", dir=path.parent)
    tmp = Path(filename)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        # Caller holds the private store lock. Rename is a single commit
        # point; unlike exclusive hard-link + unlink it cannot strand a
        # two-linked receipt after process death.
        if not replace:
            pkg.require(not path.exists() and not path.is_symlink(),"file-already-exists")
        os.replace(tmp,path)
        sync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)
        sync_dir(path.parent)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"))+"\n").encode()


def verify_public(raw, bundle, sha):
    """Use the same credential-free Sigstore path proven by the Podman pilot."""
    pkg.decode(raw, sha)
    return _verify_blob_provenance(raw, bundle, sha, SIGNER)


def _verify_blob_provenance(raw, bundle, sha, signer):
    """Private shared verifier; only fixed, reviewed format-specific callers."""
    pkg.require(isinstance(sha, str) and pkg.SHA.fullmatch(sha), "invalid-source")
    pkg.require(isinstance(bundle, bytes) and 0 < len(bundle) <= BUNDLE_LIMIT, "bundle-size-invalid")
    trusted_path(GH, 0)
    with tempfile.TemporaryDirectory(prefix="shadowops-component-proof-") as name:
        work = Path(name)
        env = {"PATH":"/usr/bin:/bin", "HOME":name, "GH_CONFIG_DIR":name,
               "XDG_CACHE_HOME":name, "LANG":"C.UTF-8", "GH_PROMPT_DISABLED":"1",
               "GH_NO_UPDATE_NOTIFIER":"1"}
        subject, evidence, trust = work/NAMES[0], work/NAMES[1], work/"trusted-root.jsonl"
        subject.write_bytes(raw)
        evidence.write_bytes(bundle)
        def run(*args):
            result = subprocess.run([str(GH), *args], env=env, capture_output=True, timeout=60)
            pkg.require(result.returncode == 0 and 0 < len(result.stdout) <= 2*1024*1024,
                        "signature-verification-failed")
            return result.stdout
        roots = run("attestation", "trusted-root")
        pkg.require(len(roots) <= BUNDLE_LIMIT, "trust-root-size-invalid")
        trust.write_bytes(roots)
        result = run("attestation","verify",str(subject),"--bundle",str(evidence),
                     "--custom-trusted-root",str(trust),"--repo",REPO,"--signer-workflow",signer,
                     "--source-ref","refs/heads/main","--source-digest",sha,
                     "--predicate-type","https://slsa.dev/provenance/v1","--format","json")
        for record in json.loads(result):
            verification = record["verificationResult"]
            cert = verification["signature"]["certificate"]
            statement = verification["statement"]
            if str(cert.get("sourceRepositoryIdentifier")) == "1421049151" and \
               str(cert.get("sourceRepositoryOwnerIdentifier")) == "12677236" and \
               statement.get("predicateType") == "https://slsa.dev/provenance/v1" and \
               any(s.get("digest", {}).get("sha256") == pkg.digest(raw)[7:]
                   for s in statement["subject"]):
                return True
    raise pkg.Blocked("signature-subject-unverified")


def candidate(wanted, get=read_public, verify=verify_public):
    """Only finite public release assets. Older source SHA is allowed only if
    its signed bytes exactly match the current protected-main component."""
    rows = json.loads(get("https://api.github.com/repos/" + REPO + "/releases?per_page=20",
                          512*1024), object_pairs_hook=pkg.unique)
    pkg.require(isinstance(rows, list) and len(rows) <= 20, "release-list-invalid")
    considered = 0
    for row in rows:
        if not isinstance(row, dict):
            raise pkg.Blocked("release-list-invalid")
        match = TAG.fullmatch(row.get("tag_name","")) if isinstance(row.get("tag_name"),str) else None
        if not match or row.get("draft") is not False or row.get("target_commitish") != match.group(1):
            continue
        assets = row.get("assets")
        pkg.require(isinstance(assets,list) and len(assets)==2
                    and all(isinstance(a,dict) and isinstance(a.get("name"),str) for a in assets)
                    and {a["name"] for a in assets} == set(NAMES),"release-assets-invalid")
        sizes = {a["name"]: a.get("size") for a in assets}
        pkg.require(all(type(sizes[n]) is int and 0 < sizes[n] <=
                        (BUNDLE_LIMIT if n==NAMES[1] else pkg.MAX_PACKAGE) for n in NAMES),
                    "release-size-invalid")
        considered += 1
        if considered > 5:
            break
        base = "https://github.com/" + REPO + "/releases/download/" + match.group(0) + "/"
        raw = get(base+NAMES[0], pkg.MAX_PACKAGE, asset=True)
        pkg.require(len(raw)==sizes[NAMES[0]],"release-size-mismatch")
        meta, data = pkg.decode(raw, match.group(1))
        if meta["payload_sha256"] != wanted:
            continue
        bundle = get(base+NAMES[1], BUNDLE_LIMIT, asset=True)
        pkg.require(len(bundle)==sizes[NAMES[1]] and verify(raw,bundle,match.group(1)) is True,
                    "release-signature-unverified")
        # No execution: parse syntax only; publication is still a data copy.
        compile(data, "<signed-component>", "exec")
        return meta, raw, bundle, data
    raise pkg.Blocked("desired-signed-package-unavailable")


class Store:
    """Immutable verified slots and a single durable atomic current pointer."""
    def __init__(self, path, uid):
        self.path, self.uid = Path(path), uid
        trusted_path(self.path, uid, 0o700, directory=True)

    @contextmanager
    def lock(self):
        path = self.path / "lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            trusted_path(path, self.uid, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def slot(self, key):
        pkg.require(isinstance(key,str) and HEX.fullmatch(key),"invalid-slot")
        slot = self.path / key
        trusted_path(slot,self.uid,0o700,directory=True)
        pkg.require({p.name for p in slot.iterdir()} == set(NAMES)|{"source.py","receipt.json"},
                    "slot-members-invalid")
        receipt = json.loads(read_file(slot/"receipt.json",self.uid,4096),object_pairs_hook=pkg.unique)
        pkg.require(isinstance(receipt,dict) and set(receipt)=={"schema","source_sha","payload_sha256",
                    "package_sha256","bundle_sha256"} and type(receipt["schema"]) is int and
                    receipt["schema"]==1 and receipt["payload_sha256"]=="sha256:"+key,
                    "slot-receipt-invalid")
        raw = read_file(slot/NAMES[0],self.uid,pkg.MAX_PACKAGE)
        bundle = read_file(slot/NAMES[1],self.uid,BUNDLE_LIMIT)
        data = read_file(slot/"source.py",self.uid,pkg.MAX_SOURCE)
        meta, decoded = pkg.decode(raw,receipt["source_sha"])
        pkg.require(meta["payload_sha256"]==receipt["payload_sha256"] and decoded==data
                     and pkg.digest(raw)==receipt["package_sha256"] and
                     pkg.digest(bundle)==receipt["bundle_sha256"],"slot-integrity-mismatch")
        return receipt

    def current(self):
        pointer = self.path/"current.json"
        if not pointer.exists() and not pointer.is_symlink():
            return None
        value = json.loads(read_file(pointer,self.uid,4096),object_pairs_hook=pkg.unique)
        pkg.require(isinstance(value,dict) and set(value)=={"schema","current","previous","blocked"} and
                     type(value["schema"]) is int and value["schema"]==1 and
                     (value["previous"] is None or value["previous"] != value["current"]) and
                     (value["blocked"] is None or value["blocked"] != value["current"]),
                     "pointer-invalid")
        self.slot(value["current"])
        if value["previous"] is not None:
            self.slot(value["previous"])
        if value["blocked"] is not None:
            self.slot(value["blocked"])
        return value

    def install(self, meta, raw, bundle, data, checkpoint=lambda _:None):
        key = meta["payload_sha256"][7:]
        pkg.require(HEX.fullmatch(key) and pkg.digest(data) == meta["payload_sha256"],
                    "candidate-integrity-mismatch")
        decoded, actual = pkg.decode(raw,meta["source_sha"])
        pkg.require(decoded==meta and actual==data and 0<len(bundle)<=BUNDLE_LIMIT,
                    "candidate-integrity-mismatch")
        before = self.current()
        if before and before["current"] == key:
            return "already-current"
        pkg.require(not before or before["blocked"]!=key,"failed-component-generation-held")
        dest = self.path/key
        if not dest.exists() and not dest.is_symlink():
            with tempfile.TemporaryDirectory(prefix=".slot-",dir=self.path) as name:
                tmp = Path(name)/"generation"
                tmp.mkdir(mode=0o700)
                for filename,content in ((NAMES[0],raw),(NAMES[1],bundle),("source.py",data),
                                         ("receipt.json",canonical({"schema":1,**meta,
                                           "package_sha256":pkg.digest(raw),"bundle_sha256":pkg.digest(bundle)}))):
                    atomic(tmp/filename,content,0o400)
                sync_dir(tmp)
                # A private store + exclusive lock fences other writers.
                pkg.require(not dest.exists() and not dest.is_symlink(),"slot-already-exists")
                os.rename(tmp,dest)
                sync_dir(self.path)
        self.slot(key)
        checkpoint("slot-durable")
        pkg.require(self.current()==before,"pointer-changed")
        new={"schema":1,"current":key,"previous":before["current"] if before else None,"blocked":None}
        atomic(self.path/"current.json",canonical(new),0o400,replace=before is not None)
        checkpoint("pointer-durable")
        pkg.require(self.current()==new,"pointer-unverified")
        return "activated"

    def rollback(self, failed_key):
        """Only verified immediate predecessor; no runtime or arbitrary slot."""
        before=self.current()
        pkg.require(before and before["current"]==failed_key and
                    before["previous"] is not None,"rollback-predecessor-unverified")
        self.slot(before["previous"])
        self.slot(failed_key)
        new={"schema":1,"current":before["previous"],"previous":failed_key,"blocked":failed_key}
        atomic(self.path/"current.json",canonical(new),0o400,replace=True)
        pkg.require(self.current()==new,"rollback-pointer-unverified")
        return "rolled-back"


def reconcile_locked(store, component, observe, select, expected=None):
    old = store.current()
    _, wanted = observe(component)
    pkg.require(expected is None or expected==wanted,"component-source-superseded")
    if old and "sha256:"+old["current"] == wanted:
        return "already-current", wanted
    pkg.require(not old or not old["blocked"] or "sha256:"+old["blocked"]!=wanted,
                "failed-component-generation-held")
    built = select(wanted)
    pkg.require(built[0]["payload_sha256"] == wanted and
                observe(component)[1] == wanted,"desired-component-changed")
    return store.install(*built), wanted


def reconcile(store, component, observe=desired, select=candidate):
    with store.lock():
        return reconcile_locked(store,component,observe,select)


class DeploymentBlocked(pkg.Blocked):
    def __init__(self,line):
        pkg.require(LEGACY_BLOCKED.fullmatch(line),"staging-deploy-unverified")
        self.line=line
        super().__init__("legacy-staging-gate-blocked")


def deploy_staging(store,component,expected,image,vault,observe=desired,runner=subprocess.run,select=candidate):
    """Fixed staging-only deploy adapter; keeps the same legacy wrapper gates.
    Not called by the timer. The caller must pass the exact admitted digest
    and component; no arbitrary command/path/production argument is accepted.
    """
    pkg.require(component==pkg.COMPONENT and pkg.HASH.fullmatch(expected) and
                pkg.HASH.fullmatch(image) and VAULT.fullmatch(vault),"deploy-arguments-invalid")
    with store.lock():
        # A normal protected source delivery need not wait for the timer.
        # Only the exact admitted current component can be pulled on demand;
        # unavailable/signature-invalid packages stop before any game code.
        reconcile_locked(store,component,observe,select,expected)
        pointer=store.current()
        pkg.require(pointer and "sha256:"+pointer["current"]==expected,
                    "signed-component-not-current")
        receipt=store.slot(pointer["current"])
        pkg.require(receipt["payload_sha256"]==expected,"signed-component-not-current")
        script=store.path/pointer["current"]/"source.py"
        result=runner(["/usr/bin/python3","-I",str(script),"deploy",image,vault,"staging"],
                      env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C.UTF-8"},
                      capture_output=True,text=True,timeout=390)
        marker="CHRONICLES_API_OCI_STAGING_SMOKE_OK digest="+image
        lines=result.stdout.splitlines()
        if result.returncode!=0:
            reasons=[line for line in (result.stdout+"\n"+result.stderr).splitlines()
                     if LEGACY_BLOCKED.fullmatch(line)]
            if len(reasons)==1:
                raise DeploymentBlocked(reasons[0])
        pkg.require(result.returncode==0 and lines and lines[-1]==marker and
                    store.current()==pointer,"staging-deploy-unverified")
        return marker


def bounded_reason(exc):
    reason=str(exc) if isinstance(exc,pkg.Blocked) else ""
    return reason if re.fullmatch(r"[a-z0-9-]{1,80}",reason) else "unclassified-stop"


def publish_status(records):
    # This separate directory exposes only public Git SHAs/status to the
    # existing unprivileged OCI observation path, never the private store.
    trusted_path(STATUS,0,0o755,directory=True)
    target=STATUS/"receipt.json"
    exists=target.exists() or target.is_symlink()
    if exists:
        trusted_path(target,0,0o644)
    raw=canonical({"schema":1,"environment":"staging","runtime_mutation":False,
                   "observed_at":datetime.now(timezone.utc).isoformat(),"components":records})
    atomic(target,raw,0o644,replace=exists)


def main():
    pkg.require(os.geteuid()==0 and sys.argv[1:]==["reconcile"],"owner-bootstrap-required")
    os.umask(0o077)
    records, failed = [], False
    for component in APPROVED:
        try:
            store=Store(ROOT/component,0)
            status,digest=reconcile(store,component)
            with store.lock():
                pointer=store.current()
                receipt=store.slot(pointer["current"])
                pkg.require(receipt["payload_sha256"]==digest,"status-pointer-changed")
            records.append({"component":component,"status":status,"payload":digest,
                            "source_sha":receipt["source_sha"]})
            print("A1_COMPONENT_RECONCILED component="+component+" status="+status+
                  " payload="+digest+" runtime_mutation=false")
        except Exception as exc:
            failed=True
            records.append({"component":component,"status":"blocked","reason":bounded_reason(exc)})
    publish_status(records)
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("A1_COMPONENT_RECONCILE_BLOCKED reason="+bounded_reason(exc),file=sys.stderr)
        raise SystemExit(1) from None
