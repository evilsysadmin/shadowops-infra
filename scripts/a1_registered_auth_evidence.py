"""Fresh, signed successful browser evidence for the registered staging gate.

The private host issues a challenge only after independently projecting the
exact expected runtime and checking its durable journal. The fixed protected
main browser workflow signs canonical metadata only after the actual synthetic
journey succeeds. Missing/failed/ambiguous authentication never grants rollback.
"""
from __future__ import annotations
import base64
import datetime as dt
import json
import re
import secrets
import time
import urllib.error
import urllib.request

import project_registered_backend as backend

import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_release_adapter as adapter

SIGNER="evilsysadmin/shadowops-infra/.github/workflows/a1-registered-auth-evidence.yml"
TTL=dt.timedelta(minutes=20)
PHASES=("predecessor-verified","committed","rolled-back")
LIMIT=2048
TOKEN=re.compile(r"[A-Za-z0-9_-]{1,950}\Z")
HEX=re.compile(r"[a-f0-9]{64}\Z")
SHORT=re.compile(r"[a-f0-9]{16}\Z")
FIELDS=("schema","environment","lane","transaction","phase","release","frontend_sha",
        "frontend_release","infra_sha","nonce","issued_at","expires_at")


def require(ok,reason="registered-auth-challenge-unverified"):
    pkg.require(ok,reason)


def iso(value):
    require(isinstance(value,dt.datetime) and value.tzinfo==dt.timezone.utc)
    return value.isoformat(timespec="seconds").replace("+00:00","Z")


def utc(value):
    require(isinstance(value,str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",value))
    found=dt.datetime.fromisoformat(value.replace("Z","+00:00"))
    require(iso(found)==value)
    return found


def checked(row):
    require(gate.keys(row,FIELDS) and type(row["schema"]) is int and row["schema"]==1
            and row["environment"]=="staging" and row["lane"] in adapter.LANES
            and row["phase"] in PHASES and isinstance(row["transaction"],str) and HEX.fullmatch(row["transaction"])
            and isinstance(row["nonce"],str) and HEX.fullmatch(row["nonce"])
            and all(isinstance(row[k],str) and pkg.SHA.fullmatch(row[k]) for k in ("infra_sha","frontend_sha")))
    release=row["release"]
    require(gate.keys(release,("source_sha","image_digest")) and isinstance(release["source_sha"],str)
            and pkg.SHA.fullmatch(release["source_sha"]) and isinstance(release["image_digest"],str)
            and pkg.HASH.fullmatch(release["image_digest"]))
    if row["lane"]=="registered-tactics":
        require(isinstance(row["frontend_release"],str) and SHORT.fullmatch(row["frontend_release"]))
    else:
        require(row["frontend_release"]==row["frontend_sha"])
    issued=utc(row["issued_at"]);expires=utc(row["expires_at"])
    require(expires-issued==TTL)
    return row


def decode(raw):
    require(isinstance(raw,bytes) and 0<len(raw)<=LIMIT)
    row=checked(json.loads(raw,object_pairs_hook=pkg.unique))
    require(component.canonical(row)==raw)
    return row


def token(row):
    result=base64.urlsafe_b64encode(component.canonical(checked(row))).decode("ascii").rstrip("=")
    require(TOKEN.fullmatch(result))
    return result


def from_token(value):
    require(isinstance(value,str) and TOKEN.fullmatch(value))
    raw=base64.b64decode(value+"="*((-len(value))%4),altchars=b"-_",validate=True)
    row=decode(raw)
    require(token(row)==value)
    return row


def fresh(row,now):
    checked(row)
    require(isinstance(now,dt.datetime) and now.tzinfo==dt.timezone.utc
            and utc(row["issued_at"])<=now<utc(row["expires_at"]),"registered-auth-challenge-expired")


def expected_release(tx,phase):
    require(phase in PHASES)
    return tx["candidate" if phase=="committed" else "predecessor"]


def public_release(release):
    gate.release(release)
    return {k:release[k] for k in ("source_sha","image_digest")}


def matches(row,tx,phase,infra):
    tx=gate.checked_transaction(tx)
    require(checked(row)["lane"]==tx["lane"] and row["transaction"]==tx["id"] and row["phase"]==phase
            and row["release"]==public_release(expected_release(tx,phase)) and row["infra_sha"]==infra)


def journal_phase(journal,tx,phase):
    state=journal.load()
    active=state["active"]
    if phase=="predecessor-verified":
        require(active is None,"registered-auth-active-intent")
        journal._check_lineage(state,tx)
    else:
        require(active is not None and active["transaction"]==tx,"registered-auth-active-intent")
        if phase=="committed":
            require(active["phase"] in ("applying","awaiting-verification"),"registered-auth-phase-invalid")
        else:
            require(active["phase"] in ("applying","awaiting-verification","rolling-back"),"registered-auth-phase-invalid")


def path_for(store,lane,phase):
    require(lane in adapter.LANES and phase in PHASES)
    return store.path/("auth-"+lane+"-"+phase+".json")


def issue(journal,tx,phase,infra,frontend_sha,frontend_release,*,host_guard,projection,
          clock=lambda:dt.datetime.now(dt.timezone.utc),nonce=secrets.token_hex):
    """Fixed root caller supplies the same installed runtime projection guard.

    No remote browser waits while holding either guard. The public token is
    non-secret, and the private original is atomically retained for verification.
    """
    tx=gate.checked_transaction(tx)
    release=expected_release(tx,phase)
    with journal.store.lock(),host_guard():
        journal_phase(journal,tx,phase)
        require(projection(tx,release) is True,"registered-auth-projection-unverified")
        now=clock().replace(microsecond=0)
        row=checked({"schema":1,"environment":"staging","lane":tx["lane"],"transaction":tx["id"],
                     "phase":phase,"release":public_release(release),"infra_sha":infra,"frontend_sha":frontend_sha,
                     "frontend_release":frontend_release,"nonce":nonce(32),
                     "issued_at":iso(now),"expires_at":iso(now+TTL)})
        path=path_for(journal.store,tx["lane"],phase)
        exists=path.exists() or path.is_symlink()
        if exists:
            old=decode(component.read_file(path,journal.store.uid,LIMIT))
            # Same intent and still valid: idempotent redelivery of the
            # challenge. Changed Infra/representation selects a new nonce.
            if all(old[k]==row[k] for k in FIELDS if k not in ("nonce","issued_at","expires_at")):
                if utc(old["issued_at"])<=now<utc(old["expires_at"]):
                    return token(old)
        component.atomic(path,component.canonical(row),0o400,replace=exists)
        require(projection(tx,release) is True,"registered-auth-projection-unverified")
        return token(row)


def receipt(row):
    return component.canonical({"schema":1,"challenge":checked(row),"authenticated_journey":True})


def bundles(raw,get=component.read_public):
    value=json.loads(get("https://api.github.com/repos/"+component.REPO+
                         "/attestations/"+pkg.digest(raw)+"?per_page=5",5*component.BUNDLE_LIMIT),
                     object_pairs_hook=pkg.unique)
    rows=value.get("attestations")
    require(isinstance(rows,list) and 0<len(rows)<=5,"registered-auth-signature-missing")
    out=[]
    for row in rows:
        require(isinstance(row,dict) and isinstance(row.get("bundle"),dict))
        out.append(component.canonical(row["bundle"]))
    result=b"".join(out)
    require(len(result)<=component.BUNDLE_LIMIT)
    return result


def verify(journal,tx,phase,infra,*,projection,clock=lambda:dt.datetime.now(dt.timezone.utc),
           fetch=bundles,verify_signed=component._verify_blob_provenance):
    """Called under the common gate and registered host guards.

    A receipt can only be reconstructed from the root-owned challenge; no
    runner-supplied JSON, user subject or secrets are accepted. Projection is
    independently checked before and after the network signature verification.
    """
    tx=gate.checked_transaction(tx)
    journal_phase(journal,tx,phase)
    path=path_for(journal.store,tx["lane"],phase)
    raw=component.read_file(path,journal.store.uid,LIMIT)
    row=decode(raw);matches(row,tx,phase,infra);fresh(row,clock())
    release=expected_release(tx,phase)
    require(projection(tx,release) is True,"registered-auth-projection-unverified")
    subject=receipt(row)
    require(verify_signed(subject,fetch(subject),infra,SIGNER) is True,
            "registered-auth-signature-unverified")
    fresh(row,clock())
    require(component.read_file(path,journal.store.uid,LIMIT)==raw and projection(tx,release) is True,
            "registered-auth-projection-changed")
    journal_phase(journal,tx,phase)
    return gate.expected_receipt(tx,phase)


def definite_local_failure(project,root,tx,*,identity=adapter.exact_running_identity,
                           opener=None,pause=time.sleep):
    """Only explicit repeated refusal from the exact private running candidate.

    A generic edge 503, timeout, DNS error, crash/unknown identity, unhealthy
    predecessor or failed browser proof alone cannot grant rollback.
    """
    tx=gate.checked_transaction(tx)
    require(project==adapter.LANES[tx["lane"]])
    candidate=tx["candidate"]
    spec=backend.target(project,root)
    opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),backend.NoRedirect())
    def observe(path,status,expected):
        require(path in ("/api/release","/api/ready"))
        url="http://127.0.0.1:"+str(spec["loopback_port"])+path
        req=urllib.request.Request(url,method="GET",headers={"Accept":"application/json","Cache-Control":"no-cache"})
        try:
            try:reply=opener.open(req,timeout=3)
            except urllib.error.HTTPError as error:reply=error
            with reply:
                raw=reply.read(4097)
                value=json.loads(raw,object_pairs_hook=pkg.unique)
                require(reply.status==status and len(raw)<=4096
                    and reply.headers.get("Content-Type","").split(";",1)[0].strip()=="application/json"
                    and reply.headers.get("Cache-Control")=="no-store" and value==expected
                    and all(type(value[k]) is type(v) for k,v in expected.items()),
                    "registered-local-failure-unverified")
        except Exception:
            raise pkg.Blocked("registered-local-failure-unverified") from None
    exact=identity(spec,candidate)
    wanted={"service":spec["audience"]+"-api","environment":"staging","source_sha":candidate["source_sha"]}
    for attempt in range(2):
        observe("/api/release",200,wanted)
        observe("/api/ready",503,{"ok":False})
        require(identity(spec,candidate)==exact,"registered-candidate-changed")
        if attempt==0:pause(5)
    observe("/api/release",200,wanted)
    require(identity(spec,candidate)==exact,"registered-candidate-changed")
    return {"transaction":tx["id"],"release":candidate,"outcome":"candidate-failed",
            "authenticated_journey":False,"health":False}
