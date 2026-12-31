"""Private, create-only bridge from the registered staging Vault to Tactical Pages.

Called only after the owner-controlled exact DNS admission and source package
fence. Never return credentials as workflow output or log actual response data.
"""
from __future__ import annotations

import base64
import hmac
import json
import urllib.request
import uuid

import project_registered_backend as backend
import tactical_staging_publish as pages

PROJECT = "tactical-shadowops"
HOST = "https://tactical-api-staging.shadowops.dpdns.org"
MAX_PAYLOAD = 16384


class Blocked(ValueError):
    pass


def require(ok, stage):
    if not ok:
        raise Blocked(stage)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "custody-invalid")
        result[key] = value
    return result


def read_credential(vault, owned, fence):
    """Read only the already-owned, exact staging secret; no create/rotation."""
    require(vault.project == PROJECT and isinstance(owned, str), "custody-unverified")
    try:
        fence()
        vault._row(owned)
        observed = vault.reader.get_secret_bundle_by_name(
            secret_name=vault.spec["vault_secret"], vault_id=vault.vault, stage="CURRENT").data
        require(observed.secret_id == owned, "custody-unverified")
        encoded = observed.secret_bundle_content.content
        require(isinstance(encoded, str) and 0 < len(encoded) <= 22000, "custody-invalid")
        raw = base64.b64decode(encoded, validate=True)
        require(0 < len(raw) <= MAX_PAYLOAD, "custody-invalid")
        bundle = json.loads(raw, object_pairs_hook=unique)
        backend.runtime_env(PROJECT, bundle, root=vault.root)
        vault._row(owned)
        fence()
        return bundle["save_service_credential"]
    except Exception:
        raise Blocked("custody-unverified") from None


def verify_origin(credential, *, opener=None, make_uuid=uuid.uuid4):
    """Prove the live backend accepts custody without touching any player save."""
    require(isinstance(credential, str) and backend.SAVE_CREDENTIAL.fullmatch(credential),
            "credential-invalid")
    subject = make_uuid()
    require(isinstance(subject, uuid.UUID) and subject.version == 4, "probe-subject-invalid")
    transport = opener or urllib.request.build_opener(
        urllib.request.ProxyHandler({}), backend.NoRedirect())
    try:
        request = urllib.request.Request(HOST + "/api/save", method="GET",
            headers={"Authorization": "Bearer " + credential,
                     "X-Tactical-Subject": str(subject), "Accept": "application/json",
                     "Cache-Control": "no-cache", "User-Agent": "ShadowOps-Tactical-Edge/1.0"})
        with transport.open(request, timeout=12) as response:
            require(response.status == 200 and
                    response.headers.get("Cache-Control") == "no-store" and
                    response.headers.get("X-Content-Type-Options") == "nosniff" and
                    response.headers.get("Content-Type","").split(";",1)[0].strip() == "application/json",
                    "origin-proof-unverified")
            raw = response.read(257)
        require(0 < len(raw) <= 256, "origin-proof-unverified")
        result = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(result, dict) and set(result) == {"status", "revision"}
                and result["status"] == "empty" and type(result["revision"]) is int
                and result["revision"] == 0, "origin-proof-unverified")
        return True
    except Exception:
        raise Blocked("origin-proof-unverified") from None


def bind(client, *, source, credential, custody, fence, origin=verify_origin):
    """Bind the one secret once on the owned staging Pages project.

    A previously present binding is not overwritten blindly. Its value is
    masked by the provider, so authenticated browser proof is still required.
    """
    require(isinstance(credential, str) and backend.SAVE_CREDENTIAL.fullmatch(credential),
            "credential-invalid")
    def inspect():
        inventory = pages.readiness.inspect(client)
        require(inventory["domain"] == inventory["dns"] == "present", "pages-routing-unverified")
        project = pages.require_existing_binding(pages.require_private(client))
        pages.audit_canonical_release(client, source)
        pages.smoke_guest(aliases=pages.actual_alias_hosts(project))
        deployment = project.get("canonical_deployment", {})
        ident = deployment.get("id")
        require(isinstance(ident, str) and pages_inventory_id(ident), "pages-canonical-unverified")
        return project, ident

    try:
        fence()
        project, predecessor = inspect()
        require(origin(credential) is True, "origin-proof-unverified")
        # Never pass a different or newly rotated credential to the provider.
        require(hmac.compare_digest(credential, custody()), "custody-changed")
        fence()
        fresh, observed = inspect()
        require(observed == predecessor, "pages-canonical-changed")
        config = fresh["deployment_configs"]["production"]["env_vars"]
        if pages.SAVE_KEY in config:
            return {"binding": "present", "writes": 0, "authenticated_verified": False, "canonical_id":predecessor}
        require(set(config) == {pages.KEY}, "pages-binding-unverified")
        client.write("PATCH", pages.project_path(client), {
            "deployment_configs": {"production": {"env_vars": {
                pages.SAVE_KEY: {"type": "secret_text", "value": credential}
            }}}})
        # The provider must preserve the identity secret, fail-closed policy,
        # empty preview and exact previous deployment. No retry on ambiguity.
        current, current_id = inspect()
        require(current_id == predecessor and set(current["deployment_configs"]["production"]["env_vars"])
                == {pages.KEY, pages.SAVE_KEY}, "pages-readback-unverified")
        require(hmac.compare_digest(credential, custody()), "custody-changed")
        fence()
        return {"binding": "created", "writes": 1, "authenticated_verified": False, "canonical_id":predecessor}
    except Blocked:
        raise
    except Exception:
        raise Blocked("binding-unverified-inspect-before-retry") from None


def pages_inventory_id(value):
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


# Exact Docker build inputs from the signed server Dockerfile and workflow.
# The complete server subtree also captures Dockerfile-specific ignore rules,
# additions/deletions and future changed runtime dependencies.
API_TREE_PATHS={"server":("040000","tree"),".dockerignore":("100644","blob"),
                "src/operativeRoster.js":("100644","blob"),
                "src/operativeIdentity.js":("100644","blob"),
                ".github/workflows/api.yml":("100644","blob")}
# Optional only for historical pre-#1210 sources; compare presence and object.
API_OPTIONAL_TREE_PATHS={"src/campaignChapters.js":("100644","blob")}


def backend_lineage(call, backend_source, frontend_source):
    """Allow front-end progress without an unverified backend revision change."""
    import re
    from staging_dispatch import SHA
    require(all(isinstance(x,str) and SHA.fullmatch(x) for x in
                (backend_source,frontend_source)),"backend-lineage-unverified")
    if backend_source==frontend_source:return True
    prefix="repos/evilsysadmin/"+PROJECT
    compare=call(prefix+"/compare/"+backend_source+"..."+frontend_source+"?per_page=1")
    require(compare.get("status")=="ahead" and type(compare.get("ahead_by")) is int
            and compare["ahead_by"]>0 and compare.get("behind_by")==0
            and compare.get("base_commit",{}).get("sha")==backend_source
            and compare.get("merge_base_commit",{}).get("sha")==backend_source,
            "backend-lineage-unverified")
    def projection(source):
        result=call(prefix+"/git/trees/"+source+"?recursive=1")
        rows=result.get("tree")
        require(result.get("truncated") is False and isinstance(rows,list) and len(rows)<=15000,
                "backend-tree-unverified")
        seen={}
        for row in rows:
            require(isinstance(row,dict) and isinstance(row.get("path"),str),"backend-tree-unverified")
            path=row["path"]
            expected=API_TREE_PATHS.get(path,API_OPTIONAL_TREE_PATHS.get(path))
            if expected is None:continue
            require(path not in seen and (row.get("mode"),row.get("type"))==expected
                    and isinstance(row.get("sha"),str) and re.fullmatch(r"[a-f0-9]{40}",row["sha"]),
                    "backend-tree-unverified")
            seen[path]=row["sha"]
        require(set(API_TREE_PATHS)<=set(seen),"backend-tree-unverified")
        return seen
    require(projection(backend_source)==projection(frontend_source),"backend-contract-changed")
    return True


def admitted(env, *, call=None, now=None, ancestry=None):
    """Owner-only staging command, exact current main and prior DNS success."""
    import datetime as dt
    import re
    import staging_dispatch as dispatch
    import project_registered_backend_journal as journal
    call = call or dispatch.gh
    dispatch.check_context(env, "workflow_dispatch")
    request, issue, infra, source, dns_run = (env.get(k,"") for k in
        ("REQUEST_ID","DISPATCH_ISSUE","INFRA_SHA","SOURCE_SHA","DNS_RUN_ID"))
    require(all(dispatch.NUMBER.fullmatch(v) for v in (request,issue,dns_run))
            and infra == env["GITHUB_SHA"] and dispatch.SHA.fullmatch(source)
            and env.get("PROJECT") == PROJECT and env.get("SHADOWOPS_LOCKED_ONBOARDING_ENABLED") == "enabled"
            and env.get("GITHUB_ACTOR") == env.get("GITHUB_TRIGGERING_ACTOR") == journal.BOT,
            "owner-admission")
    prefix = "repos/" + dispatch.REPO
    issue_url = f"https://api.github.com/{prefix}/issues/{issue}"
    current = call(prefix+"/issues/"+issue)
    require(current["state"] == "open" and "pull_request" not in current
            and current["author_association"] == "OWNER" and dispatch.owner(current["user"]), "owner-admission")
    def owner_comment(ident):
        c = call(prefix+"/issues/comments/"+ident)
        require(c["id"] == int(ident) and c["issue_url"] == issue_url
                and c["author_association"] == "OWNER" and dispatch.owner(c["user"])
                and c["created_at"] == c["updated_at"], "owner-admission")
        return c
    comment = owner_comment(request)
    require(comment["body"] == f"/shadowops staging backend-edge-bind {PROJECT} {infra} {source} {dns_run}",
            "owner-admission")
    instant = now or dt.datetime.now(dt.timezone.utc)
    require(dt.timedelta(0) <= instant-journal.moment(comment["created_at"]) <= dt.timedelta(hours=2),
            "owner-admission")
    require(call(prefix+"/git/ref/heads/main")["object"]["sha"] == infra,"infra-superseded")
    game = call("repos/evilsysadmin/"+PROJECT)
    require(game.get("id") == backend.target(PROJECT)["source_repository_id"] and
            game.get("full_name") == "evilsysadmin/"+PROJECT and game.get("private") is False
            and game.get("default_branch") == "main", "source-unverified")
    newest = call("repos/evilsysadmin/"+PROJECT+"/git/ref/heads/main")["object"]["sha"]
    # A queued/current *deployed* frontend can remain safe while newer art or
    # UX revisions enter main. Never allow a changed backend contract.
    require(backend_lineage(call,source,newest) is True,"source-superseded")
    run = call(prefix+"/actions/runs/"+dns_run)
    match = re.fullmatch(r"Registered backend DNS tactical-shadowops ([1-9][0-9]{0,18})",run.get("display_title",""))
    old = run.get("head_sha","")
    require(match is not None and run.get("id") == int(dns_run) and run.get("status") == "completed"
            and run.get("conclusion") == "success" and type(run.get("run_attempt")) is int
            and run["run_attempt"] == 1 and run.get("event") == "workflow_dispatch"
            and run.get("path") == ".github/workflows/project-registered-backend-dns.yml"
            and run.get("head_branch") == "main" and dispatch.SHA.fullmatch(old)
            and run.get("repository",{}).get("id") == dispatch.REPO_ID
            and run.get("head_repository",{}).get("id") == dispatch.REPO_ID
            and journal.bot(run.get("actor")) and journal.bot(run.get("triggering_actor")), "dns-run-unverified")
    prior = owner_comment(match.group(1))
    pattern = re.escape(f"/shadowops staging backend-dns-recover {PROJECT} {old} ")+r"([0-9a-f]{40}) [1-9][0-9]{0,18}"
    original = re.fullmatch(pattern,prior["body"])
    require(original is not None
            and journal.moment(prior["created_at"]) <= journal.moment(run["created_at"])
            <= journal.moment(run["updated_at"]) <= instant
            and instant-journal.moment(run["updated_at"]) <= dt.timedelta(days=7), "dns-request-unverified")
    if ancestry is None:
        def ancestry(a,b):
            if a==b:return True
            row=call(prefix+"/compare/"+a+"..."+b+"?per_page=1")
            return (row.get("status")=="ahead" and type(row.get("ahead_by")) is int
                    and row["ahead_by"]>0 and row.get("behind_by")==0
                    and row.get("base_commit",{}).get("sha")==a
                    and row.get("merge_base_commit",{}).get("sha")==a)
    require(ancestry(old,infra) is True,"dns-source-unverified")
    require(backend_lineage(call,original.group(1),source) is True,"backend-lineage-unverified")
    jobs = call(prefix+"/actions/runs/"+dns_run+"/jobs?per_page=100")
    rows = jobs.get("jobs")
    require(isinstance(rows,list) and jobs.get("total_count") == len(rows) and len(rows)<100,
            "dns-jobs-unverified")
    actual = [r for r in rows if r.get("name") == "dns"]
    require(len(actual)==1 and actual[0].get("run_id")==int(dns_run) and
            actual[0].get("status") == "completed" and actual[0].get("conclusion") == "success",
            "dns-run-unverified")
    return request,infra,source,dns_run


def operate(env):
    import oci
    from oci_control_plane import config_from_env
    import project_registered_backend_dns as dns
    import project_registered_backend_journal as journal
    import project_registered_backend_provider as provider
    expected = admitted(env)
    _,_,source,_ = expected
    ledger = journal.Journal(PROJECT,env,read_only=True)
    receipts = ledger.lookup()
    require(set(receipts)=={"tunnel","vault"},"custody-unverified")
    def fence():
        require(admitted(env)==expected and ledger.lookup()==receipts,"admission-changed")
    # Read-only provider evidence and backend guest denial after prior DNS success.
    cloud = provider.Client(env["CLOUDFLARE_ACCOUNT_ID"],env["CLOUDFLARE_API_TOKEN"])
    tunnel = provider.Tunnel(PROJECT,cloud)
    owned_tunnel = tunnel.resolve_owned(receipts["tunnel"])
    require(owned_tunnel is not None,"tunnel-unverified")
    dns.healthy(tunnel,owned_tunnel)
    require(dns.exact_record(tunnel,tunnel.zone(),owned_tunnel) is not None
            and dns.probe(tunnel.host) is True,"dns-unverified")
    vault = provider.Vault(PROJECT,oci,config_from_env(oci,env))
    owned = vault.resolve_owned(receipts["vault"])
    require(owned is not None,"custody-unverified")
    def custody():return read_credential(vault,owned,fence)
    credential = custody()
    result=bind(pages.Client(env),source=source,credential=credential,custody=custody,fence=fence)
    return result,expected


def save_pin(env, result, expected):
    """Only deployment metadata in the private job directory, never a secret."""
    import os
    from pathlib import Path
    path=Path(env["RUNNER_TEMP"])/"tactical-relay-admission.json"
    require(pages_inventory_id(result.get("canonical_id")),"pages-canonical-unverified")
    with path.open("x",encoding="utf-8") as file:
        os.chmod(path,0o400)
        json.dump({"canonical_id":result["canonical_id"],"request":list(expected)},file)


def recheck_publish(env, *, admit=admitted, make_client=pages.Client):
    """The same canonical deployment still owns the pinned source: no downgrade."""
    from pathlib import Path
    path=Path(env["RUNNER_TEMP"])/"tactical-relay-admission.json"
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=1024,"relay-pin-unverified")
    pin=json.loads(path.read_bytes(),object_pairs_hook=unique)
    expected=admit(env)
    require(isinstance(pin,dict) and set(pin)=={"canonical_id","request"} and
            pin["request"]==list(expected) and pages_inventory_id(pin["canonical_id"]),"relay-pin-unverified")
    client=make_client(env)
    project=pages.require_existing_binding(pages.require_private(client))
    pages.audit_canonical_release(client,expected[2])
    require(project.get("canonical_deployment",{}).get("id")==pin["canonical_id"] and
            set(project["deployment_configs"]["production"]["env_vars"])=={pages.KEY,pages.SAVE_KEY},
            "pages-canonical-changed")
    require(admit(env)==expected,"admission-changed")
    return True


if __name__ == "__main__":
    import os
    import sys
    try:
        # The same script runs admission before artifact work, then rechecks
        # immediately before the single staging secret-text update.
        if sys.argv[1:] == ["admit"]:
            admitted(os.environ)
            print("REGISTERED_EDGE_BIND_ADMITTED staging=true writes=0")
        elif sys.argv[1:] == ["bind"]:
            result,expected = operate(os.environ)
            save_pin(os.environ,result,expected)
            state=result["binding"]
            require(state in ("created","present"),"binding-unverified")
            print("REGISTERED_EDGE_BIND_OK binding="+state+" staging=true authenticated_verified=false")
        elif sys.argv[1:] == ["publish-fence"]:
            require(recheck_publish(os.environ) is True,"pages-canonical-changed")
            print("REGISTERED_EDGE_BIND_PUBLISH_FENCED")
        else:
            raise Blocked("owner-admission")
    except Exception:
        print("REGISTERED_EDGE_BIND_BLOCKED inspect-before-retry",file=sys.stderr)
        raise SystemExit(1)
