"""Hash-only provider custody receipt on the existing staging owner issue.

The uninstalled controller records a successful create before its next
mutation. GitHub Actions bot identity, exact run/owner request provenance and
unchanged comment bytes are mandatory. Never store provider IDs, tokens, URIs
or bundle bytes in the public issue. Missing or edited evidence fails closed.
No CLI, live workflow or additional credential is introduced by this module.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re

import project_registered_backend as backend
import project_onboarding as onboarding
import staging_dispatch as dispatch

BOT_ID = 41898282
BOT = "github-actions[bot]"
WORKFLOW = ".github/workflows/project-registered-backend-prepare.yml"
ACTION = "backend-prepare"
MARKER = "SHADOWOPS_REGISTERED_BACKEND_RECEIPT_V1"
HEX = re.compile(r"[a-f0-9]{64}\Z")
TUNNEL_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
VAULT_ID = re.compile(r"ocid1\.vaultsecret\.[a-z0-9.-]{1,250}\Z")
LINE = re.compile(
    MARKER + r" project=([a-z][a-z0-9-]{1,39}) kind=(tunnel|vault) resource_sha256=([a-f0-9]{64})"
    r" request_id=([1-9][0-9]{0,18}) run_id=([1-9][0-9]{0,18})"
    r" infra_sha=([a-f0-9]{40}) source_sha=([a-f0-9]{40})\Z")
MAX_PAGES = 30


class JournalBlocked(ValueError):
    pass


def require(condition):
    if not condition:
        raise JournalBlocked("registered provider receipt unverified")


def valid_id(kind, resource):
    pattern = {"tunnel": TUNNEL_ID, "vault": VAULT_ID}.get(kind)
    return pattern is not None and isinstance(resource, str) and pattern.fullmatch(resource) is not None


def resource_hash(project, kind, resource):
    require(isinstance(project,str) and backend.SLUG.fullmatch(project) and valid_id(kind,resource))
    return hashlib.sha256(("shadowops-registered-provider-v1\0" + project + "\0" + kind
                            + "\0" + resource).encode()).hexdigest()


def bot(user):
    return isinstance(user,dict) and (user.get("id"),user.get("login"),user.get("type")) == (BOT_ID,BOT,"Bot")


def moment(value):
    try:
        time = dt.datetime.fromisoformat(value.replace("Z","+00:00"))
        require(time.tzinfo is not None)
        return time
    except (AttributeError,TypeError,ValueError):
        raise JournalBlocked("registered provider receipt timestamp unverified") from None


def body(project, kind, digest, request, run, infra, source):
    line = (f"{MARKER} project={project} kind={kind} resource_sha256={digest} "
            f"request_id={request} run_id={run} infra_sha={infra} source_sha={source}")
    require(LINE.fullmatch(line))
    return line


class Journal:
    def __init__(self, project, env, *, root=onboarding.ROOT, call=dispatch.gh, now=None, read_only=False):
        backend.target(project,root)
        dispatch.check_context(env,"workflow_dispatch")
        require(env.get("GITHUB_ACTOR")==BOT and env.get("GITHUB_TRIGGERING_ACTOR")==BOT)
        require(type(read_only) is bool)
        self.project,self.call=project,call
        self.read_only=read_only
        self.clock=now or (lambda:dt.datetime.now(dt.timezone.utc))
        self.issue,self.request,self.run,self.infra,self.source=(env.get(key,"") for key in
            ("DISPATCH_ISSUE","REQUEST_ID","GITHUB_RUN_ID","INFRA_SHA","SOURCE_SHA"))
        require(all(dispatch.NUMBER.fullmatch(value) for value in (self.issue,self.request,self.run))
                and self.infra==env["GITHUB_SHA"] and dispatch.SHA.fullmatch(self.source))
        self.prefix=f"repos/{dispatch.REPO}"
        self.issue_url=f"https://api.github.com/{self.prefix}/issues/{self.issue}"
        self.comments=f"{self.prefix}/issues/{self.issue}/comments"
        self._issue()
        if not read_only:
            self._origin(self.request,self.run,self.infra,self.source,current=True)

    def _api(self,*args):
        try:
            return self.call(*args)
        except Exception:
            raise JournalBlocked("registered provider receipt request failed; inspect before retry") from None

    def _issue(self):
        issue=self._api(f"{self.prefix}/issues/{self.issue}")
        require(isinstance(issue,dict) and str(issue.get("number"))==self.issue
                and issue.get("state")=="open" and "pull_request" not in issue
                and issue.get("author_association")=="OWNER" and dispatch.owner(issue.get("user",{})))

    def _origin(self,request,run,infra,source,*,current=False):
        owner=self._api(f"{self.prefix}/issues/comments/{request}")
        require(isinstance(owner,dict) and owner.get("id")==int(request)
                and owner.get("issue_url")==self.issue_url
                and owner.get("author_association")=="OWNER" and dispatch.owner(owner.get("user",{}))
                and owner.get("created_at")==owner.get("updated_at")
                and owner.get("body")==f"/shadowops staging {ACTION} {self.project} {infra} {source}")
        started=self._api(f"{self.prefix}/actions/runs/{run}")
        require(isinstance(started,dict) and started.get("id")==int(run)
                and type(started.get("run_attempt")) is int and started["run_attempt"]==1
                and started.get("event")=="workflow_dispatch" and started.get("path")==WORKFLOW
                and started.get("display_title")==f"Registered backend prepare {self.project} {request}"
                and started.get("head_branch")=="main" and started.get("head_sha")==infra
                and started.get("repository",{}).get("id")==dispatch.REPO_ID
                and started.get("head_repository",{}).get("id")==dispatch.REPO_ID
                and bot(started.get("actor")) and bot(started.get("triggering_actor"))
                and started.get("status") in (("in_progress",) if current else ("in_progress","completed")))
        requested,created=moment(owner.get("created_at")),moment(started.get("created_at"))
        require(dt.timedelta(0)<=created-requested<=dt.timedelta(hours=2) and created<=self.clock())
        if current:
            require(dt.timedelta(0)<=self.clock()-requested<=dt.timedelta(hours=2)
                    and self._api(f"{self.prefix}/git/ref/heads/main")["object"]["sha"]==infra)
        return requested,created

    def _validate(self,comment):
        require(isinstance(comment,dict) and bot(comment.get("user"))
                and type(comment.get("id")) is int and dispatch.NUMBER.fullmatch(str(comment["id"]))
                and comment.get("issue_url")==self.issue_url
                and comment.get("created_at")==comment.get("updated_at"))
        app=comment.get("performed_via_github_app")
        require(app is None or isinstance(app,dict) and app.get("slug")=="github-actions")
        match=LINE.fullmatch(comment.get("body",""))
        require(match is not None)
        project,kind,digest,request,run,infra,source=match.groups()
        require(project==self.project)
        requested,started=self._origin(request,run,infra,source)
        posted=moment(comment.get("created_at"))
        # Historical evidence is not invalidated by an unrelated main advance.
        # It must belong to the exact original admitted request and run.
        require(started<=posted<=self.clock() and posted-requested<=dt.timedelta(hours=2))
        return kind,digest

    def lookup(self):
        self._issue()
        found={}
        complete=False
        seen=set()
        for number in range(1,MAX_PAGES+1):
            page=self._api(self.comments+f"?per_page=100&page={number}")
            require(isinstance(page,list) and len(page)<=100)
            for comment in page:
                require(isinstance(comment,dict) and type(comment.get("id")) is int
                        and comment["id"] not in seen)
                seen.add(comment["id"])
                line=comment.get("body","")
                # Ignore public external comments, even those copying the marker.
                if not bot(comment.get("user")) or not isinstance(line,str) or not line.startswith(
                        MARKER+" project="+self.project+" "):
                    continue
                # Verify the exact immutable item again independently of list output.
                require(type(comment.get("id")) is int and dispatch.NUMBER.fullmatch(str(comment["id"])))
                exact=self._api(f"{self.prefix}/issues/comments/{comment['id']}")
                require(isinstance(exact,dict) and all(exact.get(key)==comment.get(key)
                        for key in ("id","body","issue_url","created_at","updated_at"))
                        and bot(exact.get("user")))
                kind,digest=self._validate(exact)
                require(kind not in found)
                found[kind]=digest
            if len(page)<100:
                complete=True
                break
        require(complete)
        return found

    def record(self,kind,resource,*,fence):
        require(not self.read_only)
        digest=resource_hash(self.project,kind,resource)
        self._origin(self.request,self.run,self.infra,self.source,current=True)
        existing=self.lookup()
        if kind in existing:
            require(existing[kind]==digest)
            fence()
            return
        fence()
        line=body(self.project,kind,digest,self.request,self.run,self.infra,self.source)
        result=self._api("--method","POST",self.comments,"-f","body="+line)
        require(isinstance(result,dict) and type(result.get("id")) is int
                and dispatch.NUMBER.fullmatch(str(result["id"])))
        observed=self._api(f"{self.prefix}/issues/comments/{result['id']}")
        require(isinstance(observed,dict) and observed.get("body")==line
                and observed.get("id")==result["id"] and self._validate(observed)==(kind,digest))
        # Verify the full ledger again, including absence of a duplicate.
        require(self.lookup().get(kind)==digest)
        fence()
