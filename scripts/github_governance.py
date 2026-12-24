#!/usr/bin/env python3
"""Declarative GitHub governance for ShadowOps repositories.

Reconciles ONE ruleset per repository, identified by its managed name. Every other
ruleset and any classic branch protection is read and reported, never written:
GitHub aggregates rules, so an additional ruleset cannot weaken existing ones.

Commands: validate (offline), discover, audit, plan, verify (read-only), apply.
Contract and operator guide: docs/github-governance.md
"""
from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import hashlib
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / "config" / "github-governance" / "governance.yml"
API = "https://api.github.com"
ACTIONS_APP_ID = 15368
GATE = "shadowops-ci-gate"
GATE_STAGES = ("none", "shadow", "dual", "only")
MODES = ("audit", "enforce")
WRITE_TOKEN_ENV = "GITHUB_GOVERNANCE_TOKEN"
PR_EVENTS = ("pull_request", "pull_request_target")
NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}")
RULE_TYPES = {"block_deletion": bool, "block_force_push": bool, "require_pull_request": bool,
              "required_approvals": int, "strict_checks": bool}
MANAGED_TYPES = ("deletion", "non_fast_forward", "pull_request", "required_status_checks")
DISCOVERY_KEYS = ("sample_pull_requests", "required_streak", "minimum_pull_requests")


class GovernanceError(RuntimeError):
    """Expected failure; the message is safe for public logs."""


# --------------------------------------------------------------------------- config

class _StrictLoader(yaml.SafeLoader):
    """Safe loader that rejects duplicate keys instead of keeping the last one."""


def _mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise GovernanceError(f"duplicate YAML key: {key}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _keys(value, allowed, where, required=()):
    if not isinstance(value, dict):
        raise GovernanceError(f"{where}: expected a mapping")
    unknown = sorted(str(k) for k in value if k not in allowed)
    missing = sorted(k for k in required if k not in value)
    if unknown or missing:
        raise GovernanceError(f"{where}: unknown keys {unknown}, missing keys {missing}")
    return value


def _policy(value, where, base=None):
    """Validate a policy block and layer it over base: rules merge, lists replace."""
    value = _keys(value or {}, ("mode", "rules", "required_checks", "ci_gate"), where,
                  required=() if base else ("mode", "rules", "required_checks", "ci_gate"))
    rules = _keys(value.get("rules") or {}, RULE_TYPES, where + ".rules",
                  required=() if base else tuple(RULE_TYPES))
    for key, item in rules.items():
        if type(item) is not RULE_TYPES[key]:
            raise GovernanceError(f"{where}.rules.{key}: expected {RULE_TYPES[key].__name__}")
    policy = {**(base or {}), **value, "rules": {**(base or {}).get("rules", {}), **rules}}
    if policy["mode"] not in MODES:
        raise GovernanceError(f"{where}.mode: expected one of {MODES}")
    if policy["ci_gate"] not in GATE_STAGES:
        raise GovernanceError(f"{where}.ci_gate: expected one of {GATE_STAGES}")
    checks = policy["required_checks"]
    if not isinstance(checks, list) or any(
            not isinstance(c, str) or not c.strip() or c != c.strip() for c in checks):
        raise GovernanceError(f"{where}.required_checks: expected a list of exact check names")
    if len(set(checks)) != len(checks):
        raise GovernanceError(f"{where}.required_checks: duplicate check")
    if GATE in checks:
        raise GovernanceError(f"{where}.required_checks: use ci_gate to require {GATE}")
    if not 0 <= policy["rules"]["required_approvals"] <= 10:
        raise GovernanceError(f"{where}.rules.required_approvals: expected 0..10")
    if policy["rules"]["required_approvals"] and not policy["rules"]["require_pull_request"]:
        raise GovernanceError(f"{where}.rules: approvals need require_pull_request")
    return policy


def parse_config(text):
    try:
        raw = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as error:
        raise GovernanceError("invalid YAML: " + str(error).replace("\n", " ")) from None
    top = ("version", "owner", "managed_ruleset", "discovery", "defaults", "repositories", "excluded")
    _keys(raw, top, "config", required=top)
    if raw["version"] != 1:
        raise GovernanceError("config.version: only 1 is supported")
    if not isinstance(raw["owner"], str) or not NAME.fullmatch(raw["owner"]):
        raise GovernanceError("config.owner: invalid")
    if not isinstance(raw["managed_ruleset"], str) or not raw["managed_ruleset"].strip():
        raise GovernanceError("config.managed_ruleset: invalid")
    discovery = _keys(raw["discovery"], DISCOVERY_KEYS, "discovery", required=DISCOVERY_KEYS)
    if any(type(v) is not int for v in discovery.values()) or not (
            1 <= discovery["minimum_pull_requests"] <= discovery["required_streak"]
            <= discovery["sample_pull_requests"] <= 30):
        raise GovernanceError("discovery: need 1 <= minimum <= streak <= sample <= 30")
    defaults = _policy(raw["defaults"], "defaults")
    if defaults["mode"] != "audit":
        raise GovernanceError("defaults.mode: enforcement must be enabled per repository")
    if defaults["required_checks"]:
        raise GovernanceError("defaults.required_checks: check names are repository-specific")
    for section in ("repositories", "excluded"):
        if not isinstance(raw[section], dict):
            raise GovernanceError(f"{section}: expected a mapping")
        for name in raw[section]:
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise GovernanceError(f"{section}: invalid repository name")
    names = [n.lower() for s in ("repositories", "excluded") for n in raw[s]]
    if len(set(names)) != len(names):
        raise GovernanceError("a repository is declared twice")
    if any(not isinstance(r, str) or not r.strip() for r in raw["excluded"].values()):
        raise GovernanceError("excluded: every exclusion needs a reason")
    return {**raw, "defaults": defaults, "repositories": {
        name: _policy(value, f"repositories.{name}", defaults)
        for name, value in raw["repositories"].items()}}


def load_config(path):
    try:
        return parse_config(pathlib.Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise GovernanceError("cannot read the governance configuration") from None


def required_checks(policy):
    gate = policy["ci_gate"]
    if gate == "only":
        return [GATE]
    return sorted(policy["required_checks"]) + ([GATE] if gate == "dual" else [])


def desired_ruleset(config, policy):
    rules, wanted = [], policy["rules"]
    if wanted["block_deletion"]:
        rules.append({"type": "deletion"})
    if wanted["block_force_push"]:
        rules.append({"type": "non_fast_forward"})
    if wanted["require_pull_request"]:
        rules.append({"type": "pull_request", "parameters": {
            "required_approving_review_count": wanted["required_approvals"],
            "dismiss_stale_reviews_on_push": False,
            "require_code_owner_review": False,
            "require_last_push_approval": False,
            "required_review_thread_resolution": False}})
    checks = required_checks(policy)
    if checks:
        rules.append({"type": "required_status_checks", "parameters": {
            "strict_required_status_checks_policy": wanted["strict_checks"],
            "required_status_checks": [
                {"context": c, "integration_id": ACTIONS_APP_ID} for c in checks]}})
    return {"name": config["managed_ruleset"], "target": "branch", "enforcement": "active",
            "bypass_actors": [],
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "rules": rules}


# --------------------------------------------------------------------------- GitHub

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # Never forward the token; a renamed repository must be declared.


class GitHub:
    """Minimal API client. Mutations are impossible unless writable=True."""

    def __init__(self, token, writable=False):
        if not token:
            raise GovernanceError("a GitHub token is required in the environment")
        self._token, self._writable = token, writable
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _send(self, method, path, body=None):
        request = urllib.request.Request(
            API + path, method=method, data=None if body is None else json.dumps(body).encode(),
            headers={"Accept": "application/vnd.github+json", "Content-Type": "application/json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "github-governance",
                     "Authorization": "Bearer " + self._token})
        try:
            with self._opener.open(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            failure = GovernanceError(f"GitHub {method} {path.split('?')[0]}: HTTP {error.code}")
            failure.status = error.code
            raise failure from None
        except (OSError, ValueError):
            raise GovernanceError(f"GitHub {method} {path.split('?')[0]}: no valid response") from None

    def get(self, path):
        return self._send("GET", path)

    def pages(self, path):
        items = []
        for page in range(1, 21):
            batch = self.get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
            if not isinstance(batch, list):
                raise GovernanceError(f"GitHub GET {path.split('?')[0]}: unexpected payload")
            items += batch
            if len(batch) < 100:
                return items
        raise GovernanceError(f"GitHub GET {path.split('?')[0]}: too many pages")

    def query(self, text, variables):
        if not text.lstrip().startswith("query"):
            raise GovernanceError("only GraphQL queries are allowed")
        result = self._send("POST", "/graphql", {"query": text, "variables": variables})
        if result.get("errors") or not (result.get("data") or {}).get("repository"):
            raise GovernanceError("GitHub GraphQL query failed for " + variables["name"])
        return result["data"]["repository"]

    def write(self, method, path, body):
        if not self._writable or method not in ("POST", "PUT"):
            raise GovernanceError("write rejected: this client is read-only")
        return self._send(method, path, body)


# --------------------------------------------------------------------------- discovery

EVIDENCE_QUERY = """query($owner:String!,$name:String!,$base:String!,$sample:Int!){
 repository(owner:$owner,name:$name){
  pullRequests(first:$sample,states:MERGED,baseRefName:$base,orderBy:{field:CREATED_AT,direction:DESC}){
   nodes{number commits(last:1){nodes{commit{statusCheckRollup{contexts(first:100){totalCount nodes{
    __typename ... on CheckRun{name conclusion checkSuite{app{databaseId} workflowRun{event file{path}}}}
   }}}}}}}}}}"""
WORKFLOWS_QUERY = """query($owner:String!,$name:String!,$tree:String!){
 repository(owner:$owner,name:$name){object(expression:$tree){... on Tree{entries{
  name path object{... on Blob{text isTruncated}}}}}}}"""


def _trigger_problems(trigger, branch):
    """Why a pull_request trigger does not fire on every PR to the branch."""
    trigger = trigger or {}
    problems = []
    if trigger.get("paths") or trigger.get("paths-ignore"):
        problems.append("path_filtered")
    types = trigger.get("types")
    types = [types] if isinstance(types, str) else types
    if types and not {"opened", "synchronize"} <= set(types):
        problems.append("event_type_filtered")

    def listed(key):
        value = trigger.get(key) or []
        return [value] if isinstance(value, str) else [str(v) for v in value]
    include, ignore = listed("branches"), listed("branches-ignore")
    if (include and (any(p.startswith("!") for p in include)
                     or not any(fnmatch.fnmatchcase(branch, p) for p in include))
            or any(fnmatch.fnmatchcase(branch, p) for p in ignore)):
        problems.append("branch_filtered")
    return problems


def _job_pattern(job_id, job):
    name = str(job.get("name") or job_id)
    parts = re.split(r"\$\{\{.*?\}\}", name)
    pattern = ".+".join(re.escape(p) for p in parts)
    if len(parts) == 1 and (job.get("strategy") or {}).get("matrix"):
        pattern += r"(?: \(.+\))?"
    if job.get("uses"):
        pattern += r" / .+"
    return re.compile(pattern)


def parse_workflows(files, branch):
    """[(path, text)] -> PR jobs with a name pattern and their trigger problems."""
    jobs, unreadable = [], []
    for path, text in files:
        try:
            document = yaml.safe_load(text)
            triggers = document.get("on", document.get(True))  # YAML 1.1 reads on: as True.
            if isinstance(triggers, str):
                triggers = {triggers: None}
            elif isinstance(triggers, list):
                triggers = dict.fromkeys(triggers)
            events = [e for e in PR_EVENTS if e in triggers]
            if events:
                problems = min((_trigger_problems(triggers[e], branch) for e in events), key=len)
                jobs += [{"path": path, "pattern": _job_pattern(i, j), "problems": problems}
                         for i, j in document["jobs"].items()]
        except (yaml.YAMLError, AttributeError, TypeError, KeyError):
            unreadable.append(path)
    return jobs, unreadable


def parse_evidence(nodes):
    """GraphQL PR nodes -> newest-first [{number, checks: {name: [conclusion]}, truncated}]."""
    samples = []
    for node in nodes:
        commits = node["commits"]["nodes"]
        rollup = (commits[0]["commit"].get("statusCheckRollup") if commits else None) or {}
        contexts = rollup.get("contexts") or {"totalCount": 0, "nodes": []}
        checks = {}
        for item in contexts["nodes"]:
            suite = item.get("checkSuite") or {}
            run = suite.get("workflowRun") or {}
            if (item.get("__typename") == "CheckRun" and run.get("event") in PR_EVENTS
                    and (suite.get("app") or {}).get("databaseId") == ACTIONS_APP_ID):
                checks.setdefault(item["name"], []).append(item.get("conclusion"))
        samples.append({"number": node["number"], "checks": checks,
                        "truncated": contexts["totalCount"] > len(contexts["nodes"])})
    return samples


def assess_check(name, samples, jobs, discovery):
    """Reasons why requiring this check could block legitimate pull requests."""
    reasons = []
    recent = samples[:discovery["required_streak"]]
    seen = [s for s in recent if name in s["checks"]]
    if len(samples) < discovery["minimum_pull_requests"]:
        reasons.append("insufficient_history")
    if any(s["truncated"] for s in recent):
        reasons.append("evidence_truncated")
    if not seen:
        reasons.append("not_observed")
    elif len(seen) < len(recent):
        reasons.append("intermittent")
    if seen and not any("SUCCESS" in s["checks"][name] for s in seen):
        reasons.append("never_succeeded")
    producers = [j for j in jobs if j["pattern"].fullmatch(name)]
    if not producers:
        reasons.append("no_workflow_on_default_branch")
    elif len(producers) > 1:
        reasons.append("ambiguous_producer")
    else:
        reasons += producers[0]["problems"]
    return reasons


def discover(client, owner, name, branch, discovery):
    prs = client.query(EVIDENCE_QUERY, {"owner": owner, "name": name, "base": branch,
                                        "sample": discovery["sample_pull_requests"]})
    tree = client.query(WORKFLOWS_QUERY, {"owner": owner, "name": name,
                                          "tree": branch + ":.github/workflows"})
    files, unreadable = [], []
    for entry in (tree.get("object") or {}).get("entries", []):
        if entry["name"].endswith((".yml", ".yaml")):
            blob = entry.get("object") or {}
            if blob.get("isTruncated") or blob.get("text") is None:
                unreadable.append(entry["path"])
            else:
                files.append((entry["path"], blob["text"]))
    jobs, broken = parse_workflows(files, branch)
    samples = parse_evidence(prs["pullRequests"]["nodes"])
    return {"samples": samples, "jobs": jobs, "unreadable": unreadable + broken}


def assess_all(evidence, discovery):
    names = sorted({c for s in evidence["samples"] for c in s["checks"]})
    return {n: {"seen": sum(n in s["checks"] for s in evidence["samples"]),
                "sampled": len(evidence["samples"]),
                "reasons": assess_check(n, evidence["samples"], evidence["jobs"], discovery)}
            for n in names}


# --------------------------------------------------------------------------- live state

def read_live(client, owner, name, managed_name):
    base = f"/repos/{owner}/{name}"
    repo = client.get(base)
    if repo.get("full_name") != f"{owner}/{name}":
        raise GovernanceError(f"{name}: GitHub reports a different canonical name")
    if repo.get("private"):
        raise GovernanceError(f"{name}: private repositories are out of scope (public logs)")
    branch = repo["default_branch"]
    quoted = urllib.parse.quote(branch, safe="")
    branch_state = client.get(f"{base}/branches/{quoted}")
    classic = branch_state.get("protection") or {}
    listed = client.pages(f"{base}/rulesets?includes_parents=true")
    managed = [client.get(f"{base}/rulesets/{r['id']}") for r in listed if r["name"] == managed_name]
    effective = client.pages(f"{base}/rules/branches/{quoted}")
    return {"branch": branch, "archived": bool(repo.get("archived")), "managed": managed,
            "effective": effective,
            "other_rulesets": [{"name": r["name"], "enforcement": r["enforcement"], "target": r.get("target")}
                               for r in listed if r["name"] != managed_name],
            "classic_enabled": bool(classic.get("enabled")),
            "classic_checks": sorted((classic.get("required_status_checks") or {}).get("contexts") or [])}


def _contexts(rules):
    return {c["context"] for r in rules if r["type"] == "required_status_checks"
            for c in (r.get("parameters") or {}).get("required_status_checks", [])}


def preserved_checks(live):
    ids = {r["id"] for r in live["managed"]}
    return sorted(_contexts([r for r in live["effective"] if r.get("ruleset_id") not in ids])
                  | set(live["classic_checks"]))


def _rule_matches(desired, actual):
    """Declared parameters must match; parameters added by GitHub are tolerated."""
    if actual is None:
        return False
    have = actual.get("parameters") or {}
    for key, value in (desired.get("parameters") or {}).items():
        if key == "required_status_checks":
            def pairs(checks):
                return sorted((c["context"], c.get("integration_id") or 0) for c in checks)
            if pairs(value) != pairs(have.get(key) or []):
                return False
        elif have.get(key) != value:
            return False
    return True


def diff_ruleset(desired, actual):
    if actual is None:
        return ["ruleset absent"]
    changes = [f"{k} differs" for k in ("target", "enforcement") if actual.get(k) != desired[k]]
    ref = (actual.get("conditions") or {}).get("ref_name") or {}
    if any(sorted(ref.get(k) or []) != desired["conditions"]["ref_name"][k] for k in ("include", "exclude")):
        changes.append("branch conditions differ")
    if actual.get("bypass_actors"):  # Absent when the token cannot administer the repository.
        changes.append("bypass actors present")
    live = {r["type"]: r for r in actual.get("rules") or []}
    changes += [f"rule {r['type']} differs" for r in desired["rules"]
                if not _rule_matches(r, live.get(r["type"]))]
    wanted = {r["type"] for r in desired["rules"]}
    changes += [f"rule {t} no longer declared" for t in live if t in MANAGED_TYPES and t not in wanted]
    return changes


def update_body(desired, actual):
    """Keep undeclared rule types and GitHub-owned parameters from the live ruleset."""
    if actual is None:
        return desired
    live = {r["type"]: r for r in actual.get("rules") or []}
    rules = []
    for rule in desired["rules"]:
        parameters = {**((live.get(rule["type"]) or {}).get("parameters") or {}),
                      **(rule.get("parameters") or {})}
        rules.append({"type": rule["type"], **({"parameters": parameters} if parameters else {})})
    return {**desired, "rules": rules + [r for t, r in live.items() if t not in MANAGED_TYPES]}


def weakenings(desired, actual):
    """What the update would relax compared with the managed ruleset that is live."""
    if actual is None or actual.get("enforcement") != "active":
        return []
    want = {r["type"]: r.get("parameters") or {} for r in desired["rules"]}
    found = []
    include = ((actual.get("conditions") or {}).get("ref_name") or {}).get("include") or []
    if set(include) - {"~DEFAULT_BRANCH"}:
        found.append("coverage of other branches")
    for rule in actual.get("rules") or []:
        kind, have = rule["type"], rule.get("parameters") or {}
        if kind not in MANAGED_TYPES:
            continue
        if kind == "required_status_checks":
            found += [f"check {c}" for c in sorted(_contexts([rule]) - _contexts(desired["rules"]))]
        if kind not in want:
            found.append(f"rule {kind}")
            continue
        for key, value in want[kind].items():
            if key != "required_status_checks" and (have.get(key) or 0) > value:
                found.append(f"{kind}.{key}")
    return found


# --------------------------------------------------------------------------- plan

def plan_repository(config, name, policy, live, evidence):
    blockers, notes = [], []
    desired = desired_ruleset(config, policy)
    if live["archived"]:
        blockers.append("repository is archived")
    if len(live["managed"]) > 1:
        blockers.append("several rulesets use the managed name")
    actual = live["managed"][0] if live["managed"] else None
    if actual and actual.get("source_type", "Repository") != "Repository":
        blockers.append("the managed name belongs to an inherited ruleset")
    if evidence["unreadable"]:
        blockers.append("unreadable workflows: " + ", ".join(sorted(evidence["unreadable"])))

    def assess(check):
        return assess_check(check, evidence["samples"], evidence["jobs"], config["discovery"])
    for check in required_checks(policy):
        reasons = assess(check)
        if reasons:
            blockers.append(f"check '{check}' is not safe to require: {', '.join(reasons)}")
    gate_problems = assess(GATE)
    if policy["ci_gate"] == "shadow":
        notes.append(f"{GATE}: " + ("not ready (" + ", ".join(gate_problems) + ")"
                                    if gate_problems else "ready for ci_gate: dual"))
    if policy["ci_gate"] == "only" and GATE not in _contexts((actual or {}).get("rules") or []):
        blockers.append(f"ci_gate: only needs {GATE} already required live (apply dual first)")

    kept = preserved_checks(live)
    for check in kept:
        reasons = assess(check)
        if reasons:
            notes.append(f"existing required check '{check}' needs review: {', '.join(reasons)}")
    undeclared = sorted(set(kept) - set(required_checks(policy)))
    if undeclared:
        notes.append("required only by existing protection: " + ", ".join(undeclared))
    if actual and "bypass_actors" not in actual:
        notes.append("bypass actors not visible with this token")
    changes = diff_ruleset(desired, actual)
    action = "none" if not changes else "create" if actual is None else "update"
    return {"repository": name, "mode": policy["mode"], "ci_gate": policy["ci_gate"], "action": action,
            "changes": changes, "blockers": blockers, "weakens": weakenings(desired, actual),
            "notes": notes, "ruleset_id": actual["id"] if actual else None, "live": actual,
            "body": update_body(desired, actual) if changes else None,
            "required_checks": required_checks(policy), "preserved_checks": kept,
            "preserved_rulesets": live["other_rulesets"], "classic_enabled": live["classic_enabled"]}


def plan_digest(plans):
    """Bind an approval to the exact live state and the exact bodies to be sent."""
    material = [{k: p[k] for k in ("repository", "action", "ruleset_id", "live", "body")}
                for p in sorted(plans, key=lambda p: p["repository"])]
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def build_plan(client, config, name):
    policy = config["repositories"][name]
    live = read_live(client, config["owner"], name, config["managed_ruleset"])
    evidence = discover(client, config["owner"], name, live["branch"], config["discovery"])
    plan = plan_repository(config, name, policy, live, evidence)
    plan["observed_checks"] = assess_all(evidence, config["discovery"])
    plan["effective"] = live["effective"]
    return plan


def build_plans(client, config, names):
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(lambda n: build_plan(client, config, n), names))


def inventory_findings(config, public_names):
    """Compare public repositories with the declaration. Private ones are never listed."""
    declared, excluded = set(config["repositories"]), set(config["excluded"])
    return ([f"unclassified public repository: {n}" for n in sorted(public_names - declared - excluded)]
            + [f"declared repository is not public or no longer exists: {n}"
               for n in sorted((declared | excluded) - public_names)])


# --------------------------------------------------------------------------- apply / verify

def verify_plan(plan):
    """Live problems for an enforced repository after reading the state back."""
    if plan["mode"] != "enforce":
        return []
    problems = list(plan["changes"])
    active = [r for r in plan["effective"] if r.get("ruleset_id") == plan["ruleset_id"]]
    if plan["ruleset_id"] is not None:
        missing = sorted({r["type"] for r in plan["live"].get("rules") or []} - {r["type"] for r in active})
        if missing:
            problems.append("not effective on the default branch: " + ", ".join(missing))
    return problems + plan["blockers"]


def apply_plans(client, config, plans, digest, allow_weakening=False):
    if digest != plan_digest(plans):
        raise GovernanceError("plan digest mismatch: live state or configuration changed; plan again")
    for plan in plans:
        name = plan["repository"]
        if plan["mode"] != "enforce":
            raise GovernanceError(f"{name}: mode is audit; nothing was written")
        if plan["blockers"]:
            raise GovernanceError(f"{name}: blocked: {'; '.join(plan['blockers'])}; nothing was written")
        if plan["weakens"] and not allow_weakening:
            raise GovernanceError(f"{name}: would relax {', '.join(plan['weakens'])}; nothing was written")
    receipts = []
    for plan in plans:
        name, base = plan["repository"], f"/repos/{config['owner']}/{plan['repository']}/rulesets"
        if plan["action"] == "none":
            receipts.append({"repository": name, "result": "unchanged"})
            continue
        try:
            # Narrow the race with a concurrent editor: the ruleset must still be the planned one.
            same_name = [r for r in client.pages(base + "?includes_parents=true")
                         if r["name"] == config["managed_ruleset"]]
            current = [client.get(f"{base}/{r['id']}") for r in same_name]
            if current != ([plan["live"]] if plan["live"] else []):
                raise GovernanceError("live ruleset changed after planning")
            if plan["action"] == "create":
                result = client.write("POST", base, plan["body"])
            else:
                result = client.write("PUT", f"{base}/{plan['ruleset_id']}", plan["body"])
            readback = client.get(f"{base}/{result['id']}")
            left = diff_ruleset(desired_ruleset(config, config["repositories"][name]), readback)
            if left:
                raise GovernanceError("readback differs: " + "; ".join(left))
        except (GovernanceError, KeyError) as error:
            # Writes are never retried: the outcome may be unknown and must be inspected.
            done = ", ".join(r["repository"] for r in receipts if r["result"] != "unchanged") or "none"
            raise GovernanceError(f"{name}: {error}. Already written: {done}. Run plan before retrying") from None
        receipts.append({"repository": name, "result": plan["action"] + "d", "ruleset_id": result["id"],
                         "previous": plan["live"], "current": readback})
    return receipts


# --------------------------------------------------------------------------- output

def _cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ") or "—"


def render(command, plans, findings, digest):
    lines = [f"# GitHub governance: {command}", "",
             "| Repository | Mode | Action | Required checks | Existing protection kept |",
             "| --- | --- | --- | --- | --- |"]
    for p in plans:
        kept = [r["name"] + ("" if r["enforcement"] == "active" else f" ({r['enforcement']})")
                for r in p["preserved_rulesets"]] + (["classic protection"] if p["classic_enabled"] else [])
        action = p["action"] + (" (blocked)" if p["blockers"] else "")
        lines.append("| " + " | ".join(map(_cell, (
            p["repository"], p["mode"], action, ", ".join(p["required_checks"]), ", ".join(kept)))) + " |")
    if command == "discover":
        lines += ["", "## Observed pull request checks", "",
                  "| Repository | Check | Seen in merged PRs | Safe to require |", "| --- | --- | --- | --- |"]
        lines += ["| " + " | ".join(map(_cell, (
            p["repository"], n, f"{c['seen']}/{c['sampled']}", "no: " + ", ".join(c["reasons"]) if c["reasons"] else "yes"))) + " |"
            for p in plans for n, c in p["observed_checks"].items()]
    details = [f"- **{p['repository']}** {label}: {item}" for p in plans for label, key in (
        ("change", "changes"), ("BLOCKER", "blockers"), ("RELAXES", "weakens"), ("note", "notes")) for item in p[key]]
    if details:
        lines += ["", "## Details", ""] + details
    if findings:
        lines += ["", "## Inventory", ""] + [f"- {f}" for f in findings]
    if digest:
        lines += ["", f"Plan digest: `{digest}`"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("validate", "discover", "audit", "plan", "verify", "apply"))
    parser.add_argument("--config", type=pathlib.Path, default=DEFAULT_CONFIG)
    parser.add_argument("--repo", action="append", help="limit to a declared repository (repeatable)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--plan-digest", help="apply: digest printed by the reviewed plan")
    parser.add_argument("--allow-weakening", action="store_true",
                        help="apply: accept the relaxations listed by the plan")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        names = sorted(set(args.repo or config["repositories"]))
        unknown = [n for n in names if n not in config["repositories"]]
        if unknown:
            raise GovernanceError("undeclared repository: " + ", ".join(unknown))
        if args.command == "validate":
            print(f"valid: {len(config['repositories'])} repositories, {len(config['excluded'])} excluded")
            return 0
        applying = args.command == "apply"
        if applying and not (args.repo and args.plan_digest):
            raise GovernanceError("apply needs an explicit --repo and --plan-digest")
        # apply never picks up the ambient gh or Actions token.
        token = os.environ.get(WRITE_TOKEN_ENV) if applying else (
            os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
        if applying and not token:
            raise GovernanceError(f"apply needs {WRITE_TOKEN_ENV}")
        client = GitHub(token, writable=applying)
        plans = build_plans(client, config, names)
        if applying:
            print(json.dumps(apply_plans(client, config, plans, args.plan_digest, args.allow_weakening),
                             indent=2, ensure_ascii=False))
            return 0
        findings = []
        if not args.repo:
            public = client.pages(f"/users/{config['owner']}/repos?type=owner")
            findings = inventory_findings(config, {r["name"] for r in public if not r["private"]})
        digest = plan_digest(plans) if args.command == "plan" else None
        if args.json:
            print(json.dumps({"command": args.command, "digest": digest, "inventory": findings,
                              "repositories": plans}, indent=2, ensure_ascii=False))
        else:
            print(render(args.command, plans, findings, digest), end="")
        if args.command == "verify":
            enforced = [p for p in plans if p["mode"] == "enforce"]
            problems = [f"{p['repository']}: {i}" for p in enforced for i in verify_plan(p)]
            print(f"verify: {len(enforced)} enforced, {len(plans) - len(enforced)} audit-only (not verified), "
                  f"{len(problems)} problems", file=sys.stderr)
            for problem in problems:
                print("  " + problem, file=sys.stderr)
            return 1 if problems else 0
        # A configuration that would require an unsafe check must fail its own PR.
        return 1 if args.command == "plan" and any(p["blockers"] for p in plans) else 0
    except GovernanceError as error:
        print(f"GITHUB_GOVERNANCE_ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
