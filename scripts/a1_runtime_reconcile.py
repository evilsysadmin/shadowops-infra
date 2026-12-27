#!/usr/bin/env python3
"""Pure, staging-only rehearsal of a shared A1 release state machine.

Inputs are synthetic contracts, never authorization. No host, network, Docker,
Vault or Git access. The only possible output is a read-only proposed action.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
RELEASE_KEYS = {"generation", "source_sha", "image_digest", "contract_digest"}
PILOT = "disposable-runtime-pilot"
MAX_DOCUMENT = 32768


class Invalid(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def exact(obj, keys):
    require(isinstance(obj, dict) and set(obj) == keys, "invalid-document-shape")


def integer(value):
    return type(value) is int and 0 < value <= 2**53 - 1


def release(obj):
    exact(obj, RELEASE_KEYS)
    require(integer(obj["generation"]) and isinstance(obj["source_sha"], str)
            and SHA.fullmatch(obj["source_sha"]) and all(isinstance(obj[key], str)
            and DIGEST.fullmatch(obj[key]) for key in ("image_digest", "contract_digest")), "invalid-release-identity")
    return obj


def transaction(candidate, previous):
    return hashlib.sha256(json.dumps({"project": PILOT, "environment": "staging",
                                     "candidate": candidate, "previous": previous},
                                    sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def receipt(obj, name):
    if obj is None:
        return None
    exact(obj, {"release", "result"})
    release(obj["release"])
    require(obj["result"] in ("pass", "fail", "unknown"), "invalid-" + name + "-receipt")
    return obj


def passed(evidence, name, candidate):
    return evidence[name] == {"release": candidate, "result": "pass"}


def validate(desired, observed, journal, evidence):
    exact(desired, {"schema", "mode", "environment", "project", "candidate", "expected_previous"})
    require(type(desired["schema"]) is int and desired["schema"] == 1 and desired["mode"] == "simulation"
            and desired["environment"] == "staging" and desired["project"] == PILOT, "only-disposable-staging-simulation")
    release(desired["candidate"])
    release(desired["expected_previous"])
    require(desired["candidate"]["generation"] > desired["expected_previous"]["generation"], "non-advancing-candidate")
    exact(observed, {"release", "health"})
    if observed["release"] is not None:
        release(observed["release"])
    require(observed["health"] in ("pass", "fail", "unknown"), "invalid-observation")
    require(observed["release"] is not None or observed["health"] == "unknown", "invalid-missing-observation")
    exact(evidence, {"admission", "predecessor", "backup", "host_budget", "journey", "rollback_image", "rollback_journey"})
    for key in evidence:
        receipt(evidence[key], key)
    if journal is not None:
        exact(journal, {"transaction", "candidate", "previous", "phase"})
        c, p = release(journal["candidate"]), release(journal["previous"])
        require(c["generation"] > p["generation"] and journal["transaction"] == transaction(c, p), "invalid-journal-lineage")
        require(journal["phase"] in ("prepared", "applying", "rolling-back", "committed", "rolled-back"), "invalid-journal-phase")


def plan(desired, observed, journal, evidence):
    """Deterministic model; never authorizes or executes even a single write.

    'prepared' intent must be persisted before execution; 'applying' must be
    durably recorded before mutation. Unknown outcome requires observation,
    never replay. Later desired generations never replace an active intent.
    """
    validate(desired, observed, journal, evidence)
    candidate, previous = desired["candidate"], desired["expected_previous"]
    live, health = observed["release"], observed["health"]

    def result(action, reason, c=candidate, p=previous):
        return {"schema": 1, "mode": "simulation", "environment": "staging", "project": PILOT,
                "action": action, "reason": reason, "transaction": transaction(c, p),
                "candidate_generation": c["generation"], "writes": 0, "mutation_authorized": False}

    def ready(c, p):
        return (passed(evidence, "admission", c) and passed(evidence, "host_budget", c)
                and passed(evidence, "predecessor", p) and passed(evidence, "backup", p)
                and passed(evidence, "rollback_image", p))

    if journal is not None:
        c, p, phase = journal["candidate"], journal["previous"], journal["phase"]
        if phase in ("prepared", "applying", "rolling-back"):
            # This exact transaction owns the shared runtime until terminal.
            if live not in (p, c):
                return result("observe-hold", "unknown-live-identity", c, p)
            if phase == "rolling-back":
                if live == p and health == "pass" and passed(evidence, "rollback_journey", p):
                    return result("record-rollback", "exact-predecessor-and-journey-verified", c, p)
                return result("observe-hold", "rollback-outcome-unverified-no-replay", c, p)
            if live == c:
                if phase == "prepared":
                    return result("observe-hold", "candidate-visible-before-applying-journal", c, p)
                if health == "pass" and ready(c, p) and passed(evidence, "journey", c):
                    return result("record-commit", "exact-candidate-and-journey-verified", c, p)
                if health == "fail" or evidence["journey"] == {"release": c, "result": "fail"}:
                    if passed(evidence, "backup", p) and passed(evidence, "rollback_image", p):
                        return result("prepare-rollback", "exact-candidate-failed", c, p)
                    return result("observe-hold", "rollback-evidence-missing", c, p)
                return result("verify-candidate", "exact-candidate-needs-verification", c, p)
            if phase == "prepared" and live == p and health == "pass" and ready(c, p):
                return result("prepare-apply", "exact-predecessor-and-admission-verified", c, p)
            return result("observe-hold", "apply-outcome-or-evidence-unverified-no-replay", c, p)
        if phase == "rolled-back":
            if live != p or health != "pass" or not passed(evidence, "rollback_journey", p):
                return result("observe-hold", "terminal-rollback-drift", c, p)
            if candidate["generation"] <= c["generation"]:
                return result("hold", "failed-generation-not-retried", c, p)
            # New explicit candidate may proceed from the actual previous pair.
        elif phase == "committed" and (live != c or health != "pass" or not passed(evidence, "journey", c)):
            return result("observe-hold", "terminal-commit-drift", c, p)

    if live is None or health != "pass":
        return result("observe-hold", "no-verified-live-predecessor")
    if live == candidate:
        if passed(evidence, "admission", candidate) and passed(evidence, "journey", candidate):
            return result("noop", "already-current-and-verified")
        return result("verify-candidate", "current-journey-unverified")
    if candidate["generation"] <= live["generation"]:
        return result("hold", "stale-or-equivocal-generation")
    if all(candidate[key] == live[key] for key in ("source_sha", "image_digest", "contract_digest")):
        return result("hold", "duplicate-release-identity-under-new-generation")
    if live != previous:
        return result("hold", "predecessor-mismatch")
    if not ready(candidate, previous):
        return result("hold", "admission-backup-or-capacity-evidence-missing")
    return result("prepare-journal", "admit-exact-queued-candidate")


def unique_pairs(pairs):
    obj = {}
    for k, v in pairs:
        require(k not in obj, "duplicate-json-key")
        obj[k] = v
    return obj


def read_document(path):
    with path.open("rb") as f:
        raw = f.read(MAX_DOCUMENT + 1)
    require(len(raw) <= MAX_DOCUMENT, "document-too-large")
    try:
        return json.loads(raw, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError, RecursionError):
        raise Invalid("invalid-json") from None


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("scenario", type=Path, help="synthetic scenario JSON, not live credentials")
    args = p.parse_args(argv)
    try:
        data = read_document(args.scenario)
        exact(data, {"desired", "observed", "journal", "evidence"})
        print(json.dumps(plan(**data), sort_keys=True))
    except (OSError, Invalid, TypeError, RecursionError):
        print("A1_RUNTIME_SIMULATION_BLOCKED", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
