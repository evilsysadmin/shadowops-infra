"""Staging publisher adoption: durable shared intent over the existing Store.

Not installed or invoked by any live entry point yet. No CLI, provider access,
privilege changes or generic command execution. The existing signed Chronicles component and fixed registered API adapter
share one durable intent. An external authenticated verifier
must settle the exact transaction; a local smoke alone never releases it.
"""
from __future__ import annotations

import copy
from contextlib import nullcontext
import hashlib
import json

import a1_component_consumer as component
import a1_component_package as pkg

JOURNAL = "release-gate.json"
LANES = ("chronicles-api", "registered-tactics", "registered-tactical", "identity", "chess")
PHASES = ("prepared", "applying", "awaiting-verification", "rolling-back")
OUTCOMES = ("committed", "rolled-back")
LIMIT = 32768


def require(ok, reason):
    pkg.require(ok, reason)


def keys(value, wanted):
    return isinstance(value, dict) and set(value) == set(wanted)


def generation(value):
    return type(value) is int and 0 < value <= 2**53-1


def release(row):
    require(keys(row, ("generation", "source_sha", "image_digest", "contract_digest"))
            and generation(row["generation"])
            and isinstance(row["source_sha"], str) and pkg.SHA.fullmatch(row["source_sha"])
            and all(isinstance(row[k], str) and pkg.HASH.fullmatch(row[k])
                    for k in ("image_digest", "contract_digest")), "invalid-release-identity")
    return row


def transaction(lane, candidate, predecessor):
    require(lane in LANES, "staging-lane-not-admitted")
    candidate, predecessor = release(candidate), release(predecessor)
    require(candidate["generation"] > predecessor["generation"]
            and any(candidate[k] != predecessor[k] for k in
                    ("source_sha", "image_digest", "contract_digest")), "non-advancing-release")
    row = {"environment": "staging", "lane": lane,
           "candidate": candidate, "predecessor": predecessor}
    return {**row, "id": hashlib.sha256(component.canonical(row)).hexdigest()}


def checked_transaction(row):
    require(keys(row, ("environment", "lane", "candidate", "predecessor", "id"))
            and row == transaction(row["lane"], row["candidate"], row["predecessor"]),
            "invalid-transaction")
    return copy.deepcopy(row)


def admission_receipt(tx):
    return {"transaction": tx["id"], "candidate": tx["candidate"], "predecessor": tx["predecessor"],
            "signed_candidate": True, "signed_predecessor": True,
            "backup_verified": True, "capacity_verified": True, "custody_verified": True}


def admission_matches(actual, tx):
    wanted = admission_receipt(tx)
    if not keys(actual, wanted):
        return False
    if not all(actual[k] is True for k in ("signed_candidate", "signed_predecessor",
                                          "backup_verified", "capacity_verified", "custody_verified")):
        return False
    release(actual["candidate"]);release(actual["predecessor"])
    return actual == wanted


def expected_receipt(tx, outcome):
    require(outcome in (*OUTCOMES, "predecessor-verified"), "invalid-outcome")
    return {"transaction": tx["id"], "release": tx["candidate" if outcome == "committed" else "predecessor"],
            "outcome": outcome, "authenticated_journey": True, "health": True}


def receipt_matches(actual, tx, outcome):
    if not keys(actual, ("transaction", "release", "outcome", "authenticated_journey", "health")):
        return False
    if actual["authenticated_journey"] is not True or actual["health"] is not True:
        return False
    release(actual["release"])
    return actual == expected_receipt(tx, outcome)


class Journal:
    """One existing Store lock over every lane; no implicit regeneration."""
    def __init__(self, store):
        self.store = store
        self.path = store.path / JOURNAL

    def initialize(self):
        # Explicit bootstrap only. Normal guarded operations never call this.
        with self.store.lock():
            component.atomic(self.path, component.canonical({
                "schema": 1, "active": None, "terminal": dict.fromkeys(LANES)}), 0o400)

    def load(self):
        data = json.loads(component.read_file(self.path, self.store.uid, LIMIT),
                          object_pairs_hook=pkg.unique)
        require(keys(data, ("schema", "active", "terminal")) and type(data["schema"]) is int
                and data["schema"] == 1 and keys(data["terminal"], LANES), "invalid-journal")
        for lane, last in data["terminal"].items():
            if last is None:
                continue
            require(keys(last, ("transaction", "outcome")), "invalid-terminal")
            tx = checked_transaction(last["transaction"])
            require(tx["lane"] == lane and last["outcome"] in OUTCOMES, "invalid-terminal")
        active = data["active"]
        if active is not None:
            require(keys(active, ("transaction", "phase")) and active["phase"] in PHASES,
                    "invalid-active-intent")
            tx = checked_transaction(active["transaction"])
            self._check_lineage(data, tx)
        return data

    @staticmethod
    def _check_lineage(data, tx):
        last = data["terminal"][tx["lane"]]
        if last is not None:
            prior = last["transaction"]
            require(tx["candidate"]["generation"] > prior["candidate"]["generation"]
                    and tx["predecessor"] == prior["candidate" if last["outcome"] == "committed"
                                                       else "predecessor"], "stale-or-unrelated-generation")
            require(any(tx["candidate"][k] != prior["candidate"][k] for k in
                        ("source_sha", "image_digest", "contract_digest")), "same-terminal-release-no-replay")

    def _save(self, data):
        raw = component.canonical(data)
        require(len(raw) <= LIMIT, "journal-size")
        component.atomic(self.path, raw, 0o400, replace=True)

    def apply_chronicles(self, tx, slot_store, vault, *, admit, observe_predecessor):
        # Separate store objects are mandatory: global gate then local
        # component lock, never the reverse. Only fixed staging route below.
        tx = checked_transaction(tx)
        require(tx["lane"] == "chronicles-api" and slot_store.path.parent.resolve() == self.store.path.resolve()
                and slot_store.path.name == pkg.COMPONENT and slot_store.uid == self.store.uid,
                "publisher-adapter-not-admitted")
        require(isinstance(vault, str) and component.VAULT.fullmatch(vault), "invalid-vault-reference")
        def publish():
            wanted=tx["candidate"]
            marker=component.deploy_staging(slot_store,pkg.COMPONENT,wanted["contract_digest"],
                                             wanted["image_digest"],vault)
            require(marker=="CHRONICLES_API_OCI_STAGING_SMOKE_OK digest="+wanted["image_digest"],
                    "local-publisher-unverified")
        return self._apply(tx,admit,observe_predecessor,publish)

    def _apply(self,tx,admit,observe_predecessor,publish,guard=nullcontext):
        """Private shared transaction; only the fixed adapters call it."""
        with self.store.lock(), guard():
            data=self.load()
            require(data["active"] is None,"recover-active-intent-first")
            self._check_lineage(data,tx)
            require(admission_matches(admit(copy.deepcopy(tx)),tx)
                    and receipt_matches(observe_predecessor(copy.deepcopy(tx)),tx,"predecessor-verified"),
                    "predecessor-or-admission-unverified")
            data["active"]={"transaction":tx,"phase":"prepared"}
            self._save(data)
            data["active"]["phase"]="applying"
            self._save(data)
            publish()
            data["active"]["phase"]="awaiting-verification"
            self._save(data)
            return "awaiting-authenticated-verification"

    def apply_registered(self,tx,root,*,admit,observe_predecessor,host_guard):
        """Offline candidate; host_guard is the existing registered host lock.

        No CLI or live entrypoint; all production evidence and signed
        admission must be independently constructed by a future trusted caller.
        """
        import a1_registered_release_adapter as registered
        tx=checked_transaction(tx)
        require(tx["lane"] in registered.LANES,"publisher-adapter-not-admitted")
        def publish():
            require(registered.switch(tx["lane"],tx["predecessor"],tx["candidate"],root)
                    =="registered-api-ready","local-publisher-unverified")
        # Global gate then registered host guard, including the admission
        # and predecessor checks before the durable mutation intent.
        return self._apply(tx,admit,observe_predecessor,publish,guard=host_guard)

    def rollback_registered(self,tx,root,*,admit,verify_failure,host_guard):
        """Explicit one-shot rollback only from the exact failed candidate."""
        import a1_registered_release_adapter as registered
        tx=checked_transaction(tx)
        require(tx["lane"] in registered.LANES,"publisher-adapter-not-admitted")
        with self.store.lock(), host_guard():
            data=self.load();active=data["active"]
            require(active is not None and active["transaction"]==tx
                    and active["phase"] in ("applying","awaiting-verification"),
                    "rollback-intent-not-admitted")
            # Trusted verifier must bind the exact live candidate and its
            # failed journey; a timeout or unknown result is not failure proof.
            failed=verify_failure(copy.deepcopy(tx))
            require(admission_matches(admit(copy.deepcopy(tx)),tx)
                    and keys(failed,("transaction","release","outcome","authenticated_journey","health"))
                    and failed["transaction"]==tx["id"] and release(failed["release"])==tx["candidate"]
                    and failed["outcome"]=="candidate-failed"
                    and failed["authenticated_journey"] is False
                    and type(failed["health"]) is bool,"rollback-evidence-unverified")
            data["active"]["phase"]="rolling-back"
            self._save(data)
            require(registered.switch(tx["lane"],tx["candidate"],tx["predecessor"],root)
                    =="registered-api-ready","local-rollback-unverified")
            return "awaiting-authenticated-rollback-verification"

    def settle(self, tx, *, verify_actual, host_guard=nullcontext):
        """Observe only. No apply/rollback replay, even after process death.

        The trusted verifier supplies exact current release, authenticated
        journey, health and transaction correlation. The eventual owner-fenced
        entry must construct this from verified evidence, never user JSON.
        """
        tx = checked_transaction(tx)
        with self.store.lock(), host_guard():
            data = self.load()
            active = data["active"]
            require(active is not None and active["transaction"] == tx, "wrong-or-unknown-intent")
            actual = verify_actual(copy.deepcopy(tx))
            if receipt_matches(actual, tx, "committed"):
                require(active["phase"] in ("applying","awaiting-verification"), "intent-cannot-commit")
                outcome = "committed"
            elif receipt_matches(actual, tx, "rolled-back"):
                outcome = "rolled-back"
            else:
                raise pkg.Blocked("exact-authenticated-outcome-required")
            data["terminal"][tx["lane"]] = {"transaction": tx, "outcome": outcome}
            data["active"] = None
            self._save(data)
            return outcome
