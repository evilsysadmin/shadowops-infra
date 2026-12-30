"""Common registered staging operator orchestration.

The owner-installed entry must supply the fixed installed policy verifier,
existing registered host guard and private authenticated evidence sources.
There is no CLI or caller-supplied path, command, credential or receipt parser.
Plan is read-only. Apply is one exact durable transaction, never blind replay.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import platform
import sys

import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_release_data as data
import a1_registered_release_adapter as adapter
import project_registered_backend as backend
import project_registered_backend_host_plan as host
import project_registered_backend_host_admission as images
import project_registered_backend_snapshot as snapshot

INFRA = "evilsysadmin/shadowops-infra"


def require(ok, reason):
    pkg.require(ok, reason)


def verify_capacity(project, root, *, memory=host.mem_available, disk=host.free_disk, arch=platform.machine):
    spec = backend.target(project, root)
    # Reserve room for the replacement API, the backup/isolated restore and
    # every existing service. No first-deploy or tunnel allocation.
    mem, space = memory(), disk()
    return (arch() in ("aarch64", "arm64") and type(mem) is int and
            mem >= spec["api_memory_mib"] + host.MIN_REMAINING_MIB + 768
            and type(space) is int and space >= host.MIN_DISK_MIB)


def pull_candidate(spec, release, *, runner=host.docker, verify=adapter.verify_cached_images):
    """Only the fixed immutable API candidate; never a tunnel or tag."""
    gate.release(release)
    ref = spec["image"] + "@" + release["image_digest"]
    result = runner(["docker", "pull", "--platform", "linux/arm64", ref],
                    capture_output=True, text=True, timeout=300)
    require(result.returncode == 0, "registered-api-pull-unverified")
    verify(spec, release, runner=runner)


def signed_authenticator(journal, *, main=images.source_main, projection=host.runtime_projection,
                          clock=lambda:datetime.now(timezone.utc), fetch=None, verify_signed=None, local_failure=None):
    """Fixed host composition; never authenticate from workflow input alone.

    Successful browser proof is separate from definite local readiness failure.
    The browser runs outside the host guard before the operator imports its
    immutable attestation. Ambiguous edge/browser failure never grants rollback.
    """
    import a1_registered_auth_evidence as auth
    def authenticated(project,root,tx,phase):
        require(project==adapter.LANES[tx["lane"]] and phase in (*auth.PHASES,"candidate-failed"),
                "registered-auth-phase-invalid")
        infra=main(INFRA)
        if phase=="candidate-failed":
            failure=(local_failure or auth.definite_local_failure)(project,root,tx)
            require(main(INFRA)==infra,"registered-auth-policy-changed")
            return failure
        def exact(request,release):
            require(request==tx and main(INFRA)==infra,"registered-auth-policy-changed")
            projection(project,release["source_sha"],release["image_digest"],root)
            return True
        kwargs={}
        if fetch is not None:kwargs["fetch"]=fetch
        if verify_signed is not None:kwargs["verify_signed"]=verify_signed
        return auth.verify(journal,tx,phase,infra,projection=exact,clock=clock,**kwargs)
    return authenticated


# Fixed finite diagnostics, not a provider error message or retry grant.
BACKUP_STAGES=("backup-admission","backup-custody","backup-capture","backup-local-archive",
               "backup-archive-readback","backup-isolated-restore","backup-local-proof",
               "backup-remote-custody","backup-final-receipt")
APPLY_STAGES=("request","predecessor","custody","signature","backup","backup-admission",
              "authenticated-predecessor","candidate-cache","journal-switch")
def backup_preflight(project, root, tx):
    from a1_registered_backup_operation import observe
    return observe(project,root,tx)


class Operator:
    """Trusted composition boundary, not a public capability.

    The guard is the already-installed registered backend guard; the Journal
    supplies the common durable gate. All private callbacks must be installed
    fixed code. No default can claim backup, custody or authentication.
    """
    def __init__(self, journal, *, policy, host_guard, read_backup, read_existing_backup, verify_custody=None,
                 authenticated, custody_check=None, now=lambda:datetime.now(timezone.utc), fetch=data.fetch_signed_revision,
                 main=images.source_main, attest=images.image_attested,
                 read_snapshot=snapshot.snapshot, contract=adapter.contract_digest,
                 initial=host.observe_existing, projection=host.runtime_projection,
                 capacity=verify_capacity, cached=adapter.verify_cached_images, pull=pull_candidate,
                 identity=adapter.exact_running_identity, equivalent=adapter.tactical_backend_equivalent,
                 observe_backup=backup_preflight):
        self.journal, self.policy, self.guard = journal, policy, host_guard
        self.backup, self.existing_backup = read_backup, read_existing_backup
        # Privileged launcher ABI is frozen by the signed generation bridge.
        # Its legacy callback reads the full IMDS document; the package now
        # owns the complete custody check. Only explicit internal fixtures
        # may inject custody_check, never an owner request or descriptor.
        from a1_registered_backup_host import verify_custody as fixed_custody
        self.custody, self.auth = fixed_custody if custody_check is None else custody_check, authenticated
        self.now, self.fetch, self.main, self.attest = now, fetch, main, attest
        self.snapshot, self.contract, self.initial, self.projection = read_snapshot, contract, initial, projection
        self.capacity, self.cached, self.pull, self.identity = capacity, cached, pull, identity
        self.equivalent = equivalent
        self.observe_backup=observe_backup
        self._component_proofs = set()

    def _request(self, lane):
        require(lane in adapter.LANES, "registered-lane-not-admitted")
        sha, tx = self.fetch(lane)
        tx = gate.checked_transaction(tx)
        require(lane == tx["lane"] and isinstance(sha, str) and pkg.SHA.fullmatch(sha),
                "registered-signed-request-unverified")
        policy = self.policy()
        require(isinstance(policy, dict) and bool(policy), "registered-installed-policy-unverified")
        return sha, tx, policy

    def _fence(self, sha, policy, spec, tx, *, current_candidate=True):
        require(self.policy() == policy and self.main(INFRA) == sha, "registered-infra-policy-changed")
        if current_candidate:
            repository = spec["source_repository"]
            candidate = tx["candidate"]["source_sha"]
            current = self.main(repository)
            if current != candidate:
                # Only a verified descendant with identical fixed Tactical
                # backend inputs can reuse a signed candidate. Cache immutable
                # evidence only for this operator invocation; recheck the ref.
                key = (repository, candidate, current)
                require(tx["lane"] == "registered-tactical" and
                        (key in self._component_proofs or self.equivalent(spec, candidate, current) is True),
                        "registered-candidate-source-changed")
                require(self.main(repository) == current, "registered-candidate-source-changed")
                self._component_proofs.add(key)

    def _verify_contract(self, root, tx):
        project = adapter.LANES[tx["lane"]]
        spec = backend.target(project, root)
        value = self.contract(project, root)
        require(tx["predecessor"]["contract_digest"] == tx["candidate"]["contract_digest"] == value,
                "registered-contract-change-blocked")
        return project, spec

    def _verify_images(self, spec, tx):
        for kind in ("predecessor", "candidate"):
            row = tx[kind]
            require(self.attest(spec, row["source_sha"], row["image_digest"]) is True,
                    "registered-image-signature-unverified")

    def _predecessor(self, state, project, tx, root):
        require(state["active"] is None, "recover-active-intent-first")
        self.journal._check_lineage(state, tx)
        prior = tx["predecessor"]
        if state["terminal"][tx["lane"]] is None:
            result = self.initial(project, prior["source_sha"], prior["image_digest"], root)
            require(result.get("first_receipt_verified") is True and result.get("image_digest_verified") is True
                    and result.get("project") == project and result.get("ready") is True
                    and result.get("writes") == 0, "registered-first-predecessor-unverified")
        else:
            # The existing durable gate checks terminal lineage and generation.
            self.projection(project, prior["source_sha"], prior["image_digest"], root)

    def _terminal(self,state,project,tx,root):
        if state["active"] is not None:
            return None
        last = state["terminal"][tx["lane"]]
        if last is None or last["transaction"] != tx:
            return None
        row = tx["candidate" if last["outcome"] == "committed" else "predecessor"]
        self.projection(project,row["source_sha"],row["image_digest"],root)
        return "already-" + last["outcome"]

    def plan(self, lane):
        """Actual signed-data, installed policy and runtime image preflight.

        Does not pull, capture, authenticate, settle, or mutate runtime.
        """
        sha, tx, policy = self._request(lane)
        project = adapter.LANES[lane]
        with self.snapshot(project, sha, installed_hashes=policy) as root:
            project, spec = self._verify_contract(root, tx)
            with self.journal.store.lock(), self.guard():
                self._fence(sha, policy, spec, tx)
                state = self.journal.load()
                if state["active"] is not None:
                    return {"lane": lane, "phase": "recover-active-intent-first", "writes": 0,
                            "deployment_authorized": False}
                self._verify_images(spec, tx)
                terminal = self._terminal(state,project,tx,root)
                if terminal is not None:
                    self._fence(sha,policy,spec,tx)
                    return {"lane":lane,"phase":terminal,"writes":0,"deployment_authorized":False}
                self._predecessor(state, project, tx, root)
                require(self.capacity(project, root) is True, "registered-capacity-unverified")
                self.cached(spec, tx["predecessor"])
                # Observation only: do not infer backup admission or touch
                # provider data. Local checkpoint presence is not proof of content.
                custody="unverified"
                try:
                    if self.custody(project,root) is True:custody="verified"
                except Exception:pass
                from a1_registered_backup_host import READER_PHASES
                observed={"local_checkpoint":"unverified","effective_reader":"unverified","restore_image":"unverified","reader_phase":"unverified"}
                try:
                    row=self.observe_backup(project,root,copy.deepcopy(tx))
                    if (gate.keys(row,tuple(observed)) and row["local_checkpoint"] in
                            ("absent","archive-only","archive-and-proof","unverified")
                            and row["effective_reader"] in ("verified","unverified")
                            and row["restore_image"] in ("absent","cached","unverified")
                            and row["reader_phase"] in READER_PHASES
                            and (row["reader_phase"]=="verified")== (row["effective_reader"]=="verified")):
                        observed=row
                except Exception:pass
                self._fence(sha, policy, spec, tx)
        return {"lane": lane, "phase": "predecessor-exact", "source_sha": tx["predecessor"]["source_sha"],
                "candidate_sha": tx["candidate"]["source_sha"], "writes": 0,
                "backup_verified": False, "authenticated_verified": False, "deployment_authorized": False,
                "backup_preflight":{"custody":custody,**observed}}

    def challenge(self,lane,phase,frontend_sha,frontend_release):
        """Create a short-lived root challenge before launching the browser job."""
        import a1_registered_auth_evidence as auth
        require(phase in auth.PHASES,"registered-auth-phase-invalid")
        if phase=="predecessor-verified":
            sha,tx,policy=self._request(lane)
        else:
            sha,tx,policy=self._active(lane)
        project=adapter.LANES[lane]
        with self.snapshot(project,sha,installed_hashes=policy) as root:
            project,spec=self._verify_contract(root,tx)
            def exact(request,release):
                require(request==tx,"registered-transaction-changed")
                self._fence(sha,policy,spec,tx,current_candidate=phase=="predecessor-verified")
                require(self.attest(spec,release["source_sha"],release["image_digest"]) is True,
                        "registered-image-signature-unverified")
                if phase=="predecessor-verified":
                    self._predecessor(self.journal.load(),project,tx,root)
                else:
                    self.projection(project,release["source_sha"],release["image_digest"],root)
                self._fence(sha,policy,spec,tx,current_candidate=phase=="predecessor-verified")
                return True
            return auth.issue(self.journal,tx,phase,sha,frontend_sha,frontend_release,
                              host_guard=self.guard,projection=exact,clock=self.now)

    def apply(self,lane):
        self._apply_stage="request"
        try:return self._apply(lane)
        except Exception as exc:
            # Only a fixed stage may cross the host wrapper. No exception
            # message, credential, object path or backup byte is emitted.
            stage=next((v for v in BACKUP_STAGES if self._apply_stage=="backup" and v==str(exc)),self._apply_stage)
            if stage in (*BACKUP_STAGES,*APPLY_STAGES):
                print("REGISTERED_CONTROL_STAGE "+stage,file=sys.stderr)
            raise

    def _apply(self, lane):
        """Apply once through existing journal and fixed API-only adapter.

        No root CLI calls this until real private backup/restore, custody and
        authenticated journey readers have been owner-installed and verified.
        """
        sha, tx, policy = self._request(lane)
        project = adapter.LANES[lane]
        with self.snapshot(project, sha, installed_hashes=policy) as root:
            project, spec = self._verify_contract(root, tx)
            with self.journal.store.lock(),self.guard():
                self._fence(sha,policy,spec,tx)
                state=self.journal.load()
                require(state["active"] is None,"recover-active-intent-first")
                terminal=self._terminal(state,project,tx,root)
                if terminal is not None:
                    self._verify_images(spec,tx)
                    self._fence(sha,policy,spec,tx)
                    return terminal
            def admit(request):
                require(request == tx, "registered-transaction-changed")
                self._fence(sha, policy, spec, tx)
                self._apply_stage="predecessor"
                self._predecessor(self.journal.load(), project, tx, root)
                # Independent signature + private scoped backup receipt;
                # no backup or auth fact derived from the signed manifest.
                self._apply_stage="custody"
                require(self.capacity(project, root) is True and self.custody(project, root) is True,
                        "registered-capacity-or-custody-unverified")
                self.cached(spec, tx["predecessor"])
                self._apply_stage="signature"
                self._verify_images(spec, tx)
                self._apply_stage="backup"
                backed = self.backup(project, root, copy.deepcopy(tx))
                self._apply_stage="backup-admission"
                result = data.admission(tx,
                    verify_image=lambda p,row: p == project and self.attest(spec,row["source_sha"],row["image_digest"]) is True,
                    read_backup=lambda row: backed,
                    verify_capacity=lambda p,row: p==project and self.capacity(project,root) is True,
                    verify_custody=lambda p,row: p==project and self.custody(project,root) is True,
                    now=self.now())
                self._fence(sha, policy, spec, tx)
                return result
            def predecessor(request):
                require(request == tx, "registered-transaction-changed")
                self._apply_stage="authenticated-predecessor"
                self._predecessor(self.journal.load(), project, tx, root)
                receipt = self.auth(project, root, copy.deepcopy(tx), "predecessor-verified")
                require(gate.receipt_matches(receipt, tx, "predecessor-verified"), "registered-auth-unverified")
                self._fence(sha, policy, spec, tx)
                # Candidate download is gated by signed image, verified backup
                # and authenticated predecessor. It does not restart a service.
                self._apply_stage="candidate-cache"
                self.pull(spec, tx["candidate"])
                self.cached(spec, tx["predecessor"])
                self.cached(spec, tx["candidate"])
                self._fence(sha, policy, spec, tx)
                self._apply_stage="journal-switch"
                return receipt
            return self.journal.apply_registered(tx, root, admit=admit,
                                                 observe_predecessor=predecessor, host_guard=self.guard)

    def _active(self, lane):
        require(lane in adapter.LANES, "registered-lane-not-admitted")
        with self.journal.store.lock(), self.guard():
            item = self.journal.load()["active"]
            require(item is not None and item["transaction"]["lane"] == lane,
                    "registered-active-intent-unverified")
            tx = gate.checked_transaction(item["transaction"])
        # The root journal records an already admitted immutable signed tx.
        # Do not require the game main to remain frozen during recovery.
        sha = self.main(INFRA)
        policy = self.policy()
        require(isinstance(sha,str) and pkg.SHA.fullmatch(sha) and isinstance(policy,dict) and bool(policy),
                "registered-installed-policy-unverified")
        return sha, tx, policy

    def settle(self, lane, outcome):
        require(outcome in gate.OUTCOMES, "registered-outcome-not-admitted")
        sha, tx, policy = self._active(lane)
        project = adapter.LANES[lane]
        with self.snapshot(project, sha, installed_hashes=policy) as root:
            project, spec = self._verify_contract(root, tx)
            def verify(request):
                require(request == tx, "registered-transaction-changed")
                self._fence(sha, policy, spec, tx, current_candidate=False)
                row = tx["candidate" if outcome == "committed" else "predecessor"]
                require(self.attest(spec,row["source_sha"],row["image_digest"]) is True,
                        "registered-image-signature-unverified")
                self.projection(project,row["source_sha"],row["image_digest"],root)
                receipt = self.auth(project, root, copy.deepcopy(tx), outcome)
                require(gate.receipt_matches(receipt,tx,outcome), "registered-auth-unverified")
                self._fence(sha,policy,spec,tx,current_candidate=False)
                return receipt
            return self.journal.settle(tx, verify_actual=verify, host_guard=self.guard)

    def rollback(self, lane):
        """One exact failed-candidate rollback, never recapture its state."""
        sha, tx, policy = self._active(lane)
        project = adapter.LANES[lane]
        with self.snapshot(project, sha, installed_hashes=policy) as root:
            project, spec = self._verify_contract(root, tx)
            def failed(request):
                require(request == tx, "registered-transaction-changed")
                self._fence(sha,policy,spec,tx,current_candidate=False)
                self.identity(spec,tx["candidate"])
                # The fixed gate validates exact failure and release evidence.
                # A timeout, missing proof or unknown result is not failure.
                return self.auth(project,root,copy.deepcopy(tx),"candidate-failed")
            def admit(request):
                require(request == tx, "registered-transaction-changed")
                self._fence(sha,policy,spec,tx,current_candidate=False)
                self._verify_images(spec,tx)
                backed = self.existing_backup(project,root,copy.deepcopy(tx))
                result = data.admission(tx,
                    verify_image=lambda p,row:p==project and self.attest(spec,row["source_sha"],row["image_digest"]) is True,
                    read_backup=lambda row:backed,
                    verify_capacity=lambda p,row:p==project and self.capacity(project,root) is True,
                    verify_custody=lambda p,row:p==project and self.custody(project,root) is True,
                    now=self.now())
                self.cached(spec,tx["predecessor"])
                self.cached(spec,tx["candidate"])
                self.identity(spec,tx["candidate"])
                self._fence(sha,policy,spec,tx,current_candidate=False)
                return result
            return self.journal.rollback_registered(tx,root,admit=admit,verify_failure=failed,host_guard=self.guard)
