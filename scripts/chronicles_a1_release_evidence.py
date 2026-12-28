"""Read-only Chronicle authenticated release evidence for the common A1 gate.

Reuse the existing two-line generation receipt and exact producer attempt.
An injected read-only transport retrieves public Infra evidence; no new
artifact, credentials, runtime call, dispatch, or mutation route is created.
Historical receipt and public health are not live session rollback proof.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import re
import stat
import zipfile

import a1_release_gate as gate
import chronicles_staging_receipt as staging

PREFIX = "/repos/" + staging.INFRA
REPO_ID = 1421049151
WORKFLOW_ID = 387153004
MAX_ZIP = 65536
MAX_WRAPPER = 1048576
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
STEPS = (
    "Execute only the restricted Chronicles API deployer",
    "Public smoke through the Chronicles tunnel",
    "Prove public staging API serves the admitted source SHA",
    "Player-path smoke (register, run, save, reload; account always deleted)",
    "Record successfully verified staging generation",
    "Publish verified generation receipt (idempotent future sync)",
)
JOB_NAMES = {
    "Run the admitted API on the A1 via its root wrapper ()",
    "Run the admitted API on the A1 via its root wrapper (staging)",
}


def require(ok, reason):
    if not ok:
        raise staging.ReceiptError(reason)


def positive(value):
    return type(value) is int and value > 0


def generation(run_id, attempt):
    # Unique, ordered generation per Actions run attempt. Bound before doing
    # arithmetic; repeat attempts cannot masquerade as the same transaction.
    require(positive(run_id) and positive(attempt) and attempt < 1000
            and run_id <= (2**53-1000)//1000, "invalid-workflow-generation")
    return run_id*1000 + attempt


def completed(row):
    return isinstance(row, dict) and row.get("status") == "completed" and row.get("conclusion") == "success"


def repo(row):
    return isinstance(row, dict) and row.get("full_name") == staging.INFRA and row.get("id") == REPO_ID


def source_sha(value):
    require(isinstance(value, str) and staging.SHA.fullmatch(value), "invalid-source-sha")
    return value


def rows(data, field):
    values = data.get(field) if isinstance(data, dict) else None
    require(isinstance(values, list) and type(data.get("total_count")) is int
            and data["total_count"] == len(values) <= 100 and all(isinstance(v, dict) for v in values),
            "incomplete-actions-evidence")
    return values


def timestamp(raw):
    try:
        require(isinstance(raw, str) and raw.endswith("Z"), "invalid-evidence-time")
        return dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        raise staging.ReceiptError("invalid-evidence-time") from None


def run_identity(run, run_id, attempt):
    require(completed(run) and positive(run.get("id")) and positive(run.get("run_attempt"))
            and run.get("id") == run_id and run.get("run_attempt") == attempt
            and run.get("workflow_id") == WORKFLOW_ID and run.get("path") == staging.API_WORKFLOW
            and run.get("event") in staging.EVENTS and run.get("head_branch") == "main"
            and repo(run.get("repository")) and repo(run.get("head_repository")), "untrusted-staging-run")
    source_sha(run.get("head_sha"))
    timestamp(run.get("run_started_at"))


def verify_jobs(data, run):
    found = [j for j in rows(data,"jobs") if j.get("name") in JOB_NAMES]
    require(len(found)==1, "unique-staging-job-required")
    job = found[0]
    require(completed(job) and job.get("run_id")==run["id"] and job.get("run_attempt")==run["run_attempt"]
            and job.get("head_sha")==run["head_sha"], "wrong-staging-job-attempt")
    steps = job.get("steps")
    require(isinstance(steps,list) and len(steps)<=100, "job-steps-unavailable")
    previous = timestamp(run["run_started_at"])
    proof = {}
    for name in STEPS:
        matched=[s for s in steps if isinstance(s,dict) and s.get("name")==name]
        require(len(matched)==1 and completed(matched[0]), "required-staging-step-failed")
        start,end=timestamp(matched[0].get("started_at")),timestamp(matched[0].get("completed_at"))
        require(previous<=start<=end,"wrong-staging-step-order")
        previous=end;proof[name]=(start,end)
    return proof


def select_artifact(data, run, proof, artifact_id, source):
    name="chronicles-api-staging-"+source
    found=[a for a in rows(data,"artifacts") if a.get("name")==name]
    require(len(found)==1,"unique-staging-receipt-required")
    item=found[0];origin=item.get("workflow_run")
    require(item.get("id")==artifact_id and item.get("expired") is False
            and positive(item.get("size_in_bytes")) and item["size_in_bytes"]<=MAX_ZIP
            and isinstance(item.get("digest"),str) and DIGEST.fullmatch(item["digest"])
            and isinstance(origin,dict) and origin.get("id")==run["id"]
            and origin.get("head_sha")==run["head_sha"] and origin.get("head_branch")=="main"
            and origin.get("head_repository_id")==REPO_ID and origin.get("repository_id")==REPO_ID,
            "untrusted-staging-receipt")
    # Reject an older artifact left by a prior attempt of the same run.
    created = timestamp(item.get("created_at"))
    upload_start,upload_end=proof[STEPS[-1]]
    require(upload_start<=created<=upload_end,"receipt-not-from-exact-upload-step")
    return item


def unpack(raw, item, source):
    require(isinstance(raw,bytes) and len(raw)==item["size_in_bytes"]<=MAX_ZIP
            and "sha256:"+hashlib.sha256(raw).hexdigest()==item["digest"],"receipt-archive-digest-mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members=archive.infolist()
            require(len(members)==1,"unique-receipt-entry")
            entry=members[0]
            require(entry.filename=="generation.txt" and not entry.is_dir()
                    and not stat.S_ISLNK(entry.external_attr>>16) and entry.file_size==113,
                    "invalid-receipt-entry")
            with archive.open(entry) as stream:
                data=stream.read(114).decode("ascii")
        match=re.fullmatch(r"([0-9a-f]{40})\n(sha256:[0-9a-f]{64})\n",data)
        require(match is not None and match[1]==source,"receipt-source-mismatch")
        return match[2]
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile):
        raise staging.ReceiptError("invalid-generation-receipt") from None


def wrapper_digest(reader, infra):
    row=reader.get(PREFIX+"/contents/host/chronicles-api-deploy.py?ref="+infra)
    require(isinstance(row,dict) and row.get("path")=="host/chronicles-api-deploy.py"
            and row.get("type")=="file" and row.get("encoding")=="base64"
            and positive(row.get("size")) and row["size"]<=MAX_WRAPPER
            and isinstance(row.get("content"),str) and len(row["content"])<=MAX_WRAPPER*2,
            "wrapper-evidence-unavailable")
    try:
        data=base64.b64decode(row["content"].replace("\n",""),validate=True)
    except ValueError:
        raise staging.ReceiptError("invalid-wrapper-encoding") from None
    require(len(data)==row["size"],"wrapper-size-mismatch")
    return "sha256:"+hashlib.sha256(data).hexdigest()


def read(reader, *, run_id, attempt, artifact_id, source, trusted_head, live_build, healthy):
    """Return bounded evidence, not a write permit or a rollback receipt."""
    source, trusted_head=source_sha(source),source_sha(trusted_head)
    gen=generation(run_id,attempt)
    require(positive(artifact_id),"invalid-artifact-id")
    root=PREFIX+f"/actions/runs/{run_id}"
    require(reader.get(PREFIX+"/commits/main").get("sha")==trusted_head,"infra-source-changed")
    run=reader.get(root)
    run_identity(run,run_id,attempt)
    infra=run["head_sha"]
    if infra!=trusted_head:
        relation=reader.get(PREFIX+f"/compare/{infra}...{trusted_head}?per_page=1")
        require(relation.get("status")=="ahead" and relation.get("behind_by")==0
                and positive(relation.get("ahead_by")) and relation.get("base_commit",{}).get("sha")==infra
                and relation.get("merge_base_commit",{}).get("sha")==infra,"untrusted-infra-lineage")
    proof=verify_jobs(reader.get(root+f"/attempts/{attempt}/jobs?per_page=100"),run)
    item=select_artifact(reader.get(root+"/artifacts?per_page=100"),run,proof,artifact_id,source)
    image=unpack(reader.download(artifact_id),item,source)
    contract=wrapper_digest(reader,infra)
    require(live_build()==source and healthy() is True and live_build()==source,"public-api-no-longer-exact")
    latest=reader.get(root)
    run_identity(latest,run_id,attempt)
    require(latest["head_sha"]==infra and latest["run_started_at"]==run["run_started_at"],"producer-changed")
    require(reader.get(PREFIX+"/commits/main").get("sha")==trusted_head,"infra-source-changed")
    return {"release":{"generation":gen,"source_sha":source,"image_digest":image,"contract_digest":contract},
            "run_id":run_id,"attempt":attempt,"artifact_id":artifact_id,"infra_sha":infra,
            "authenticated_journey":"verified-producing-attempt","public_api":"exact-healthy",
            "rollback_verified":False,"mutation_authorized":False}


def candidate_receipt(tx, reader, *, run_id, attempt, artifact_id, trusted_head,
                      live_build, healthy, observe_runtime):
    """Must construct proof from independent readers, not caller JSON.

    The live host observer is still to be wired to the reviewed fixed operator.
    Public build/health alone cannot identify its exact running image digest.
    Never returns a rollback receipt from an older successful run.
    """
    tx=gate.checked_transaction(tx)
    require(tx["lane"]=="chronicles-api"
            and generation(run_id,attempt)==tx["candidate"]["generation"],"wrong-candidate-attempt")
    def exact_runtime():
        actual=observe_runtime(tx)
        gate.release(actual)
        require(actual==tx["candidate"],"runtime-image-or-contract-not-exact")
    exact_runtime()
    evidence=read(reader,run_id=run_id,attempt=attempt,artifact_id=artifact_id,
                  source=tx["candidate"]["source_sha"],trusted_head=trusted_head,
                  live_build=live_build,healthy=healthy)
    require(evidence["release"]==tx["candidate"],"candidate-evidence-not-exact")
    exact_runtime()
    return gate.expected_receipt(tx,"committed")
