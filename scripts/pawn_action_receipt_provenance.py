"""Read-only authentication of exact protected cutover receipt artifacts.

No release selection, approval or deletion. A verified artifact is evidence
of its producing run, not a new audit of the current deployment or R2 bytes.
"""
import hashlib
import io
import json
import stat
import urllib.error
import urllib.request
import zipfile

from pawn_action_locked_pages_deploy import NoRedirect
from pawn_action_private_release_prepare import signed_url
from pawn_action_retention_selection import canonical
from pawn_action_source_admission import AdmissionError, DIGEST, SHA

REPO = "evilsysadmin/shadowops-infra"
PREFIX = "/repos/" + REPO
WORKFLOW = ".github/workflows/pawn-action-private-release.yml"
WORKFLOW_ID = 452765477
INTRO = "31edc6351f3c95dc94923793ac2d242ac202bbed"
MAX_JSON = 2_000_000
MAX_ZIP = 64 * 1024
MAX_RECEIPT = 32 * 1024
STEPS = {
    "Upload only exact private immutable objects and verify SHA256 readback",
    "Verify all private release bytes and bind only Pawn Action staging",
    "Audit live canonical HTTPS, login shell and immutable aliases",
    "Create exact cutover receipt for future retention",
    "Preserve exact cutover receipt",
}


def positive(value):
    return type(value) is int and value > 0


def require(condition, message):
    if not condition:
        raise AdmissionError(message)


def completed(value):
    return value.get("status") == "completed" and value.get("conclusion") == "success"


def run_identity(run, run_id, attempt):
    require(isinstance(run, dict) and run.get("id") == run_id
            and run.get("run_attempt") == attempt
            and run.get("workflow_id") == WORKFLOW_ID
            and run.get("path") == WORKFLOW
            and run.get("head_branch") == "main"
            and run.get("event") == "workflow_dispatch"
            and run.get("repository", {}).get("full_name") == REPO
            and run.get("head_repository", {}).get("full_name") == REPO
            and isinstance(run.get("head_sha"), str) and SHA.fullmatch(run["head_sha"])
            and completed(run), "Receipt producer is not an exact successful main dispatch")


def complete_rows(result, field):
    rows = result.get(field) if isinstance(result, dict) else None
    require(isinstance(rows, list) and type(result.get("total_count")) is int
            and result["total_count"] == len(rows) <= 100
            and all(isinstance(row, dict) for row in rows),
            "Incomplete or malformed Actions inventory")
    return rows


def verify_jobs(result, run_id, attempt, sha):
    jobs = [row for row in complete_rows(result, "jobs") if row.get("name") == "release"]
    require(len(jobs) == 1, "Exactly one release job required")
    job = jobs[0]
    require(job.get("run_id") == run_id and job.get("run_attempt") == attempt
            and job.get("head_sha") == sha and completed(job),
            "Release job does not match exact producer attempt")
    steps = job.get("steps")
    require(isinstance(steps, list) and all(isinstance(s, dict) for s in steps),
            "Release steps unavailable")
    for name in STEPS:
        matched = [s for s in steps if s.get("name") == name]
        require(len(matched) == 1 and completed(matched[0]), "Receipt production step not successful")


def select_artifact(result, run, artifact_id):
    name = "pawn-action-release-receipt-%d-%d" % (run["id"], run["run_attempt"])
    rows = [r for r in complete_rows(result, "artifacts") if r.get("name") == name]
    require(len(rows) == 1, "Exactly one receipt artifact required")
    item = rows[0]
    require(item.get("id") == artifact_id and item.get("expired") is False
            and positive(item.get("size_in_bytes")) and item["size_in_bytes"] <= MAX_ZIP
            and isinstance(item.get("digest"), str) and DIGEST.fullmatch(item["digest"]),
            "Receipt artifact identity or digest unavailable")
    origin = item.get("workflow_run")
    if origin is not None:
        require(isinstance(origin, dict) and origin.get("id") == run["id"]
                and origin.get("head_sha") == run["head_sha"]
                and origin.get("head_branch") == "main",
                "Receipt artifact run metadata differs")
    return item


def decode(raw, item, run):
    require(isinstance(raw, bytes) and len(raw) == item["size_in_bytes"] <= MAX_ZIP
            and "sha256:" + hashlib.sha256(raw).hexdigest() == item["digest"],
            "Receipt ZIP digest or size mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            require(len(members) == 1, "Unexpected receipt ZIP members")
            member = members[0]
            require(member.filename == "pawn-action-release-receipt.json"
                    and not member.is_dir() and not stat.S_ISLNK(member.external_attr >> 16)
                    and 0 < member.file_size <= MAX_RECEIPT,
                    "Unsafe receipt ZIP entry")
            data = archive.read(member)
            def unique(pairs):
                value = {}
                for key, entry in pairs:
                    require(key not in value, "Duplicate receipt JSON key")
                    value[key] = entry
                return value
            value = canonical(json.loads(data.decode("utf-8"), object_pairs_hook=unique))
    except (OSError, ValueError, UnicodeError, zipfile.BadZipFile, RuntimeError) as exc:
        raise AdmissionError("Invalid receipt archive") from None
    producer = value["producer"]
    require(producer["infraSha"] == run["head_sha"]
            and producer["runId"] == run["id"]
            and producer["runAttempt"] == run["run_attempt"],
            "Receipt payload differs from producer")
    return value


def ancestry(result, sha):
    if sha == INTRO:
        return
    require(isinstance(result, dict) and result.get("status") == "ahead"
            and result.get("behind_by") == 0
            and positive(result.get("ahead_by"))
            and result.get("base_commit", {}).get("sha") == INTRO
            and result.get("merge_base_commit", {}).get("sha") == INTRO,
            "Receipt producer predates or diverges from reviewed producer introduction")


class Reader:
    def __init__(self, token, opener=None):
        require(bool(token), "Infra Actions read credential required")
        self.token = token
        self.opener = opener or urllib.request.build_opener(NoRedirect())

    def request(self, path):
        require(path.startswith(PREFIX + "/") and not path.startswith("//"),
                "Unexpected Infra API path")
        return urllib.request.Request("https://api.github.com" + path, headers={
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })

    def get(self, path):
        try:
            with self.opener.open(self.request(path), timeout=20) as response:
                require(response.status == 200, "Unexpected Infra evidence response")
                raw = response.read(MAX_JSON + 1)
            require(len(raw) <= MAX_JSON, "Oversized Infra evidence")
            return json.loads(raw)
        except (OSError, ValueError, UnicodeError):
            raise AdmissionError("Infra evidence unavailable") from None

    def download(self, artifact_id):
        require(positive(artifact_id), "Invalid receipt artifact ID")
        try:
            try:
                with self.opener.open(self.request(f"{PREFIX}/actions/artifacts/{artifact_id}/zip"), timeout=20):
                    raise AdmissionError("Expected signed artifact redirect")
            except urllib.error.HTTPError as error:
                require(error.code == 302 and error.headers is not None, "Receipt download unavailable")
                url = signed_url(error.headers.get("Location", ""))
            # Never forward the Infra token to the signed destination.
            with self.opener.open(urllib.request.Request(url), timeout=30) as response:
                require(response.status == 200 and response.geturl() == url, "Unverified signed receipt response")
                raw = response.read(MAX_ZIP + 1)
            require(len(raw) <= MAX_ZIP, "Oversized receipt ZIP")
            return raw
        except (OSError, ValueError):
            raise AdmissionError("Receipt download failed") from None


def read_receipt(reader, run_id, attempt, artifact_id):
    require(all(positive(x) for x in (run_id, attempt, artifact_id)), "Exact producer IDs required")
    root = f"{PREFIX}/actions/runs/{run_id}"
    run = reader.get(root)
    run_identity(run, run_id, attempt)
    sha = run["head_sha"]
    if sha != INTRO:
        ancestry(reader.get(f"{PREFIX}/compare/{INTRO}...{sha}?per_page=1"), sha)
    verify_jobs(reader.get(f"{root}/attempts/{attempt}/jobs?per_page=100"), run_id, attempt, sha)
    artifacts = reader.get(root + "/artifacts?per_page=100")
    item = select_artifact(artifacts, run, artifact_id)
    value = decode(reader.download(artifact_id), item, run)
    # A rerun during retrieval invalidates this snapshot.
    run_identity(reader.get(root), run_id, attempt)
    return value
