"""Shared read-only CI/artifact metadata admission. Packaging remains game-specific.

Only Infra-owned policy may choose a repository, workflow, jobs and size limit.
No source execution, credential access, ZIP extraction or deployment here.
"""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import urllib.error
import urllib.parse
import urllib.request
from github_evidence_retry import GithubReadMetrics, GithubUpstreamUnavailable, open_github_get

SHA = re.compile(r"[a-f0-9]{40}\Z")
RUN_EVENTS = ("push", "workflow_dispatch")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


class AdmissionError(ValueError):
    pass


class SourceGithubUnavailable(AdmissionError):
    """GitHub retries exhausted; still a hard admission failure."""


def verified_archive_bytes(path: Path, digest: str, max_zip: int) -> bytes:
    """Return bounded, digest-verified bytes, without extracting or trusting ZIP contents."""
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise AdmissionError("Artifact SHA256 receipt required")
    if type(max_zip) is not int or not 0 < max_zip <= 50 * 1024 * 1024:
        raise AdmissionError("Invalid archive byte budget")
    try:
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= max_zip:
            raise AdmissionError("Source artifact missing, linked or oversized")
        with path.open("rb") as stream:
            data = stream.read(max_zip + 1)
    except OSError:
        raise AdmissionError("Source artifact unreadable") from None
    if not 0 < len(data) <= max_zip:
        raise AdmissionError("Source artifact missing, linked or oversized")
    if hashlib.sha256(data).hexdigest() != digest.removeprefix("sha256:"):
        raise AdmissionError("Source artifact ZIP digest mismatch")
    return data


class AdmissionDeferred(AdmissionError):
    """Transient source state; never an admission proof."""


class SourceSuperseded(AdmissionDeferred):
    pass


class SourceCIPending(AdmissionDeferred):
    pass


@dataclass(frozen=True)
class ReleasePolicy:
    repository: str
    workflow: str
    jobs: tuple
    artifact_prefix: str
    max_zip: int
    # Tactical's legacy metadata contract does not require these fields.
    # New consumers must retain the strict defaults.
    require_head_repository: bool = True
    require_artifact_run: bool = True
    # The run event Infra accepts as evidence. Profiles fix it; a game can
    # never widen it. workflow_dispatch means an explicit export on main.
    event: str = "push"
    # Explicit, Infra-owned transition contract. Only an exact old job layout
    # can use it; a partial/mixed new layout cannot fall back to legacy.
    legacy_jobs: tuple = ()
    transition_jobs: tuple = ()

    def __post_init__(self):
        if (not re.fullmatch(r"evilsysadmin/[a-z0-9][a-z0-9-]*", self.repository)
                or self.event not in RUN_EVENTS
                or not re.fullmatch(r"[a-zA-Z0-9_-]+\.ya?ml", self.workflow)
                or not re.fullmatch(r"[a-z0-9-]+-", self.artifact_prefix)
                or type(self.max_zip) is not int or not 0 < self.max_zip <= 50 * 1024 * 1024
                or not self.jobs
                or len({name for name, _ in self.jobs}) != len(self.jobs)
                or any(not name or not steps for name, steps in self.jobs)
                or any(not layout or len({name for name, _ in layout}) != len(layout)
                       or any(not name or not steps for name, steps in layout)
                       for layout in self.transition_jobs)
                or (self.legacy_jobs and (
                    len({name for name, _ in self.legacy_jobs}) != len(self.legacy_jobs)
                    or any(not name or not steps for name, steps in self.legacy_jobs)))
                or len({frozenset(name for name, _ in layout) for layout in
                        (self.jobs, *((self.legacy_jobs,) if self.legacy_jobs else ()),
                         *self.transition_jobs)}) !=
                    1 + bool(self.legacy_jobs) + len(self.transition_jobs)):
            raise AdmissionError("Invalid trusted release policy")


# Infra-owned named profiles. Consumers supply identity and budget, not jobs,
# workflow filenames or provenance flags.
PROTECTED_WEB_STEPS = frozenset({
    "Test simulation", "Build", "Verify protected staging distribution contract",
    "Browser smoke", "Record source revision", "Upload validated staging candidate",
})
# Tactical's CI splits one exact immutable build into reviewed browser jobs.
# Each layout requires every shard and the final immutable-build gate.
TACTICAL_THREE_SHARD_JOBS = (
    ("prepare", frozenset({
        "Check browser smoke syntax", "Install dependencies", "Test simulation", "Build",
        "Verify protected staging distribution contract",
        "Fingerprint the immutable browser distribution", "Retain the single build for all browser shards",
    })),
    *((f"browser ({shard})", frozenset({
        "Install dependencies", "Download exact build",
        "Verify the identical build before browser smoke", "Install Chromium", "Browser smoke",
    })) for shard in ("field", "stock", "scenarios")),
    ("validate", frozenset({
        "Require preparation and every browser shard to pass", "Download exact tested distribution",
        "Verify all shards tested this immutable distribution", "Record source revision",
        "Upload validated staging candidate",
    })),
)
TACTICAL_SHARDED_JOBS = (
    *TACTICAL_THREE_SHARD_JOBS[:-1],
    *((f"browser ({shard})", TACTICAL_THREE_SHARD_JOBS[1][1]) for shard in ("maps", "contracts")),
    TACTICAL_THREE_SHARD_JOBS[-1],
)
TACTICAL_LEGACY_JOBS = (("validate", PROTECTED_WEB_STEPS),)
SEALED_HTML_JOBS = (
    ("smoke", frozenset({
        "Test private release packaging contract (offline)",
        "Verify desktop, mobile and 12 levels",
    })),
    ("package-private-candidate", frozenset({
        "Verify source-pinned release package policy (offline)",
        "Build immutable private candidate for Infra admission",
        "Upload exact SHA-bound candidate; never deploy publicly",
    })),
)
SEALED_HTML_MAX_ZIP = 2_000_000
# Godot Web: the build ships from a private R2 bucket behind Identity, never
# as Pages files (WASM exceeds the Pages per-file limit). Every push to main
# exports and uploads a candidate; the staging signal asks for its delivery.
PRIVATE_R2_GODOT_JOBS = (
    ("export", frozenset({
        "Import and export a non-published candidate",
        "Boot the export in Chromium",
        "Upload SHA-bound Web candidate for Infra admission",
    })),
)


# Vite consumer of the same private-R2 publication system. Source CI retains
# a single built distribution and proves the protected browser contract before
# handing bytes to Infra; it never receives publication credentials.
PRIVATE_R2_VITE_JOBS = (
    ("Validate private Vite candidate", frozenset({
        "Test confirmed server browser contracts",
        "Build immutable Vite distribution",
        "Boot protected browser candidate in Chromium",
        "Verify source-pinned release package",
        "Upload SHA-bound Web candidate for Infra admission",
    })),
)
PRIVATE_R2_VITE_MAX_ZIP = 16 * 1024 * 1024


def profile_policy(profile, repository, artifact_namespace, max_zip):
    """Build a strict metadata policy from an Infra-owned release profile."""
    if not isinstance(artifact_namespace, str) or not re.fullmatch(
            r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", artifact_namespace):
        raise AdmissionError("Invalid artifact namespace")
    if profile == "protected-web-v1":
        # The delivery/profile contract is unchanged. Only Tactical's exact
        # registered source gained a sharded CI layout; other games still
        # require the original single-job proof.
        if repository == "evilsysadmin/tactical-shadowops" and artifact_namespace == "tactical-staging":
            return ReleasePolicy(repository, "ci.yml", TACTICAL_SHARDED_JOBS,
                                 artifact_namespace + "-", max_zip,
                                 legacy_jobs=TACTICAL_LEGACY_JOBS,
                                 transition_jobs=(TACTICAL_THREE_SHARD_JOBS,))
        return ReleasePolicy(repository, "ci.yml",
                             (("validate", PROTECTED_WEB_STEPS),),
                             artifact_namespace + "-", max_zip)
    if profile == "sealed-html-v1":
        if type(max_zip) is not int or not 0 < max_zip <= SEALED_HTML_MAX_ZIP:
            raise AdmissionError("Sealed HTML artifact budget exceeded")
        return ReleasePolicy(repository, "pages.yml", SEALED_HTML_JOBS,
                             artifact_namespace + "-private-release-", max_zip)
    if profile == "private-r2-godot-v1":
        return ReleasePolicy(repository, "web-export.yml", PRIVATE_R2_GODOT_JOBS,
                             artifact_namespace + "-", max_zip)
    if profile == "private-r2-vite-v1":
        if type(max_zip) is not int or not 0 < max_zip <= PRIVATE_R2_VITE_MAX_ZIP:
            raise AdmissionError("Private Vite artifact budget exceeded")
        return ReleasePolicy(repository, "ci.yml", PRIVATE_R2_VITE_JOBS,
                             artifact_namespace + "-", max_zip)
    raise AdmissionError("Unknown trusted release profile")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AdmissionError("Unexpected GitHub evidence redirect")


class GithubEvidenceReader:
    """Bounded GET-only metadata reader for a validated release policy."""
    def __init__(self, policy, token="", *, private=True):
        if private and not token:
            raise AdmissionError("GH_TOKEN required for private source evidence")
        self.policy = policy
        self.token = token
        self.opener = urllib.request.build_opener(_NoRedirect())
        self.github_metrics = GithubReadMetrics()

    def _allowed_route(self):
        prefix = "/repos/" + self.policy.repository
        return (
            re.escape(prefix) + r"(?:/commits/main|/actions/workflows/"
            + re.escape(self.policy.workflow)
            + r"/runs\?head_sha=[a-f0-9]{40}&branch=main&event="
            + re.escape(self.policy.event) + r"&per_page=50"
            + r"|/actions/runs/[1-9][0-9]*/(?:jobs|artifacts)\?per_page=100"
            + r"|/compare/[a-f0-9]{40}\.\.\.[a-f0-9]{40}\?per_page=1)"
        )

    def get(self, path):
        if not isinstance(path, str) or not re.fullmatch(self._allowed_route(), path):
            raise AdmissionError("GitHub evidence path outside allowlist")
        headers = {"Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request("https://api.github.com" + path,
                                         headers=headers, method="GET")
        try:
            with open_github_get(self.opener, request, timeout=20, metrics=self.github_metrics) as response:
                if response.status != 200:
                    raise AdmissionError("Source API non-200")
                raw = response.read(2_000_001)
                if len(raw) > 2_000_000:
                    raise AdmissionError("Source API response too large")
                result = json.loads(raw)
                if not isinstance(result, dict):
                    raise AdmissionError("Source API response invalid")
                return result
        except AdmissionError:
            raise
        except GithubUpstreamUnavailable as exc:
            raise SourceGithubUnavailable(str(exc)) from None
        except (OSError, ValueError, UnicodeError) as exc:
            raise AdmissionError("Source evidence unavailable: " + type(exc).__name__) from None


def current_sha(reader, policy):
    data = reader.get(f"/repos/{policy.repository}/commits/main")
    sha = data.get("sha") if isinstance(data, dict) else None
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise AdmissionError("Cannot establish current source main")
    return sha


def _require_lineage(reader, expected_sha, policy, allow_ancestor):
    current = current_sha(reader, policy)
    if current == expected_sha:
        return
    if not allow_ancestor:
        raise SourceSuperseded("Source main has advanced or does not match")
    # Only an immutable upload of an explicit export may lag main, and only
    # when main contains it: strictly ahead, never behind or diverged.
    data = reader.get(f"/repos/{policy.repository}/compare/{expected_sha}...{current}?per_page=1")
    base = data.get("base_commit") if isinstance(data, dict) else None
    merge = data.get("merge_base_commit") if isinstance(data, dict) else None
    if not (isinstance(data, dict) and data.get("status") == "ahead"
            and type(data.get("ahead_by")) is int and data["ahead_by"] > 0
            and type(data.get("behind_by")) is int and data["behind_by"] == 0
            and isinstance(base, dict) and base.get("sha") == expected_sha
            and isinstance(merge, dict) and merge.get("sha") == expected_sha):
        raise AdmissionError("Source is not an ancestor of current main")


def admit(reader, expected_sha, policy, *, allow_ancestor=False):
    """Exact current main by default; allow_ancestor admits an older main commit."""
    if not isinstance(expected_sha, str) or not SHA.fullmatch(expected_sha):
        raise AdmissionError("Exact lowercase 40-hex source main SHA required")
    _require_lineage(reader, expected_sha, policy, allow_ancestor)
    proof = _admit_evidence(reader, expected_sha, policy)
    _require_lineage(reader, expected_sha, policy, allow_ancestor)
    return proof


def _same_repository(run, policy):
    """GitHub reports the repository's display casing; names are unique per
    owner regardless of case, and policies hold the lowercase slug."""
    origin = run.get("head_repository")
    name = origin.get("full_name") if isinstance(origin, dict) else None
    return isinstance(name, str) and name.lower() == policy.repository


def _admit_evidence(reader, expected_sha, policy):
    """Validate immutable CI and artifact provenance; caller must fence lineage."""
    prefix = "/repos/" + policy.repository
    query = urllib.parse.urlencode({
        "head_sha": expected_sha, "branch": "main", "event": policy.event, "per_page": 50,
    })
    result = reader.get(f"{prefix}/actions/workflows/{policy.workflow}/runs?" + query)
    runs = result.get("workflow_runs") if isinstance(result, dict) else None
    if not isinstance(runs, list):
        raise AdmissionError("Source CI run inventory unavailable")
    # Only an absent or explicitly pending exact-source CI is transient.
    # Invalid provenance, failed/cancelled CI and invalid proof stay hard errors.
    matching = [run for run in runs if isinstance(run, dict)
                and run.get("head_sha") == expected_sha
                and run.get("head_branch") == "main" and run.get("event") == policy.event]
    for run in runs:
        if not isinstance(run, dict) or any((
            run.get("head_sha") != expected_sha,
            run.get("head_branch") != "main",
            run.get("event") != policy.event,
            run.get("status") != "completed",
            run.get("conclusion") != "success",
        )):
            continue
        if policy.require_head_repository and not _same_repository(run, policy):
            continue
        run_id = run.get("id")
        if type(run_id) is not int or run_id <= 0:
            raise AdmissionError("Source CI run ID invalid")
        result = reader.get(f"{prefix}/actions/runs/{run_id}/jobs?per_page=100")
        jobs = result.get("jobs") if isinstance(result, dict) else None
        if not isinstance(jobs, list):
            raise AdmissionError("Source CI job evidence missing")
        required_jobs = policy.jobs
        if policy.legacy_jobs or policy.transition_jobs:
            # Require the complete, unique layout as observed from one CI run.
            # No step-level fallback from a failed, partial or mixed sharded run.
            names = [job.get("name") for job in jobs if isinstance(job, dict)
                     and isinstance(job.get("name"), str)]
            if len(names) != len(jobs) or len(set(names)) != len(names):
                raise AdmissionError("Unexpected source CI job layout")
            layouts = (policy.jobs, *((policy.legacy_jobs,) if policy.legacy_jobs else ()),
                       *policy.transition_jobs)
            matched = [layout for layout in layouts if set(names) == {name for name, _ in layout}]
            if len(matched) != 1:
                raise AdmissionError("Unexpected source CI job layout")
            required_jobs = matched[0]
        for job_name, required in required_jobs:
            matches = [job for job in jobs if isinstance(job, dict)
                       and job.get("name") == job_name]
            if len(matches) != 1:
                raise AdmissionError("Unique source job required: " + job_name)
            job = matches[0]
            if (job.get("status") != "completed" or job.get("conclusion") != "success"
                    or not job.get("completed_at")):
                raise AdmissionError("Source CI job not green")
            steps = job.get("steps")
            if not isinstance(steps, list):
                raise AdmissionError("Source CI step evidence unavailable")
            passed = {step.get("name") for step in steps if isinstance(step, dict)
                      and step.get("status") == "completed"
                      and step.get("conclusion") == "success"}
            if not required.issubset(passed):
                raise AdmissionError("Required source CI step skipped")
        result = reader.get(f"{prefix}/actions/runs/{run_id}/artifacts?per_page=100")
        artifacts = result.get("artifacts") if isinstance(result, dict) else None
        if not isinstance(artifacts, list):
            raise AdmissionError("Source artifacts unavailable")
        name = policy.artifact_prefix + expected_sha
        matches = [a for a in artifacts if isinstance(a, dict) and a.get("name") == name]
        if len(matches) != 1:
            raise AdmissionError("Unique source dist artifact required")
        item = matches[0]
        if (item.get("expired") is not False
                or type(item.get("id")) is not int or item["id"] <= 0
                or type(item.get("size_in_bytes")) is not int
                or not 0 < item["size_in_bytes"] <= policy.max_zip
                or not isinstance(item.get("digest"), str)
                or not DIGEST.fullmatch(item["digest"])):
            raise AdmissionError("Source artifact missing SHA256, expired or oversized")
        if policy.require_artifact_run:
            origin = item.get("workflow_run")
            if (not isinstance(origin, dict) or origin.get("id") != run_id
                    or origin.get("head_sha") != expected_sha or origin.get("head_branch") != "main"):
                raise AdmissionError("Source artifact run provenance mismatch")
        return {"source_sha": expected_sha, "run_id": run_id, "artifact_id": item["id"],
                "artifact_digest": item["digest"], "artifact_name": name}
    if not matching and not runs:
        raise SourceCIPending("Exact-main source CI push run not visible yet")
    if matching and len(matching) == len(runs) and all(
            (not policy.require_head_repository or _same_repository(run, policy))
            and run.get("status") in {"queued", "in_progress", "requested", "waiting", "pending"}
            and run.get("conclusion") is None
            for run in matching):
        raise SourceCIPending("Exact-main source CI push run pending")
    raise AdmissionError("No green exact-main source CI push run")
