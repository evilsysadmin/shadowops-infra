#!/usr/bin/env python3
"""Read-only multiproject release observation; never dispatch or deploy."""
import argparse
import json
import os
import sys

import project_onboarding as onboarding
import project_release_admission as releases
import project_pages_inventory as pages
import project_staging_protection as protection
import project_source_read_report as source_reports

MAX_PROJECTS = 25


class SourceCredentialMissing(releases.AdmissionError):
    pass


class InventoryCredentialMissing(pages.InventoryError):
    pass


def observations(*, reader_factory, projects=None, references=None,
                 pages_client_factory=None, observe_protection=False,
                 matrix_report_path=None, execution=None, root=onboarding.ROOT):
    """Compare admitted metadata with optional caller-supplied reference SHAs.

    References are not live deployment receipts. No result authorizes a write.
    Validate the entire selection before any provider request.
    """
    if observe_protection and pages_client_factory is None:
        raise onboarding.OnboardingError("Protection observation requires staging inventory")
    registered = onboarding.fleet_release_catalog(root)
    names = sorted(registered) if projects is None else sorted(projects)
    references = {} if references is None else references
    if (not names or len(names) > MAX_PROJECTS or len(names) != len(set(names))
            or any(name not in registered for name in names)):
        raise onboarding.OnboardingError("Invalid reconciliation project selection")
    if (not isinstance(references, dict)
            or any(name not in names or not isinstance(sha, str)
                   or not releases.SHA.fullmatch(sha) for name, sha in references.items())):
        raise onboarding.OnboardingError("Invalid reconciliation reference SHA")
    matrix_rows = {}
    if matrix_report_path is not None:
        if execution is None:
            raise onboarding.OnboardingError("Matrix observation requires Infra execution identity")
        matrix_rows = source_reports.load_consolidated(matrix_report_path, root=root, **execution)
    staging = onboarding.catalog(root) if pages_client_factory is not None else {}
    results = []
    for name in names:
        policy, token_required = registered[name]
        ref = references.get(name)
        row = {"project": name, "repository": policy.repository,
               "reference_sha": ref, "reference_origin": "caller-supplied" if ref else None,
               "archive": "not-verified", "deployment": "not-verified",
               "publish_authorized": False}
        if name in matrix_rows:
            observed = matrix_rows[name]
            row["source_evidence"] = "same-run-matrix-report"
            row["source_freshness"] = "not-rechecked"
            if observed["status"] == "metadata-observed":
                row.update(status="candidate-observed-in-matrix",
                           source_sha=observed["proof"]["source_sha"], proof=observed["proof"])
            else:
                row.update(status="blocked", reason=observed["reason"])
        else:
            reader = None
            try:
                reader = reader_factory(name, policy, token_required)
                sha = releases.current_sha(reader, policy)
                row["source_sha"] = sha
                proof = releases.admit(reader, sha, policy)
            except SourceCredentialMissing:
                row.update(status="blocked", reason="source-read-credential-missing")
            except releases.SourceGithubUnavailable:
                row.update(status="blocked", reason="github-upstream-unavailable")
            except releases.SourceCIPending:
                row.update(status="blocked", reason="source-ci-pending")
            except releases.SourceSuperseded:
                row.update(status="blocked", reason="source-superseded")
            except (releases.AdmissionError, OSError):
                row.update(status="blocked", reason="strict-source-evidence-unavailable")
            else:
                row.update(status=("candidate-admitted" if ref is None else
                                   "candidate-matches-reference" if sha == ref else
                                   "candidate-differs-from-reference"),
                           proof=proof)
            finally:
                metrics = getattr(reader, "github_metrics", None)
                if isinstance(metrics, releases.GithubReadMetrics):
                    row["github_transport"] = metrics.snapshot()
        if pages_client_factory is not None:
            descriptor = staging.get(name)
            if descriptor is None:
                row["staging"] = {"status": "not-registered", "deployment": "not-verified"}
            else:
                frontend = descriptor["frontend"]
                try:
                    kwargs = {}
                    if observe_protection:
                        kwargs["protection_observer"] = lambda project: protection.observe(
                            project, project_name=frontend["project"], hostname=frontend["hostname"],
                            audience=descriptor["identity"]["audience"])
                    observed = pages.observe_canonical(
                        pages_client_factory(), project_name=frontend["project"],
                        hostname=frontend["hostname"], **kwargs)
                except InventoryCredentialMissing:
                    observed = {"status": "blocked", "reason": "inventory-read-credential-missing",
                                "deployment": "not-verified"}
                except (pages.InventoryError, OSError):
                    observed = {"status": "blocked", "reason": "provider-evidence-unavailable",
                                "deployment": "not-verified"}
                row["staging"] = observed
                if observed["status"] == "canonical-observed" and "proof" in row:
                    row["staging_alignment"] = (
                        "candidate-matches-canonical" if row["source_sha"] == observed["canonical_sha"]
                        else "candidate-differs-from-canonical")
        results.append(row)
    return {"schema_version": 1, "mode": "read-only", "projects": results,
            "deployment": "not-verified", "publish_authorized": False}


def reconciliation_plan(report):
    """Derive advisory next steps from observations, never a deployment permit."""
    plans = []
    for row in report["projects"]:
        stage = row.get("staging", {})
        status = stage.get("status")
        source_sha = row.get("source_sha")
        canonical_sha = stage.get("canonical_sha")
        proof = row.get("proof")
        admitted = (row.get("status") in {"candidate-admitted",
                    "candidate-matches-reference", "candidate-differs-from-reference"}
                    and isinstance(source_sha, str) and releases.SHA.fullmatch(source_sha)
                    and isinstance(proof, dict) and proof.get("source_sha") == source_sha)
        if row.get("status") == "candidate-observed-in-matrix":
            if status == "blocked" or stage.get("protection", {}).get("status") == "blocked":
                action, reason = "investigate-staging", "provider-evidence-incomplete"
            else:
                action, reason = "refresh-source-evidence", "matrix-head-not-rechecked"
        elif not admitted:
            action, reason = "wait-for-source-evidence", "strict-admission-required"
        elif status == "not-registered":
            action, reason = "no-staging-action", "source-only-registration"
        elif status == "absent":
            action, reason = "review-first-activation", "staging-resources-absent"
        elif stage.get("protection", {}).get("status") == "blocked":
            action, reason = "investigate-staging", "protection-evidence-blocked"
        elif status == "canonical-observed" and isinstance(canonical_sha, str) and releases.SHA.fullmatch(canonical_sha):
            if source_sha == canonical_sha:
                action, reason = "verify-existing-release", "canonical-sha-matches"
            else:
                action, reason = "review-release-candidate", "canonical-sha-differs"
        elif status == "blocked" or status == "canonical-observed":
            action, reason = "investigate-staging", "provider-evidence-incomplete"
        else:
            action, reason = "observe-staging", "canonical-evidence-required"
        plans.append({"project": row["project"], "action": action, "reason": reason,
                      "source_sha": source_sha, "canonical_sha": canonical_sha,
                      "archive": "not-verified", "deployment": "not-verified",
                      "identity": "not-verified", "publish_authorized": False})
    return {"schema_version": 1, "mode": "advisory-only", "projects": plans,
            "publish_authorized": False}


def scoped_reader_factory(*, environ, root=onboarding.ROOT):
    """Use the registered private secret name or a project-specific env name.

    No shared GH_TOKEN fallback across repositories; never retrieve credentials.
    """
    projects = onboarding.catalog(root)

    def reader(name, policy, token_required):
        descriptor = projects.get(name)
        secret = descriptor["source"]["read_secret"] if descriptor else None
        env_name = secret or name.upper().replace("-", "_") + "_SOURCE_READ_TOKEN"
        token = environ.get(env_name, "").strip()
        if token_required and not token:
            raise SourceCredentialMissing("Required source read credential unavailable")
        return releases.GithubEvidenceReader(policy, token, private=token_required)
    return reader


def inventory_client_from_env(environ):
    token = environ.get("CLOUDFLARE_INVENTORY_READ_TOKEN", "").strip()
    if not token:
        raise InventoryCredentialMissing("Required inventory read credential unavailable")
    return pages.CloudflareClient({
        "CLOUDFLARE_ACCOUNT_ID": environ.get("CLOUDFLARE_ACCOUNT_ID", ""),
        "CLOUDFLARE_API_TOKEN": token,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", action="append", help="Repeat to select projects; default all")
    parser.add_argument("--reference", action="append", default=[], metavar="PROJECT=SHA",
                        help="Caller-supplied comparison SHA, not a verified deployment")
    parser.add_argument("--observe-staging", action="store_true",
                        help="Read canonical Pages metadata with a dedicated inventory read token")
    parser.add_argument("--observe-protection", action="store_true",
                        help="Observe guest denial and login entry; requires --observe-staging")
    parser.add_argument("--plan", action="store_true",
                        help="Include advisory next steps; never dispatch or deploy")
    parser.add_argument("--matrix-report", help="Local same-run private source report; advisory only")
    args = parser.parse_args()
    try:
        if args.observe_protection and not args.observe_staging:
            raise onboarding.OnboardingError("Protection observation requires staging inventory")
        refs = {}
        for value in args.reference:
            name, sep, sha = value.partition("=")
            if not sep or name in refs:
                raise onboarding.OnboardingError("Invalid or duplicate reference")
            refs[name] = sha
        def inventory_client():
            return inventory_client_from_env(os.environ)
        matrix_options = {}
        if args.matrix_report:
            matrix_options = {"matrix_report_path": args.matrix_report, "execution": {
                "run_id": os.environ.get("GITHUB_RUN_ID", ""),
                "attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
                "infra_sha": os.environ.get("GITHUB_SHA", "")}}
        result = observations(reader_factory=scoped_reader_factory(environ=os.environ),
                              projects=args.project, references=refs,
                              pages_client_factory=inventory_client if args.observe_staging else None,
                              observe_protection=args.observe_protection, **matrix_options)
        if args.plan:
            result["plan"] = reconciliation_plan(result)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1 if any(row["status"] == "blocked"
                        or row.get("staging", {}).get("status") == "blocked"
                        or row.get("staging", {}).get("protection", {}).get("status") == "blocked"
                        for row in result["projects"]) else 0
    except onboarding.OnboardingError as exc:
        print("RELEASE_OBSERVATION_BLOCKED: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
