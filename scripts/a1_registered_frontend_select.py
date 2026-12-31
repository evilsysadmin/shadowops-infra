"""Select an advisory frontend witness just before each exact browser challenge.

No Cloudflare/OCI credentials or writes. The browser, not the artifact,
proves the currently served protected release; the root owns all API writes.
"""
import os
import sys
import staging_dispatch as dispatch
import tactical_composite_receipt_consumer as consumer
from tactical_composite_receipt_discovery import InfraReader, RUNS, MAX_RUNS
from project_release_admission import AdmissionError


def select(reader, anchor, current, infra, *, compatible=dispatch.train_frontend_compatible):
    dispatch.require(all(isinstance(x, str) and dispatch.SHA.fullmatch(x) for x in (anchor, current, infra)))
    rows = reader.get(RUNS).get("workflow_runs")
    dispatch.require(isinstance(rows, list) and 0 < len(rows) <= MAX_RUNS)
    for row in rows:
        dispatch.require(isinstance(row, dict))
        run, attempt = row.get("id"), row.get("run_attempt")
        if not (consumer.valid_id(run) and consumer.valid_id(attempt)):
            continue
        try:
            value, source_infra = consumer.read_publisher_receipt(reader, reader.download,
                run_id=run, attempt=attempt, trusted_head=infra)
        except AdmissionError:
            continue
        sha = value.get("source_sha")
        # Only advisory selection. Never use a receipt to authorize a mutation or
        # infer the currently served release: the exact browser check follows.
        dispatch.require(value.get("schema") == 1 and type(value.get("schema")) is int
            and value.get("application") == "tactical-shadowops" and value.get("environment") == "staging"
            and value.get("authority") == "publisher-receipt-not-runtime-attestation"
            and value.get("infra_sha") == source_infra and value.get("infra_run_id") == run
            and value.get("infra_run_attempt") == attempt and isinstance(sha, str) and dispatch.SHA.fullmatch(sha))
        compatible(anchor, sha)
        compatible(sha, current)
        return sha
    raise dispatch.Blocked("no verified publisher receipt")


def main(env=os.environ):
    try:
        dispatch.check_context(env, "workflow_dispatch")
        dispatch.require(env.get("GITHUB_WORKFLOW_REF") == dispatch.REGISTERED_TRAIN_REF
            and env.get("GITHUB_ACTOR") == env.get("GITHUB_TRIGGERING_ACTOR") == "github-actions[bot]"
            and env.get("INFRA_SHA") == env.get("GITHUB_SHA"))
        infra = env["INFRA_SHA"]
        dispatch.require(dispatch.gh("repos/"+dispatch.REPO+"/git/ref/heads/main")["object"]["sha"] == infra)
        current = dispatch.gh("repos/evilsysadmin/tactical-shadowops/git/ref/heads/main")["object"]["sha"]
        sha = select(InfraReader(env.get("GH_TOKEN", "")), env["FRONTEND_ANCHOR"], current, infra)
        # This is not a publish lock; admission rechecks ancestry at each stage
        # and both browser canaries compare /release.json to their exact SHA.
        with open(env["GITHUB_OUTPUT"], "a", encoding="ascii") as output:
            output.write("frontend_sha=" + sha + "\n")
        print("REGISTERED_FRONTEND_WITNESS_SELECTED source=" + sha + " authority=advisory")
        return 0
    except Exception:
        print("REGISTERED_FRONTEND_WITNESS_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
