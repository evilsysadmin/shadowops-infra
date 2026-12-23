"""Record trusted publisher evidence after verified canonical composite readback.

No provider writes. Receipts are not runtime attestation or refresh authority.
"""
import json
import os
from pathlib import Path
import re
import sys
import tactical_release_package as package
import tactical_staging_publish as publisher
import tactical_composite_release as composite
import tactical_worker_refresh as refresh

def positive(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value):
        raise ValueError("Invalid receipt run or artifact identifier")
    return int(value)

def build_receipt(client, root, sha, digest, *, infra_sha, run_id, attempt, source_run_id, artifact_id):
    if not isinstance(infra_sha, str) or not package.HEX.fullmatch(infra_sha):
        raise ValueError("Invalid trusted Infra revision")
    ids = {key:positive(value) for key,value in {
        "infra_run_id":run_id, "infra_run_attempt":attempt,
        "source_run_id":source_run_id, "source_artifact_id":artifact_id}.items()}
    manifest = package.verify(root, sha, digest)
    worker = manifest["files"]["_worker.js"]["sha256"]
    expected = composite.composite(sha,digest,worker)
    canonical = refresh.snapshot(publisher.require_private(client),sha)
    if canonical["tag"] != expected:
        raise ValueError("Canonical composite differs from verified package")
    return {"schema":1,"application":"tactical-shadowops","environment":"staging",
            "source_sha":sha,"source_artifact_digest":digest,"worker_sha256":worker,
            "infra_sha":infra_sha,**ids,"canonical":canonical,
            "authority":"publisher-receipt-not-runtime-attestation"}

def main(argv):
    try:
        if len(argv)!=5 or os.environ.get("GITHUB_REPOSITORY")!="evilsysadmin/shadowops-infra" or os.environ.get("GITHUB_REF")!="refs/heads/main" or os.environ.get("GITHUB_EVENT_NAME") not in {"push","schedule","workflow_dispatch"}:
            raise ValueError("Trusted main publisher required")
        root,sha,digest,out=argv[1:]
        receipt=build_receipt(publisher.Client(os.environ),Path(root),sha,digest,
            infra_sha=os.environ["GITHUB_SHA"],run_id=os.environ["GITHUB_RUN_ID"],
            attempt=os.environ["GITHUB_RUN_ATTEMPT"],source_run_id=os.environ["SOURCE_RUN_ID"],
            artifact_id=os.environ["ARTIFACT_ID"])
        with Path(out).open("x",encoding="utf-8") as file:
            json.dump(receipt,file,sort_keys=True,separators=(",",":"))
            file.write("\n")
        print("TACTICAL_COMPOSITE_RECEIPT_RECORDED source="+sha[:12]+" authority=advisory")
        return 0
    except Exception as exc:
        print("TACTICAL_COMPOSITE_RECEIPT_BLOCKED type="+type(exc).__name__,file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main(sys.argv))
