#!/usr/bin/env bash
# Existing authenticated operator workstation only. Export signed public evidence,
# not a token or a trust root. The host independently verifies each bundle.
set -euo pipefail
umask 077
readonly repo=evilsysadmin/shadowops-infra
readonly image=ghcr.io/evilsysadmin/shadowops-identity
[[ $# == 2 ]] || { echo "Usage: $0 PREVIOUS_DIGEST CANDIDATE_DIGEST" >&2; exit 64; }
for digest in "$@"; do [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 65; done
out="$(mktemp -d)"
for digest in "$@"; do
  gh api --paginate "repos/$repo/attestations/$digest" --jq '.attestations[].bundle | @json' >"$out/${digest#sha256:}.jsonl"
  [[ -s "$out/${digest#sha256:}.jsonl" ]] || { echo "Missing signed bundle" >&2; exit 1; }
done
printf '%s\n' "$out"
