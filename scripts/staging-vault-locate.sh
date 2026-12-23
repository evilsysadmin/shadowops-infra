#!/usr/bin/env bash
# Run from the operator workstation with existing GitHub authentication.
set -euo pipefail
umask 077
readonly repo=evilsysadmin/shadowops-infra
readonly workflow=staging-vault-locator.yml
for cmd in gh openssl base64 sha256sum; do command -v "$cmd" >/dev/null; done
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$tmp/private.pem" 2>/dev/null
openssl pkey -in "$tmp/private.pem" -pubout -out "$tmp/public.pem"
request="$(sha256sum "$tmp/public.pem" | cut -c1-32)"
gh workflow run "$workflow" -R "$repo" --ref main \
  -f "request_id=$request" -f "public_key=$(base64 -w0 "$tmp/public.pem")" >&2
run=""
for attempt in $(seq 1 60); do
  run="$(gh run list -R "$repo" --workflow "$workflow" --branch main --event workflow_dispatch \
    --limit 30 --json databaseId,displayTitle \
    --jq ".[] | select(.displayTitle == \"Staging Vault locator $request\") | .databaseId")"
  [[ -n "$run" ]] && break
  sleep 2
done
[[ "$run" =~ ^[0-9]+$ ]] || { echo "VAULT_LOCATOR_RUN_NOT_FOUND" >&2; exit 1; }
gh run watch "$run" -R "$repo" --exit-status >&2
gh run download "$run" -R "$repo" -n "vault-locator-$request" -D "$tmp" >&2
vault="$(openssl pkeyutl -decrypt -inkey "$tmp/private.pem" -in "$tmp/vault-locator.enc" \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256)"
[[ "$vault" =~ ^ocid1\.vault\.[A-Za-z0-9._-]{10,200}$ ]] || exit 1
printf '%s\n' "$vault"
