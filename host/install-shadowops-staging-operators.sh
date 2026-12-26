#!/usr/bin/env bash
# Explicit owner-only bootstrap on the existing adopted A1. No service restart,
# credential read, schema mutation or release. Never run through OCI Run Command.
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
[[ "${EUID:-$(id -u)}" == 0 && $# == 1 && "$1" =~ ^[a-f0-9]{40}$ ]] || exit 77
readonly repo=/opt/shadowops-infra
readonly expected="$1"
for path in /opt "$repo" "$repo/.git" "$repo/host" "$repo/scripts"; do
  [[ -d "$path" && ! -L "$path" && "$(stat -c %u "$path")" == 0 ]] || exit 66
  (( (8#$(stat -c %a "$path") & 8#022) == 0 )) || exit 66
done
[[ "$(git -C "$repo" rev-parse HEAD)" == "$expected" && -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ]] || exit 65
remote="$(env -i PATH="$PATH" HOME=/root GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=https \
  git -C / -c credential.helper= -c http.followRedirects=false -c http.sslVerify=true \
  ls-remote --exit-code https://github.com/evilsysadmin/shadowops-infra.git refs/heads/main)"
[[ "$remote" == "$expected"$'\trefs/heads/main' ]] || exit 65
for script in install-shadowops-staging-operators.sh install-identity-staging.sh install-identity-staging-lifecycle-v3.sh install-registered-backend-staging.sh; do
  file="$repo/host/$script"
  [[ -f "$file" && ! -L "$file" && "$(stat -c %u:%h "$file")" == 0:1 ]] || exit 66
  (( (8#$(stat -c %a "$file") & 8#022) == 0 )) || exit 66
  git -C "$repo" show "$expected:host/$script" | cmp -s - "$file" || exit 65
done
bash "$repo/host/install-identity-staging.sh" "$expected" --readers-only
bash "$repo/host/install-identity-staging-lifecycle-v3.sh" "$expected"
bash "$repo/host/install-registered-backend-staging.sh" "$expected"
printf '%s\n' "SHADOWOPS_STAGING_OPERATORS_INSTALLED reader_sha=$expected"
