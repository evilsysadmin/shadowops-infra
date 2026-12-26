#!/usr/bin/env bash
# One-time reviewed root operator install. Never run through OCI Run Command.
# Only inspect and the reviewed Tactics first verb are delegated; no runtime, service, Vault, or Docker mutation on install.
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
[[ "${EUID:-$(id -u)}" == 0 && $# == 1 && "$1" =~ ^[a-f0-9]{40}$ ]] || exit 77
readonly expected="$1"
readonly repo=/opt/shadowops-infra
readonly library=/usr/local/lib/shadowops/registered-backend
readonly wrapper=/usr/local/sbin/shadowops-registered-backend
readonly sudoers=/etc/sudoers.d/106-shadowops-registered-backend
readonly modules=(project_registered_backend project_registered_backend_snapshot
  project_registered_backend_host_plan project_registered_backend_host_admission
  project_registered_backend_host_custody project_registered_backend_first
  project_onboarding project_staging_protection project_pages_inventory
  project_pages_provision project_release_admission github_evidence_retry shared_a1_host_guard)

trusted_path() {
  local p="$1"
  while [[ "$p" != / ]]; do
    [[ ! -L "$p" ]] || return 1
    if [[ -e "$p" ]]; then
      [[ "$(stat -c %u "$p")" == 0 ]] || return 1
      (( (8#$(stat -c %a "$p") & 8#022) == 0 )) || return 1
    fi
    p="$(dirname "$p")"
  done
}

for p in "$repo" "$repo/.git" "$repo/host" "$repo/scripts" "$library" "$wrapper" "$sudoers"; do
  trusted_path "$p" || exit 66
done
[[ -d "$repo/.git" && "$(git -C "$repo" rev-parse HEAD)" == "$expected" ]] || exit 65
[[ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ]] || exit 65
# Verify the requested immutable reviewed checkout remains protected main.
remote="$(env -i PATH="$PATH" HOME=/root GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=https \
  git -C / -c credential.helper= -c http.followRedirects=false -c http.sslVerify=true \
  ls-remote --exit-code https://github.com/evilsysadmin/shadowops-infra.git refs/heads/main)"
[[ "$remote" == "$expected"$'\trefs/heads/main' ]] || exit 65

files=(host/registered-backend-staging.py host/registered-backend-staging.sudoers)
for module in "${modules[@]}"; do files+=("scripts/$module.py"); done
for file in "${files[@]}"; do
  path="$repo/$file"
  [[ -f "$path" && ! -L "$path" ]] && trusted_path "$path" || exit 66
  [[ "$(git -C "$repo" ls-tree "$expected" -- "$file" | cut -d' ' -f1)" == 100644 ]] || exit 66
  git -C "$repo" show "$expected:$file" | cmp -s - "$path" || exit 65
done
visudo -cf "$repo/host/registered-backend-staging.sudoers" >/dev/null
# Do not install/upgrade OS packages; reuse the existing trusted GH installation.
GH_PROMPT_DISABLED=1 gh attestation verify --help >/dev/null
install -d -o root -g root -m 0755 "$library"
install_exact() {
  local src="$1" dst="$2" mode="$3"
  trusted_path "$dst" || exit 66
  if [[ -e "$dst" ]]; then
    [[ -f "$dst" && "$(stat -c %a "$dst")" == "$mode" && "$(stat -c %h "$dst")" == 1 ]] || exit 66
    cmp -s "$src" "$dst" || { echo REGISTERED_BACKEND_INSTALL_BLOCKED_DIFFERENT_EXISTING_POLICY >&2; exit 65; }
  else
    install -o root -g root -m "$mode" "$src" "$dst"
  fi
}
for module in "${modules[@]}"; do
  install_exact "$repo/scripts/$module.py" "$library/$module.py" 644
done
install_exact "$repo/host/registered-backend-staging.py" "$wrapper" 755
# Fixed manifest binds every imported file and wrapper; no fetched code is imported.
tmp="$(mktemp)"
trap 'rm -f -- "$tmp"' EXIT
/usr/bin/python3 -I - "$expected" "$library" "$wrapper" "${modules[@]}" >"$tmp" <<'PY'
import hashlib, json, pathlib, sys
sha, directory, wrapper, *modules = sys.argv[1:]
def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
files = {name + ".py": digest(pathlib.Path(directory) / (name + ".py")) for name in modules}
print(json.dumps({"source_sha": sha, "files": files, "wrapper_sha256": digest(wrapper)}, sort_keys=True))
PY
install_exact "$tmp" "$library/manifest.json" 644
# Refuse unexpected entries before any delegation.
expected_files="$(printf '%s\n' manifest.json "${modules[@]/%/.py}" | sort)"
actual_files="$(find "$library" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)"
[[ "$actual_files" == "$expected_files" ]] || exit 66
install_exact "$repo/host/registered-backend-staging.sudoers" "$sudoers" 440
visudo -cf "$sudoers" >/dev/null
printf '%s\n' REGISTERED_BACKEND_HOST_INSPECTOR_INSTALLED
