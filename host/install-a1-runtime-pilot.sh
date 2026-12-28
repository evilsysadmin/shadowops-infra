#!/usr/bin/env bash
# Explicit owner root bootstrap only. Never invoke via OCI Run Command.
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
umask 077
[[ "$EUID" == 0 && $# == 1 && "$1" =~ ^[a-f0-9]{40}$ && "$(uname -m)" == aarch64 ]] || exit 77
readonly expected="$1"
readonly repo=/opt/shadowops-infra
readonly library=/usr/local/lib/shadowops/a1-runtime-pilot
readonly entry=/usr/local/sbin/shadowops-a1-runtime-pilot
readonly policy=/etc/sudoers.d/107-shadowops-a1-runtime-pilot
readonly account=shadowops-runtime
readonly home=/var/lib/shadowops-a1-runtime
readonly manifest=/var/lib/shadowops/a1-runtime-pilot-bootstrap
readonly lock=/run/shadowops-a1-runtime-bootstrap.lock
readonly files=(a1_runtime_podman_pilot a1_runtime_rootless_pilot a1_runtime_container_lab a1_runtime_reconcile a1_runtime_rehearsal)
readonly hashes=(e8f19d1ccb56894c484c4d1508367fa298a3d6f99d7703f22d2e264c5080165c f6511ed197111e67194e9bb45700c1381c3e2424bef1f0687451151f26c27563 f2a27c57cc3a59d95a7ab2db599560d6ad5f16f457ddcdbd5523b284336a6b08 ba9762109e7e9c8738ab17dddf696fb865d0eee96a0cfda84e2c1fd4884911bf 4b1050966f2aeceef050d61e9d8e37d45b85b0aa6b108c7323e2116f7b22e275)
readonly public_files=(a-manifest a-bundle b-manifest b-bundle)
readonly public_hashes=(057b41c52d2f5c13b7dba32626a728357e0d2d1ba70590d28b5ff98214554a6d 85cdf0e6cdcd31771b277843b20bbf5aca97ec5bc2b40a53622493851c432c8c 7dc2f5032770614f8dd790ed2d3376e79f06fbf44937d456b3ee768ccf51ae8e f1031b8dc4f16452fc367dac3dd05980c093bf8ce56ae527d3c753fd2e41e5d5)
phase=source-verification
trap 'printf "A1_RUNTIME_BOOTSTRAP_BLOCKED phase=%s inspect-dedicated-state-before-retry\n" "$phase" >&2' ERR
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
for p in "$repo" "$repo/.git" "$repo/host" "$repo/scripts" "$library" "$library/attestation" "$entry" "$policy" "$manifest" "$lock"; do trusted_path "$p"; done
if [[ -e "$lock" ]]; then [[ -f "$lock" && "$(stat -c %h "$lock")" == 1 ]]; fi
exec 9>>"$lock"
flock -n 9
[[ -d /var/lib/shadowops ]] && trusted_path /var/lib/shadowops || exit 66
[[ "$(git -C "$repo" rev-parse HEAD)" == "$expected" && -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ]]
remote="$(env -i PATH="$PATH" HOME=/root GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=https git -C / -c credential.helper= -c http.followRedirects=false -c http.sslVerify=true ls-remote --exit-code https://github.com/evilsysadmin/shadowops-infra.git refs/heads/main)"
[[ "$remote" == "$expected"$'\trefs/heads/main' ]]
verify_source() {
  local name="$1" path="$repo/$1"
  [[ -f "$path" && ! -L "$path" ]] || return 66
  trusted_path "$path"
  [[ "$(git -C "$repo" ls-tree "$expected" -- "$name" | cut -d' ' -f1)" == 100644 ]]
  git -C "$repo" show "$expected:$name" | cmp -s - "$path"
}
verify_source host/install-a1-runtime-pilot.sh
verify_source host/a1-runtime-pilot-entry.py
verify_source host/a1-runtime-pilot.sudoers
for i in "${!files[@]}"; do
  p="scripts/${files[$i]}.py"
  verify_source "$p"
  [[ "$(sha256sum "$repo/$p" | cut -d' ' -f1)" == "${hashes[$i]}" ]]
done
for i in "${!public_files[@]}"; do
  p="tests/fixtures/a1-runtime-attestation/${public_files[$i]}.json"
  verify_source "$p"
  [[ "$(sha256sum "$repo/$p" | cut -d' ' -f1)" == "${public_hashes[$i]}" ]]
done
phase=runtime-dependencies
for binary in python3 systemctl loginctl useradd getent sudo visudo newuidmap newgidmap podman gh; do
  p="$(command -v "$binary")"; trusted_path "$(readlink -f "$p")"
done
[[ "$(podman --version)" == "podman version 4.9.3" ]]
[[ "$(dpkg-query -W -f='${Version}' podman)" == "4.9.3+ds1-1ubuntu0.2" ]]
GH_PROMPT_DISABLED=1 gh attestation trusted-root --help >/dev/null
getent passwd ocarun >/dev/null
visudo -c >/dev/null
visudo -cf "$repo/host/a1-runtime-pilot.sudoers" >/dev/null
phase=dedicated-account
# No package install, no existing account adoption. A root custody marker
# permits only exact repetition after successful creation, not replacement.
if [[ ! -e "$manifest" ]]; then
  if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then exit 65; fi
  [[ ! -e "$home" && ! -L "$home" && ! -e "$library" && ! -e "$entry" && ! -e "$policy" ]]
  useradd --user-group --no-create-home --home-dir "$home" --shell /usr/sbin/nologin "$account"
  install -d -o "$account" -g "$account" -m 0700 "$home"
  printf '%s:%s\n' "$expected" "$(id -u "$account")" > "$manifest"
fi
[[ -f "$manifest" && ! -L "$manifest" && "$(stat -c "%a:%h" "$manifest")" == 600:1 ]]
uid="$(id -u "$account")"
gid="$(id -g "$account")"
[[ "$uid" -ge 1000 && "$(cat "$manifest")" == "$expected:$uid" ]]
[[ "$(id -G "$account")" == "$gid" && "$(getent passwd "$account" | cut -d: -f6-7)" == "$home:/usr/sbin/nologin" ]]
[[ "$(stat -c '%u:%a:%F' "$home")" == "$uid:700:directory" && ! -L "$home" ]]
[[ "$(passwd -S "$account" | awk '{print $2}')" == L ]]
# Standard useradd allocation only; no rewriting ranges owned by other users.
# Refuse overlaps, missing, multiple or insufficient ranges.
python3 -I - "$account" "$uid" <<'PY'
import sys
from pathlib import Path
account, uid = sys.argv[1:]
for path in ("/etc/subuid", "/etc/subgid"):
    records = []
    for line in Path(path).read_text().splitlines():
        if not line.strip(): continue
        name, start, count = line.split(":")
        start, count = int(start), int(count)
        assert start >= 65536 and count > 0 and start + count <= 2**32
        records.append((name, start, start + count))
    own = [r for r in records if r[0] in (account, uid)]
    assert len(own) == 1 and own[0][2] - own[0][1] == 65536
    _, lo, hi = own[0]
    assert all(r == own[0] or r[2] <= lo or r[1] >= hi for r in records)
PY
install_exact() {
  local src="$1" dst="$2" mode="$3"
  trusted_path "$dst"
  if [[ -e "$dst" ]]; then
    [[ -f "$dst" && "$(stat -c %a "$dst")" == "$mode" && "$(stat -c %h "$dst")" == 1 ]]
    cmp -s "$src" "$dst"
  else
    install -o root -g root -m "$mode" "$src" "$dst"
  fi
}
phase=install-pinned-files
install -d -o root -g root -m 0755 "$library" "$library/attestation"
for module in "${files[@]}"; do install_exact "$repo/scripts/$module.py" "$library/$module.py" 644; done
for name in "${public_files[@]}"; do install_exact "$repo/tests/fixtures/a1-runtime-attestation/$name.json" "$library/attestation/$name.json" 644; done
[[ "$(find "$library" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)" == "$(printf '%s\n' "${files[@]/%/.py}" attestation | sort)" ]]
[[ "$(find "$library/attestation" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)" == "$(printf '%s\n' "${public_files[@]/%/.json}" | sort)" ]]
install_exact "$repo/host/a1-runtime-pilot-entry.py" "$entry" 755
# Bound the dedicated manager and all its units independently of the inner
# 1GiB/50%/128-task pilot. Never modify user.slice or another account.
phase=dedicated-manager
slice="/etc/systemd/system/user-${uid}.slice.d"
trusted_path "$slice"
if [[ -d "$slice" ]]; then
  [[ -z "$(find "$slice" -mindepth 1 -maxdepth 1 ! -name 90-shadowops-a1-runtime.conf -print -quit)" ]]
fi
install -d -o root -g root -m 0755 "$slice"
tmp="$(mktemp)"
trap 'rm -f -- "$tmp"' EXIT
printf '[Slice]\nMemoryMax=1536M\nCPUQuota=60%%\nTasksMax=192\n' > "$tmp"
install_exact "$tmp" "$slice/90-shadowops-a1-runtime.conf" 644
systemctl daemon-reload
loginctl enable-linger "$account"
systemctl start "user@${uid}.service"
systemctl is-active --quiet "user@${uid}.service"
[[ "$(stat -c '%u:%a:%F' "/run/user/$uid")" == "$uid:700:directory" ]]
[[ -S "/run/user/$uid/bus" && "$(stat -c %u "/run/user/$uid/bus")" == "$uid" ]]
[[ "$(systemctl show "user-${uid}.slice" -p MemoryMax --value)" == 1610612736 ]]
[[ "$(systemctl show "user-${uid}.slice" -p TasksMax --value)" == 192 ]]
[[ "$(systemctl show "user-${uid}.slice" -p CPUQuotaPerSecUSec --value)" == 600ms ]]
# Publish the one non-root delegation only after every preflight succeeded.
phase=exact-sudo-policy
new_policy=false
[[ -e "$policy" ]] || new_policy=true
install_exact "$repo/host/a1-runtime-pilot.sudoers" "$policy" 440
# Verify policy with sudo list-mode, never run the entry as root or as a
# privileged user. If admission is unexpected, retract only our new rule.
if ! visudo -c >/dev/null ||
   ! sudo -l -U ocarun -u "$account" "$entry" >/dev/null ||
   sudo -l -U ocarun -u "$account" "$entry" forbidden-argument >/dev/null 2>&1 ||
   sudo -l -U ocarun -u "$account" /bin/sh >/dev/null 2>&1; then
  if [[ "$new_policy" == true ]]; then
    cmp -s "$repo/host/a1-runtime-pilot.sudoers" "$policy" && rm -f -- "$policy"
  fi
  echo A1_RUNTIME_BOOTSTRAP_BLOCKED sudo-policy-unverified >&2
  exit 66
fi
printf 'A1_RUNTIME_BOOTSTRAP_INSTALLED source_sha=%s manager=active scope=synthetic-pilot-only\n' "$expected"
