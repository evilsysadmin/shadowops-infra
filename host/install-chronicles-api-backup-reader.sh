#!/usr/bin/env bash
# One-time root operator install of the existing Chronicles API wrapper only.
# Neither service, Compose policy, sudoers, Vault, nor runtime credentials change.
set -euo pipefail
[[ "${EUID:-$(id -u)}" == 0 && $# == 1 && "$1" =~ ^[a-f0-9]{40}$ ]] || exit 77
readonly expected="$1" repo=/opt/shadowops-infra
readonly source="$repo/host/chronicles-api-deploy.py" dest=/usr/local/sbin/shadowops-chronicles-api
for path in /opt "$repo" "$repo/.git" "$repo/host" /usr/local /usr/local/sbin; do
  [[ -d "$path" && ! -L "$path" && "$(stat -c %u "$path")" == 0 ]] || exit 66
  (( (8#$(stat -c %a "$path") & 8#022) == 0 )) || exit 66
done
[[ "$(git -C "$repo" rev-parse HEAD)" == "$expected" ]] || exit 65
[[ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ]] || exit 65
for path in "$source" "$dest"; do
  [[ -f "$path" && ! -L "$path" && "$(stat -c %u "$path")" == 0 ]] || exit 66
  (( (8#$(stat -c %a "$path") & 8#022) == 0 )) || exit 66
done
# Atomic replace, never reinstall production policy or touch running services.
tmp=$(mktemp /usr/local/sbin/.shadowops-chronicles-api.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
install -o root -g root -m 0755 "$source" "$tmp"
cmp -s "$source" "$tmp" || exit 65
mv -T -- "$tmp" "$dest"
cmp -s "$source" "$dest" || exit 65
printf 'CHRONICLES_API_BACKUP_READER_INSTALLED reader_sha=%s\n' "$expected"
