#!/usr/bin/env bash
# Fixed operator-side payload; invoked on the adopted A1 through existing SSH.
# No installation or activation is callable from OCI Run Command.
set -euo pipefail
[[ "$(id -u)" == 0 && $# == 3 ]] || exit 77
readonly operation="$1" project="$2" expected="$3"
[[ "$operation" == prepare || "$operation" == activate ]] || exit 64
[[ "$project" =~ ^[a-z][a-z0-9]*(-[a-z0-9]+)*$ && ${#project} -le 45 && "$project" != universe-portal && "$expected" =~ ^[a-f0-9]{40}$ ]] || exit 65
readonly repo=/opt/shadowops-infra
readonly origin=https://github.com/evilsysadmin/shadowops-infra.git
for directory in /opt "$repo" "$repo/.git" "$repo/host" "$repo/scripts"; do
  [[ -d "$directory" && ! -L "$directory" && "$(stat -c %u "$directory")" == 0 ]] || exit 66
  (( (8#$(stat -c %a "$directory") & 8#022) == 0 )) || exit 66
done
[[ "$(git -C "$repo" remote get-url origin)" == "$origin" ]] || exit 66
[[ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ]] || exit 65
main_sha() { git ls-remote --exit-code "$origin" refs/heads/main | cut -f1; }
[[ "$(main_sha)" == "$expected" ]] || exit 65
if [[ "$operation" == prepare ]]; then
  git -C "$repo" fetch --no-tags origin main >&2
  [[ "$(git -C "$repo" rev-parse FETCH_HEAD)" == "$expected" ]] || exit 65
  git -C "$repo" checkout --detach "$expected" >&2
  # Installing only when the reviewed installed reader set actually differs.
  if ! python3 -I -c 'import sys; sys.path.insert(0,"/opt/shadowops-infra/scripts"); from identity_staging_host_catalog import trusted_catalog_root; from identity_staging_registered_reader_policy import verify_installation; verify_installation(trusted_catalog_root())' >/dev/null 2>&1; then
    bash "$repo/host/install-identity-staging.sh" "$expected" >&2
  fi
fi
[[ "$(git -C "$repo" rev-parse HEAD)" == "$expected" && "$(main_sha)" == "$expected" ]] || exit 65
for directory in /var/lib/shadowops /var/lib/shadowops/identity-staging; do
  [[ -d "$directory" && ! -L "$directory" && "$(stat -c %u "$directory")" == 0 ]] || exit 66
  (( (8#$(stat -c %a "$directory") & 8#022) == 0 )) || exit 66
done
readonly vault_file=/var/lib/shadowops/identity-staging/backup-vault
[[ -f "$vault_file" && ! -L "$vault_file" && "$(stat -c %u "$vault_file")" == 0 ]] || exit 66
(( (8#$(stat -c %a "$vault_file") & 8#077) == 0 )) || exit 66
vault="$(cat "$vault_file")"
[[ "$vault" =~ ^ocid1\.vault\.oc1\.eu-frankfurt-1\.[A-Za-z0-9._-]{10,200}$ ]] || exit 65
readonly wrapper=/usr/local/sbin/shadowops-identity-atlas-project
if [[ "$operation" == prepare ]]; then
  exec "$wrapper" verify-registered-readers "$project" "$vault"
fi
# Revalidate installed code and current root proof after custody, without
# silently changing either the checkout or runtime image.
python3 -I -c 'import sys; sys.path.insert(0,"/opt/shadowops-infra/scripts"); from identity_staging_host_catalog import trusted_catalog_root; from identity_staging_registered_reader_policy import verify_installation; verify_installation(trusted_catalog_root())' >/dev/null
exec "$wrapper" reconcile-registered "$project" "$vault"
