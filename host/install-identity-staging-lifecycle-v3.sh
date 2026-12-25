#!/usr/bin/env bash
# Explicit owner SSH bootstrap. Installs only the candidate v3 additions.
# Never run via OCI; no config, credentials, timer activation, schema or runtime changes.
set -euo pipefail
[[ "${EUID:-$(id -u)}" == 0 && $# == 1 && "$1" =~ ^[a-f0-9]{40}$ ]] || exit 77
readonly repo=/opt/shadowops-infra
readonly expected="$1"
trusted_dir() {
  [[ -d "$1" && ! -L "$1" && "$(stat -c %u "$1")" == 0 ]] || exit 66
  (( (8#$(stat -c %a "$1") & 8#022) == 0 )) || exit 66
}
trusted_file() {
  [[ -f "$1" && ! -L "$1" && "$(stat -c %u:%h "$1")" == 0:1 ]] || exit 66
  (( (8#$(stat -c %a "$1") & 8#022) == 0 )) || exit 66
}
for directory in /opt "$repo" "$repo/.git" "$repo/host" "$repo/scripts" /usr/local /usr/local/sbin /usr/local/lib /usr/local/lib/shadowops /etc /etc/sudoers.d /etc/systemd /etc/systemd/system; do
  trusted_dir "$directory"
done
[[ "$(git -C "$repo" rev-parse HEAD)" == "$expected" ]] || exit 65
git -C "$repo" merge-base --is-ancestor "$expected" refs/remotes/origin/main || exit 65
[[ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ]] || exit 65
readonly wrapper=host/identity-atlas-staging-backup-v3.py
readonly module=scripts/identity_staging_atlas_backup_v3.py
readonly policy=host/identity-staging-lifecycle-v3.sudoers
readonly prepare_wrapper=host/identity-atlas-staging-lifecycle-prepare.py
readonly bundle_module=scripts/identity_staging_lifecycle_candidate_bundle.py
readonly candidate_module=scripts/identity_staging_lifecycle_host_candidate.py
readonly activate_wrapper=host/identity-atlas-staging-lifecycle-activate.py
readonly activation_module=scripts/identity_staging_lifecycle_activation.py
readonly writer_module=scripts/identity_staging_lifecycle_writer_bundle.py
readonly backup_service=host/identity-atlas-staging-backup-v3.service
readonly backup_timer=host/identity-atlas-staging-backup-v3.timer
for file in "$wrapper" "$module" "$policy" "$prepare_wrapper" "$bundle_module" "$candidate_module" "$activate_wrapper" "$activation_module" "$writer_module" "$backup_service" "$backup_timer" scripts/identity_staging_atlas_backup.py scripts/identity_staging_backup.py scripts/identity_staging_atlas_restore.py scripts/identity_staging_atlas_lock.py; do
  trusted_file "$repo/$file"
  git -C "$repo" ls-files --error-unmatch "$file" >/dev/null
  git -C "$repo" show "$expected:$file" | cmp -s - "$repo/$file" || exit 65
done
# Shared legacy readers must already match the independently reviewed
# common Identity installer. This opt-in never overwrites those readers.
for module_name in identity_staging_atlas_backup identity_staging_backup identity_staging_atlas_restore identity_staging_atlas_lock; do
  target="/usr/local/lib/shadowops/$module_name.py"
  trusted_file "$target"
  [[ "$(stat -c %a "$target")" == 644 ]] || exit 66
  cmp -s "$repo/scripts/$module_name.py" "$target" || {
    printf '%s\n' LIFECYCLE_V3_COMMON_READERS_MISMATCH >&2
    exit 65
  }
done
readonly installed_wrapper=/usr/local/sbin/shadowops-identity-atlas-backup-v3
readonly installed_module=/usr/local/lib/shadowops/identity_staging_atlas_backup_v3.py
readonly installed_policy=/etc/sudoers.d/106-shadowops-identity-staging-lifecycle-v3
readonly installed_prepare=/usr/local/sbin/shadowops-identity-atlas-lifecycle-prepare
readonly installed_bundle=/usr/local/lib/shadowops/identity_staging_lifecycle_candidate_bundle.py
readonly installed_candidate=/usr/local/lib/shadowops/identity_staging_lifecycle_host_candidate.py
readonly installed_activate=/usr/local/sbin/shadowops-identity-lifecycle-activate
readonly installed_activation=/usr/local/lib/shadowops/identity_staging_lifecycle_activation.py
readonly installed_writer=/usr/local/lib/shadowops/identity_staging_lifecycle_writer_bundle.py
readonly installed_backup_service=/etc/systemd/system/identity-atlas-staging-backup-v3.service
readonly installed_backup_timer=/etc/systemd/system/identity-atlas-staging-backup-v3.timer
for target in "$installed_wrapper" "$installed_module" "$installed_policy" "$installed_prepare" "$installed_bundle" "$installed_candidate" "$installed_activate" "$installed_activation" "$installed_writer" "$installed_backup_service" "$installed_backup_timer"; do
  [[ ! -L "$target" ]] || exit 66
  if [[ -e "$target" ]]; then trusted_file "$target"; fi
done
visudo -cf "$repo/$policy" >/dev/null
install -o root -g root -m 0644 "$repo/$module" "$installed_module"
install -o root -g root -m 0755 "$repo/$wrapper" "$installed_wrapper"
install -o root -g root -m 0644 "$repo/$bundle_module" "$installed_bundle"
install -o root -g root -m 0644 "$repo/$candidate_module" "$installed_candidate"
install -o root -g root -m 0755 "$repo/$activate_wrapper" "$installed_activate"
install -o root -g root -m 0644 "$repo/$activation_module" "$installed_activation"
install -o root -g root -m 0644 "$repo/$writer_module" "$installed_writer"
# Install units only; the activation operator proves backup before enabling.
install -o root -g root -m 0644 "$repo/$backup_service" "$installed_backup_service"
install -o root -g root -m 0644 "$repo/$backup_timer" "$installed_backup_timer"
# Readable bytes for the controller's hash guard; effective root required.
install -o root -g root -m 0755 "$repo/$prepare_wrapper" "$installed_prepare"
# Fingerprint before delegating the fixed commands. No candidate config read.
"$installed_wrapper" readers
install -o root -g root -m 0440 "$repo/$policy" "$installed_policy"
visudo -cf "$installed_policy" >/dev/null
printf '%s\n' "IDENTITY_ATLAS_LIFECYCLE_V3_READERS_INSTALLED reader_sha=$expected"
