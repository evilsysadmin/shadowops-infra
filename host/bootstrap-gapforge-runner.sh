#!/usr/bin/env bash
# Run only in a dedicated, network-isolated Ubuntu 24.04 x86_64 VM.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset BASH_ENV ENV CDPATH
usage() {
  printf '%s\n' 'Usage: bootstrap-gapforge-runner.sh --check' \
    '       sudo bash bootstrap-gapforge-runner.sh --isolated-vm VERSION SHA256' \
    '       sudo bash bootstrap-gapforge-runner.sh --isolated-vm REPOSITORY VERSION SHA256' \
    'Registers one ephemeral private CI canary runner. No host Docker socket.'
}
check_guest() {
  systemd-detect-virt --vm --quiet || { echo 'Refusing non-VM environment' >&2; return 1; }
  [[ "$(uname -m)" == x86_64 ]] || { echo 'Requires x86_64' >&2; return 1; }
  grep -qx 'ID=ubuntu' /etc/os-release && grep -qx 'VERSION_ID="24.04"' /etc/os-release || {
    echo 'Requires Ubuntu 24.04 guest' >&2; return 1;
  }
  [[ "$(ps -p 1 -o comm=)" == systemd ]] || { echo 'Requires systemd PID 1' >&2; return 1; }
  [[ "$(stat -c '%a' /tmp)" == 1777 ]] || { echo 'Unexpected /tmp permissions' >&2; return 1; }
}
if [[ "$#" == 1 && "$1" == --check ]]; then
  check_guest
  printf '%s\n' 'Guest checks passed. This does not verify hypervisor firewall/isolation.'
  free -h
  df -h /
  exit 0
fi
if [[ "$#" == 3 && "$1" == --isolated-vm ]]; then
  repository=nullforgeops/gapforge
  version=$2
  checksum=$3
elif [[ "$#" == 4 && "$1" == --isolated-vm ]]; then
  repository=$2
  version=$3
  checksum=$4
else
  usage >&2; exit 2
fi
# Explicitly admitted registration destinations only. Public source projects
# must use a separate private executor, not their own repository runner.
case "$repository" in
  nullforgeops/gapforge) label=gapforge-ci-canary ;;
  evilsysadmin/shadowops-ci) label=shadowops-ci-canary ;;
  *) echo 'Unadmitted runner registration repository' >&2; exit 2 ;;
esac
repo_url="https://github.com/$repository"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$checksum" =~ ^[a-fA-F0-9]{64}$ ]] || { echo 'Invalid runner version or SHA-256' >&2; exit 2; }
[[ "$EUID" == 0 ]] || { echo 'Requires root inside the dedicated guest' >&2; exit 1; }
check_guest
runner=/opt/gapforge-ci-runner
account=gapforge-ci
service=/etc/systemd/system/gapforge-ci-canary.service
exec 9>/run/gapforge-ci-bootstrap.lock
flock -n 9 || { echo 'Bootstrap already running' >&2; exit 1; }
if [[ -e "$runner" || -L "$runner" || -e "$service" || -L "$service" ]] || id "$account" >/dev/null 2>&1; then
  echo 'Existing pilot resources; refusing overwrite. Rebuild disposable guest for another pilot.' >&2
  exit 1
fi
[[ -t 0 ]] || { echo 'Interactive registration token required' >&2; exit 1; }
printf '%s\n' 'Only proceed after enforcing guest-to-LAN isolation outside the VM.' \
  'Docker group grants root-equivalent access INSIDE this disposable guest.' \
  'No production secrets, host bind mounts, SSH keys, shared folders or other services.'
printf 'Registration destination: %s\n' "$repository"
printf '%s\n' 'From a trusted workstation, verify the repository is PRIVATE and owned by the intended account.' \
  'Use the private-repository admission helper. Do not copy the workstation GitHub credential to the guest.'
read -r -p 'Type PRIVATE-ISOLATED-GUEST to confirm both boundaries: ' confirm
[[ "$confirm" == PRIVATE-ISOLATED-GUEST ]] || exit 1
# Install only in the dedicated guest. Do not pipe remote scripts into root.
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates curl git tar gzip docker.io libicu74 libssl3t64 \
  libkrb5-3 zlib1g liblttng-ust1t64 libcurl4t64 python3 make build-essential
systemctl enable --now docker.service
getent group docker >/dev/null
useradd --system --create-home --home-dir /var/lib/gapforge-ci \
  --shell /bin/bash --user-group "$account"
usermod -aG docker "$account"
install -d -o "$account" -g "$account" -m 0700 "$runner"
archive="actions-runner-linux-x64-$version.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 300 \
  "https://github.com/actions/runner/releases/download/v$version/$archive" -o "$tmp/$archive"
printf '%s  %s\n' "$checksum" "$tmp/$archive" | sha256sum --check --status
# The official archive is hash-verified; extract as unprivileged runner user.
install -o "$account" -g "$account" -m 0600 "$tmp/$archive" "$runner/$archive"
runuser -u "$account" -- tar -xzf "$runner/$archive" -C "$runner" --no-same-owner
rm -f -- "$runner/$archive"
runuser -u "$account" -- docker info --format '{{.ServerVersion}}' >/dev/null
printf '%s\n' "Open $repo_url/settings/actions/runners/new" \
  'Use the short-lived registration token from Linux x64 instructions; never paste it into chat.'
read -r -s -p 'Registration token: ' token
printf '\n'
[[ "$token" =~ ^[A-Za-z0-9_-]+$ ]] || { unset token; echo 'Invalid token syntax' >&2; exit 1; }
# Token exists briefly as a process argument as required by config.sh.
# Do not export it, write it to a file, or enable shell tracing.
if ! (cd "$runner"; runuser -u "$account" -- ./config.sh --unattended \
  --url "$repo_url" \
  --token "$token" --name "$label-minipc" \
  --labels "$label" --no-default-labels --work _work --ephemeral); then
  unset token
  echo 'Registration failed; inspect GitHub and rebuild the disposable guest' >&2
  exit 1
fi
unset token
cat > "$service" <<'UNIT'
[Unit]
Description=Private CI one-job canary runner (disposable guest)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
User=gapforge-ci
Group=gapforge-ci
SupplementaryGroups=docker
WorkingDirectory=/opt/gapforge-ci-runner
ExecStart=/opt/gapforge-ci-runner/run.sh
Restart=no
UMask=0077
KillMode=control-group
TimeoutStopSec=30s
CPUAccounting=yes
MemoryAccounting=yes

# Not enabled at boot; the registration accepts exactly one job.
UNIT
chmod 0644 "$service"
systemctl daemon-reload
systemctl start gapforge-ci-canary.service
printf '%s\n' 'Canary registered. Confirm Idle in GitHub; do not route normal CI yet.' \
  'Inspect: systemctl status gapforge-ci-canary.service --no-pager' \
  'Logs: journalctl -u gapforge-ci-canary.service --no-pager' \
  'After one job, retain reviewed diagnostics and destroy/revert the guest. Do not reuse its filesystem.'
