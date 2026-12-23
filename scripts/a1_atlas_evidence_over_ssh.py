#!/usr/bin/env python3
"""Operator-only A1 Atlas evidence collection via the existing SSH route.

The remote checkout must already match current protected Infra main.
No fetch, checkout, install, repair, deploy or container restart on A1.
Installed custody reader fingerprints are code parity evidence only; they do
not establish compatibility with a future registered consumer bundle.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys

import oci_a1_ssh as access

ORIGIN = "https://github.com/evilsysadmin/shadowops-infra.git"
SHA = re.compile(r"[0-9a-f]{40}")
REMOTE = r"""
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
[[ "$(id -u)" == 0 && $# == 1 && "$1" =~ ^[0-9a-f]{40}$ ]] || exit 77
expected="$1"
repo=/opt/shadowops-infra
block() { printf 'A1_ATLAS_EVIDENCE_BLOCKED %s\n' "$1"; exit 1; }
trusted() {
    local path="$1" mode
    [[ ! -L "$path" && -e "$path" && "$(stat -c %u "$path")" == 0 ]] || block untrusted-source
    mode="$(stat -c %a "$path")"
    (( (8#$mode & 8#022) == 0 )) || block untrusted-source
}
for path in /opt "$repo" "$repo/.git" "$repo/scripts" "$repo/host" "$repo/config" "$repo/config/identity"; do
    trusted "$path"
    [[ -d "$path" ]] || block untrusted-source
done
gitro() { git --no-optional-locks -C "$repo" -c core.fsmonitor=false "$@"; }
origin="$(gitro remote get-url origin 2>/dev/null)" || block origin-unavailable
[[ "$origin" == https://github.com/evilsysadmin/shadowops-infra.git ]] || block wrong-origin
actual="$(gitro rev-parse --verify HEAD 2>/dev/null)" || block checkout-unavailable
[[ "$actual" =~ ^[0-9a-f]{40}$ ]] || block invalid-checkout
printf 'A1_ATLAS_CHECKOUT actual=%s expected=%s\n' "$actual" "$expected"
dirty="$(gitro status --porcelain --untracked-files=normal 2>/dev/null)" || block checkout-status-unavailable
[[ -z "$dirty" ]] || block checkout-dirty
if [[ "$actual" != "$expected" ]]; then
    if gitro cat-file -e "$expected^{commit}" 2>/dev/null; then
        counts="$(gitro rev-list --left-right --count "$actual...$expected" 2>/dev/null)" || block checkout-relation-unavailable
        read -r ahead behind <<< "$counts"
        [[ "$ahead" =~ ^[0-9]+$ && "$behind" =~ ^[0-9]+$ ]] || block checkout-relation-unavailable
        printf 'A1_ATLAS_CHECKOUT_RELATION ahead=%s behind=%s\n' "$ahead" "$behind"
    else
        printf 'A1_ATLAS_CHECKOUT_RELATION unknown=expected-commit-not-local\n'
    fi
    block checkout-not-current-no-fetch-performed
fi
for name in a1_atlas_binding_inventory.py a1_atlas_doctor.py a1_atlas_mounted_inode.py a1_atlas_grants.py a1_atlas_plan.py identity_staging_atlas.py identity_staging_atlas_consumer_config.py; do
    trusted "$repo/scripts/$name"
    [[ -f "$repo/scripts/$name" ]] || block missing-source
done
for name in platform-contract.json a1-atlas-binding.json; do
    trusted "$repo/config/identity/$name"
    [[ -f "$repo/config/identity/$name" ]] || block missing-contract
done
failed=0
# Compare only fixed installed executable/module code, never runtime configs,
# Vault contents or credentials. A clean checkout is not proof of installation.
code_file_state() {
    local source="$1" installed="$2" mode="$3" size
    if [[ -L "$source" || ! -f "$source" || "$(stat -c %u "$source")" != 0 ]]; then
        printf '%s' unsafe-source
        return
    fi
    local source_mode
    source_mode="$(stat -c %a "$source")"
    if (( (8#$source_mode & 8#022) != 0 )); then
        printf '%s' unsafe-source
        return
    fi
    if [[ ! -e "$installed" && ! -L "$installed" ]]; then
        printf '%s' missing
        return
    fi
    if [[ -L "$installed" || ! -f "$installed" || "$(stat -c %u "$installed")" != 0 ||
          "$(stat -c %a "$installed")" != "$mode" ]]; then
        printf '%s' unsafe
        return
    fi
    size="$(stat -c %s "$source")"
    if [[ ! "$size" =~ ^[0-9]+$ ]] || (( size == 0 || size > 1048576 )); then
        printf '%s' unsafe-source
        return
    fi
    if [[ "$(stat -c %s "$installed")" != "$size" ]]; then
        printf '%s' outdated
    elif cmp -s -- "$source" "$installed"; then
        printf '%s' current
    else
        printf '%s' outdated-or-unreadable
    fi
}
installed_code() {
    local name="$1" source="$2" installed="$3" mode="$4" status
    status="$(code_file_state "$repo/$source" "$installed" "$mode")"
    printf 'A1_ATLAS_INSTALLED_CODE name=%s status=%s\n' "$name" "$status"
    [[ "$status" == current ]] || failed=1
}
# All parent directories must be root-owned and non-writable by other users.
# Do not follow symlinked installed directories.
if (
    for path in /usr /usr/local /usr/local/sbin /usr/local/lib /usr/local/lib/shadowops; do
        [[ ! -L "$path" && -d "$path" && "$(stat -c %u "$path")" == 0 ]] || exit 1
        mode="$(stat -c %a "$path")"
        (( (8#$mode & 8#022) == 0 )) || exit 1
    done
); then
    installed_code bundle scripts/identity_staging_bundle.py /usr/local/lib/shadowops/identity_staging_bundle.py 644
    installed_code legacy-deploy host/identity-staging-deploy.py /usr/local/sbin/shadowops-identity-staging 755
    installed_code legacy-backup host/identity-staging-backup.py /usr/local/sbin/shadowops-identity-staging-backup 755
    installed_code atlas-prepare host/identity-atlas-staging-prepare.py /usr/local/sbin/shadowops-identity-atlas-prepare 755
    installed_code atlas-project host/identity-atlas-staging-cyberradar.py /usr/local/sbin/shadowops-identity-atlas-project 700
    installed_code atlas-radar host/identity-atlas-staging-cyberradar.py /usr/local/sbin/shadowops-identity-atlas-cyberradar 700
    installed_code atlas-operator scripts/radar_atlas_host_operator.py /usr/local/lib/shadowops/radar_atlas_host_operator.py 644
    installed_code atlas-backup host/identity-atlas-staging-backup.py /usr/local/sbin/shadowops-identity-atlas-backup 755
else
    printf '%s\n' 'A1_ATLAS_INSTALLED_CODE status=unsafe-or-missing-directories'
    failed=1
fi
printf '%s\n' 'A1_ATLAS_CUSTODY_READER_COMPATIBILITY status=not-verified'
step() {
    local name="$1" python="$2" rc
    if [[ ! -x "$python" ]]; then
        printf 'A1_ATLAS_EVIDENCE_STEP name=%s status=unavailable\n' "$name"
        failed=1
        return
    fi
    if timeout 55 /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C \
        "$python" -B "$repo/scripts/a1_atlas_$name.py"; then
        printf 'A1_ATLAS_EVIDENCE_STEP name=%s status=observed\n' "$name"
    else
        rc=$?
        printf 'A1_ATLAS_EVIDENCE_STEP name=%s status=blocked rc=%s\n' "$name" "$rc"
        failed=1
    fi
}
cd "$repo"
step binding_inventory /usr/bin/python3
step doctor /usr/bin/python3
step mounted_inode /usr/bin/python3
step grants /opt/shadowops/oci-venv/bin/python
step plan /usr/bin/python3
final="$(gitro rev-parse --verify HEAD 2>/dev/null)" || block checkout-unavailable
[[ "$final" == "$expected" ]] || block checkout-changed
printf 'A1_ATLAS_EVIDENCE_COMPLETE failed=%s apply_admitted=false\n' "$failed"
exit "$failed"
"""


def resolve_main(runner=subprocess.run):
    try:
        p = runner(["git", "ls-remote", "--exit-code", ORIGIN, "refs/heads/main"],
                   capture_output=True, text=True, timeout=30,
                   env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.SubprocessError):
        raise access.Refused("Infra main resolution unavailable") from None
    match = re.fullmatch(r"([0-9a-f]{40})\trefs/heads/main\n?", p.stdout or "")
    if p.returncode or not match:
        raise access.Refused("Infra main resolution unavailable")
    return match.group(1)


def remote_command(expected):
    if not isinstance(expected, str) or not SHA.fullmatch(expected):
        raise access.Refused("invalid expected Infra SHA")
    return "sudo --non-interactive -- /bin/bash -c " + shlex.quote(REMOTE) + " a1-atlas-evidence " + expected


def main(argv, env=None):
    env = os.environ if env is None else env
    try:
        if argv or env.get("CI") or env.get("GITHUB_ACTIONS") or not sys.stdin.isatty():
            raise access.Refused("interactive operator terminal required; no arguments or CI")
        if os.geteuid() == 0:
            raise access.Refused("run on workstation as the normal SSH operator, not root")
        host, user, key = access.operator_settings(env)
        cloudflared, ssh = shutil.which("cloudflared"), shutil.which("ssh")
        if not cloudflared or not ssh:
            raise access.Refused("local cloudflared and OpenSSH are required")
        expected = resolve_main()
        access.check_edge_tls(host)
        args = access.command(cloudflared, ssh, host, user, key)
        # Keep the existing route and key, but require a known SSH host key.
        args[args.index("StrictHostKeyChecking=ask")] = "StrictHostKeyChecking=yes"
        args[-1:-1] = ["-T", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no"]
        args.append(remote_command(expected))
        print("A1_ATLAS_EVIDENCE_REQUEST expected=" + expected, flush=True)
        return subprocess.run(args, timeout=340).returncode
    except (access.Refused, OSError, subprocess.SubprocessError):
        print("A1_ATLAS_EVIDENCE_BLOCKED operator-or-transport-unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
