#!/usr/bin/env bash
# Called only by the reviewed root SSH bootstrap. No GitHub login or deployment.
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
readonly key=/etc/apt/keyrings/githubcli-archive-keyring.gpg
readonly source=/etc/apt/sources.list.d/github-cli.list
readonly pin=/etc/apt/preferences.d/shadowops-github-cli
readonly key_sha=6084d5d7bd8e288441e0e94fc6275570895da18e6751f70f057485dc2d1a811b

gh_ready() {
  local help
  help="$(GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 gh attestation verify --help 2>/dev/null)" || return 1
  for flag in --bundle-from-oci --source-digest --source-ref --signer-workflow --predicate-type --format; do
    [[ "$help" == *"$flag"* ]] || return 1
  done
}

trusted_target() {
  local path="$1"
  while [[ "$path" != / ]]; do
    [[ ! -L "$path" ]] || return 1
    if [[ -e "$path" ]]; then
      [[ "$(stat -c %u "$path")" == 0 ]] || return 1
      (( (8#$(stat -c %a "$path") & 8#022) == 0 )) || return 1
    fi
    path="$(dirname "$path")"
  done
}

main() {
  [[ "$EUID" == 0 && $# == 0 ]] || return 77
  if gh_ready; then
    echo IDENTITY_STAGING_GH_READY
    return 0
  fi
  local arch
  # Keep the temporary path available until the EXIT trap runs.
  tmp=""
  arch="$(dpkg --print-architecture)"
  [[ "$arch" == arm64 || "$arch" == amd64 ]] || return 65
  for target in "$key" "$source" "$pin"; do
    trusted_target "$target" || return 66
  done
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "${tmp:-}"' EXIT
  curl --proto '=https' --tlsv1.2 -fsS --max-time 60 \
    https://cli.github.com/packages/githubcli-archive-keyring.gpg -o "$tmp/key.gpg"
  printf '%s  %s\n' "$key_sha" "$tmp/key.gpg" | sha256sum --check --status
  printf 'deb [arch=%s signed-by=%s] https://cli.github.com/packages stable main\n' "$arch" "$key" >"$tmp/source"
  # Do not let this third-party repository supply unrelated host packages.
  printf 'Package: gh\nPin: origin cli.github.com\nPin-Priority: 700\n\nPackage: *\nPin: origin cli.github.com\nPin-Priority: -1\n' >"$tmp/pin"
  install -d -o root -g root -m 0755 /etc/apt/keyrings
  install -o root -g root -m 0644 "$tmp/key.gpg" "$key"
  install -o root -g root -m 0644 "$tmp/source" "$source"
  install -o root -g root -m 0644 "$tmp/pin" "$pin"
  apt-get -o Acquire::Retries=2 update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gh
  gh_ready
  echo IDENTITY_STAGING_GH_READY
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
