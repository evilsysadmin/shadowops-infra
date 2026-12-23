#!/usr/bin/env bash
# Shared retry policy for read-only GitHub REST queries. Do not use for writes.
# Keep diagnostics on stderr and expose stdout only from a successful attempt.
shadowops_github_read() (
  local tmp attempt rc delay
  tmp="$(mktemp -d)" || return 1
  trap 'rm -rf -- "$tmp"' EXIT
  for attempt in 1 2 3 4 5; do
    if gh api --method GET "$@" >"$tmp/out" 2>"$tmp/err"; then
      cat "$tmp/err" >&2
      cat "$tmp/out"
      return
    else
      rc=$?
    fi
    cat "$tmp/err" >&2
    # Match the gh CLI's terminal HTTP-status suffix, not arbitrary JSON.
    if ! grep -Eq '^gh: .*\(HTTP (429|502|503|504)\)[[:space:]]*$' "$tmp/err"; then
      return "$rc"
    fi
    if (( attempt == 5 )); then
      echo 'GITHUB_UPSTREAM_UNAVAILABLE attempts=5' >&2
      return "$rc"
    fi
    delay=$(( (1 << attempt) + RANDOM % 3 ))
    echo "GITHUB_UPSTREAM_RETRY attempt=$attempt delay_seconds=$delay" >&2
    sleep "$delay" || return 1
  done
)
