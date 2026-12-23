#!/usr/bin/env python3
"""Nonprivileged OCI fingerprint of installed Identity staging code only.

Does not read Vault/Compose/private files or expose host output to CI.
This creates a read-only OCI agent command receipt on the pinned A1.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import sys
import time

from oci_control_plane import InventoryError, config_from_env, verified_run_command_host

SOURCES = (
    ("host/identity-staging-deploy.py", "/usr/local/sbin/shadowops-identity-staging", "755"),
    ("scripts/identity_staging_bundle.py", "/usr/local/lib/shadowops/identity_staging_bundle.py", "644"),
)
OBSERVATION = r"""set -eu
wrapper=/usr/local/sbin/shadowops-identity-staging
bundle=/usr/local/lib/shadowops/identity_staging_bundle.py
for file in "$wrapper" "$bundle"; do
  if [ ! -e "$file" ] && [ ! -L "$file" ]; then
    printf '%s\n' IDENTITY_WRAPPER_FINGERPRINT_MISSING
    exit 0
  fi
  if [ ! -f "$file" ] || [ -L "$file" ] || [ "$(stat -c %u -- "$file")" != 0 ]; then
    printf '%s\n' IDENTITY_WRAPPER_FINGERPRINT_UNSAFE
    exit 0
  fi
done
if [ "$(stat -c %a -- "$wrapper")" != 755 ] ||
   [ "$(stat -c %a -- "$bundle")" != 644 ]; then
  printf '%s\n' IDENTITY_WRAPPER_FINGERPRINT_UNSAFE
  exit 0
fi
hash1="$(sha256sum -- "$wrapper")"
hash2="$(sha256sum -- "$bundle")"
printf 'IDENTITY_WRAPPER_FINGERPRINT_SHA256 %s %s\n' "${hash1%% *}" "${hash2%% *}"
"""
FINGERPRINT = re.compile(r"IDENTITY_WRAPPER_FINGERPRINT_SHA256 ([0-9a-f]{64}) ([0-9a-f]{64})\Z")
VERDICTS = {"IDENTITY_WRAPPER_FINGERPRINT_MISSING", "IDENTITY_WRAPPER_FINGERPRINT_UNSAFE"}
TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELED"}
# OCI command execution timeout starts only after the agent picks up work.
# A1 log 2026-12-23: queue pickup just after our previous 240s deadline;
# execution <1s and acknowledged 7s later. Keep one read-only command
# alive across the observed multi-minute poll interval plus jitter.
OBSERVATION_WAIT_SECONDS = 540


def trusted_digests(root=None):
    root = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    results = []
    for source, _, _ in SOURCES:
        path = root / source
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 1024 * 1024:
            raise InventoryError("Untrusted installed-wrapper comparison source")
        results.append(hashlib.sha256(path.read_bytes()).hexdigest())
    return tuple(results)


def verdict(output, expected):
    if not isinstance(expected, tuple) or len(expected) != 2 or any(
        not isinstance(v, str) or re.fullmatch(r"[0-9a-f]{64}", v) is None for v in expected
    ):
        raise InventoryError("Invalid source digests")
    lines = output.strip().splitlines()
    if len(lines) != 1:
        raise InventoryError("Unexpected private host diagnostic output")
    if lines[0] in VERDICTS:
        return lines[0]
    found = FINGERPRINT.fullmatch(lines[0])
    if not found:
        raise InventoryError("Unexpected private host diagnostic output")
    same_wrapper = found.group(1) == expected[0]
    same_bundle = found.group(2) == expected[1]
    if same_wrapper and same_bundle:
        return "IDENTITY_WRAPPER_FINGERPRINT_CURRENT"
    if not same_wrapper and not same_bundle:
        return "IDENTITY_WRAPPER_FINGERPRINT_OUTDATED_BOTH"
    if not same_wrapper:
        return "IDENTITY_WRAPPER_FINGERPRINT_OUTDATED_WRAPPER"
    return "IDENTITY_WRAPPER_FINGERPRINT_OUTDATED_BUNDLE"


# The registered-reader check covers active shared readers and their catalog
# dependencies. This is read-only code evidence, not proof of Vault contents
# or authorization to add a consumer.
from identity_staging_registered_reader_policy import REGISTERED_SOURCES, CATALOG


def registered_observation():
    # No arbitrary caller-controlled path or remote command. Collect hashes
    # only after root ownership, exact modes and nonwritable parents pass.
    header = r"""set -eu
hashes=
missing() { printf '%s\n' PORTAL_REGISTERED_READERS_MISSING; exit 0; }
unsafe() { printf '%s\n' PORTAL_REGISTERED_READERS_UNSAFE; exit 0; }
check_file() {
  f="$1"; mode="$2"
  [ -e "$f" ] || missing
  [ -f "$f" ] && [ ! -L "$f" ] || unsafe
  [ "$(stat -c %u -- "$f")" = 0 ] && [ "$(stat -c %a -- "$f")" = "$mode" ] || unsafe
  p="$(dirname -- "$f")"
  while [ "$p" != / ]; do
    [ -d "$p" ] && [ ! -L "$p" ] || unsafe
    [ "$(stat -c %u -- "$p")" = 0 ] || unsafe
    bits="$(stat -c %a -- "$p")"
    [ "$((0$bits & 022))" -eq 0 ] || unsafe
    p="$(dirname -- "$p")"
  done
  h="$(sha256sum -- "$f")"
  hashes="$hashes ${h%% *}"
}
"""
    calls = "".join("check_file '" + path + "' '" + mode + "'\n"
                    for _, path, mode in REGISTERED_SOURCES)
    catalog = "\n".join(CATALOG)
    tail = ("actual=\"$(find /opt/shadowops-infra/config/projects -maxdepth 1 -name '*.json' -printf '%f\\n' | LC_ALL=C sort)\"\n"
            "[ \"$actual\" = '" + catalog + "' ] || unsafe\n"
            "digest=\"$(printf '%s' \"$hashes\" | sha256sum)\"\n"
            "printf 'PORTAL_REGISTERED_READERS_DIGEST %s\\n' \"${digest%% *}\"\n")
    return header + calls + tail


REGISTERED_OBSERVATION = registered_observation()


def trusted_registered_digests(root=None):
    root = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    if sorted(p.name for p in (root / "config/projects").glob("*.json")) != list(CATALOG):
        raise InventoryError("Registered reader catalog inventory differs")
    values = []
    for source, _, _ in REGISTERED_SOURCES:
        path = root / source
        if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= 1024 * 1024:
            raise InventoryError("Registered reader comparison source missing or unsafe")
        values.append(hashlib.sha256(path.read_bytes()).hexdigest())
    return tuple(values)


def registered_digest(values):
    # Fixed order and fixed-width individual hashes; one small receipt rather
    # than exporting a list that may exceed agent text-output limits.
    return hashlib.sha256((" " + " ".join(values)).encode("ascii")).hexdigest()


def registered_verdict(output, expected):
    if (not isinstance(expected, tuple) or len(expected) != len(REGISTERED_SOURCES)
            or any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
                   for value in expected)):
        raise InventoryError("Invalid registered reader digests")
    lines = output.strip().splitlines()
    if len(lines) != 1:
        raise InventoryError("Unexpected registered host diagnostic output")
    if lines[0] in ("PORTAL_REGISTERED_READERS_MISSING", "PORTAL_REGISTERED_READERS_UNSAFE"):
        return lines[0]
    found = re.fullmatch(r"PORTAL_REGISTERED_READERS_DIGEST ([a-f0-9]{64})", lines[0])
    if not found:
        raise InventoryError("Malformed registered reader diagnostic")
    if found.group(1) != registered_digest(expected):
        return "PORTAL_REGISTERED_READERS_OUTDATED"
    return "PORTAL_REGISTERED_READERS_CURRENT"


def diagnose_registered(sdk, config, expected, *, pause=time.sleep, clock=time.monotonic):
    return _diagnose(sdk, config, expected, mode="registered", pause=pause, clock=clock)


def diagnose(sdk, config, expected, *, pause=time.sleep, clock=time.monotonic):
    return _diagnose(sdk, config, expected, mode="wrapper", pause=pause, clock=clock)


def _diagnose(sdk, config, expected, *, mode, pause, clock):
    profiles = {
        "wrapper": (OBSERVATION, verdict, "shadowops-identity-read-only-wrapper-fingerprint", 3000),
        "registered": (REGISTERED_OBSERVATION, registered_verdict,
                       "shadowops-identity-read-only-registered-readers", 4096),
    }
    if mode not in profiles:
        raise InventoryError("Unknown fixed fingerprint profile")
    observation, interpret, name, maximum = profiles[mode]
    if any(token in observation for token in ("sudo ", "docker ", "ssh ")) or len(observation.encode("utf-8")) > maximum:
        raise InventoryError("Unsafe fixed host fingerprint request")
    compartment, instance = verified_run_command_host(sdk, config)
    models = sdk.compute_instance_agent.models
    content = models.InstanceAgentCommandContent(
        source=models.InstanceAgentCommandSourceViaTextDetails(text=observation),
        output=models.InstanceAgentCommandOutputViaTextDetails(output_type="TEXT"),
    )
    details = models.CreateInstanceAgentCommandDetails(
        compartment_id=compartment,
        execution_time_out_in_seconds=90,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=content,
        display_name=name,
    )
    client = sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    command = client.create_instance_agent_command(create_instance_agent_command_details=details).data
    command_id = getattr(command, "id", None)
    if not command_id:
        raise InventoryError("Host fingerprint command receipt missing")
    deadline = clock() + OBSERVATION_WAIT_SECONDS
    while clock() < deadline:
        result = client.get_instance_agent_command_execution(
            instance_agent_command_id=command_id,
            instance_id=instance,
        ).data
        state = str(getattr(result, "lifecycle_state", "") or "").upper()
        if state in TERMINAL:
            response = getattr(result, "content", None)
            if state != "SUCCEEDED" or type(getattr(response, "exit_code", None)) is not int or response.exit_code != 0:
                # Never print provider output; finite terminal state only.
                raise InventoryError("Host fingerprint " + (state if state != "SUCCEEDED" else "BAD_EXIT"))
            return interpret(str(getattr(response, "text", "") or ""), expected)
        pause(2)
    raise InventoryError("Host fingerprint execution timed out")


def main():
    try:
        if sys.argv[1:] == ["self-test"]:
            expected = ("a" * 64, "b" * 64)
            if verdict("IDENTITY_WRAPPER_FINGERPRINT_SHA256 " + "a" * 64 + " " + "b" * 64, expected) != "IDENTITY_WRAPPER_FINGERPRINT_CURRENT":
                raise InventoryError("Host fingerprint self-test failed")
            print("IDENTITY_WRAPPER_FINGERPRINT_SELF_TEST_OK")
            return 0
        if sys.argv[1:] == ["registered-readers"]:
            import oci
            result = diagnose_registered(oci, config_from_env(oci, os.environ), trusted_registered_digests())
            print(result + " files=" + str(len(REGISTERED_SOURCES)))
            return 0 if result == "PORTAL_REGISTERED_READERS_CURRENT" else 2
        if sys.argv[1:] != ["run"]:
            raise InventoryError("Usage: self-test or run")
        import oci
        result = diagnose(oci, config_from_env(oci, os.environ), trusted_digests())
        # A finite status only: never print remote command stdout/digests.
        print(result)
        return 0
    except Exception as exc:
        reasons = {
            "Host fingerprint FAILED": "agent-failed",
            "Host fingerprint TIMED_OUT": "agent-timeout",
            "Host fingerprint CANCELED": "agent-canceled",
            "Host fingerprint BAD_EXIT": "agent-exit",
            "Host fingerprint execution timed out": "poll-timeout",
            "Malformed registered reader diagnostic": "invalid-agent-receipt",
            "Unexpected registered host diagnostic output": "invalid-agent-receipt",
            "OCI Run Command plugin not healthy": "agent-unhealthy",
        }
        reason = reasons.get(str(exc), "unclassified") if isinstance(exc, InventoryError) else "unclassified"
        print("IDENTITY_WRAPPER_FINGERPRINT_BLOCKED type=" + type(exc).__name__
              + " reason=" + reason, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
