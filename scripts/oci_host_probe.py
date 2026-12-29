#!/usr/bin/env python3
"""Run a fixed, non-privileged HOST observation through OCI Run Command.

Unlike inventory, sending a Run Command creates an OCI command record and
executes a fixed script on the host; the read-only paths never deploy, SSH,
read runtime credentials or accept arbitrary caller input. The separately
approved runtime-control path invokes only its installed root observer.
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from typing import Any

from oci_control_plane import InventoryError, config_from_env, verified_run_command_host
from a1_chronicles_wrapper import WRAPPER_COMMAND, local_wrapper_digest, wrapper_verdict
from a1_runtime_pilot_command import PILOT_COMMAND, PILOT_REVISION
from a1_registered_custody_host_probe import COMMAND as BACKUP_ACCESS_COMMAND, classify as classify_backup_access
from a1_shared_gate_pilot_command import SHARED_GATE_COMMAND, SHARED_GATE_REVISION, MARKER as SHARED_GATE_MARKER
from a1_runtime_rootless_command import ROOTLESS_COMMAND, DEDICATED_COMMAND, classify as classify_rootless, classify_dedicated
from a1_runtime_control_command import CONTROL_COMMAND, classify as classify_control
from a1_component_status_probe import COMMAND as COMPONENT_STATUS_COMMAND, classify as classify_component_status
from a1_fleet_census import COMMAND as FLEET_CENSUS_COMMAND, classify as classify_fleet_census

HOST_READY = "SHADOWOPS_EXISTING_A1_HOST_PROBE_OK"
HOST_COMMAND = """set -eu
test "$(uname -m)" = 'aarch64'
test -d /opt/chess-studio/repo
test -x /usr/local/sbin/chess-studio-deploy
command -v docker >/dev/null 2>&1
docker compose version >/dev/null 2>&1
systemctl is-active --quiet docker
curl --fail --silent --show-error --max-time 8 http://127.0.0.1:4000/api/ready >/dev/null
printf '%s\\n' 'SHADOWOPS_EXISTING_A1_HOST_PROBE_OK'
"""

# Fixed read-only shared A1 capacity observation, not production admission.
# No Docker socket, identity material, caller-controlled path or raw command
# output. A nonprivileged process may be unable to inspect Docker's filesystem.
CAPACITY_COMMAND = """set -eu
test "$(uname -m)" = aarch64
total="$(awk '$1=="MemTotal:" {print int($2/1024)}' /proc/meminfo)"
available="$(awk '$1=="MemAvailable:" {print int($2/1024)}' /proc/meminfo)"
cpus="$(getconf _NPROCESSORS_ONLN)"
root="$(df -Pk -- / | awk 'NR==2 {print int($4/1024)}')"
docker=unknown
if [ -d /var/lib/docker ] && [ ! -L /var/lib/docker ]; then
  candidate="$(df -Pk -- /var/lib/docker 2>/dev/null | awk 'NR==2 {print int($4/1024)}')"
  case "$candidate" in ''|*[!0-9]*) ;; *) docker="$candidate" ;; esac
fi
printf 'SHADOWOPS_A1_CAPACITY_OBSERVED memory_total_mib=%s memory_available_mib=%s cpus=%s root_free_mib=%s docker_free_mib=%s\\n' "$total" "$available" "$cpus" "$root" "$docker"
"""
CAPACITY_OUTPUT = re.compile(
    r"SHADOWOPS_A1_CAPACITY_OBSERVED memory_total_mib=([0-9]{1,9}) "
    r"memory_available_mib=([0-9]{1,9}) cpus=([0-9]{1,4}) "
    r"root_free_mib=([0-9]{1,12}) docker_free_mib=([0-9]{1,12}|unknown)"
)
# Combined pinned Compose caps: Mongo 768 MiB, origin 512 MiB, tunnel 128 MiB.
# Add 1 GiB currently available for the existing workloads; 8 GiB is an
# initial free-space review floor, NOT a database sizing or IO guarantee.
MEMORY_REVIEW_FLOOR_MIB = 768 + 512 + 128 + 1024
DISK_REVIEW_FLOOR_MIB = 8192


def capacity_verdict(output: str) -> str:
    lines = output.splitlines()
    m = CAPACITY_OUTPUT.fullmatch(lines[0]) if len(lines) == 1 else None
    if not m:
        raise InventoryError("Untrusted capacity observation")
    total, available, cpus, root = map(int, m.groups()[:4])
    docker = m.group(5)
    if total < 1 or available > total or not 1 <= cpus <= 4096:
        raise InventoryError("Invalid capacity observation")
    memory = "above-review-floor" if available >= MEMORY_REVIEW_FLOOR_MIB else "below-review-floor"
    disk = ("unverified" if docker == "unknown" else
            "above-review-floor" if int(docker) >= DISK_REVIEW_FLOOR_MIB else "below-review-floor")
    # Render only canonical fields. No raw remote output or production-ready claim.
    return ("SHADOWOPS_A1_CAPACITY_OBSERVED arch=arm64 "
            f"memory_total_mib={total} memory_available_mib={available} cpus={cpus} "
            f"root_free_mib={root} docker_free_mib={docker} memory={memory} storage={disk} "
            "production_admission=not-verified host_mutations=none")



# Fixed non-privileged shadow observation for the first reviewed staging
# backend. No caller path/port/SHA, no Docker socket or new host installation.
# Only readiness and release metadata on the already assigned loopback port.
RUNTIME_OBSERVE_COMMAND = """set -eu
/usr/bin/python3 -I - <<'PY'
import json, os, re, stat, urllib.request
class DenyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError()
        out[key] = value
    return out
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), DenyRedirect())
def fetch(path):
    request = urllib.request.Request('http://127.0.0.1:18083' + path, method='GET', headers={'Accept':'application/json','Cache-Control':'no-cache'})
    with opener.open(request,timeout=3) as response:
        raw=response.read(4097)
        if response.status != 200 or len(raw)>4096:
            raise ValueError()
        return json.loads(raw,object_pairs_hook=unique)
def observe():
    ready=fetch('/api/ready')
    if ready != {'ok':True} or ready.get('ok') is not True:
        raise ValueError()
    r=fetch('/api/release')
    if not isinstance(r,dict) or set(r)!={'service','environment','source_sha'} or r['service']!='tactics-api' or r['environment']!='staging' or not isinstance(r['source_sha'],str) or not re.fullmatch('[a-f0-9]{40}',r['source_sha']):
        raise ValueError()
    return r['source_sha']
def executable(name):
    return 'yes' if any(os.path.isfile(d+'/'+name) and os.access(d+'/'+name,os.X_OK) for d in ('/usr/bin','/bin')) else 'no'
def owned_socket(uid,parts):
    root='/run/user/'+str(uid)
    try:
        info=os.lstat(root)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or info.st_mode&0o077:
            return 'unsafe'
        for part in parts[:-1]:
            root+='/'+part
            info=os.lstat(root)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or info.st_mode&0o022:
                return 'unsafe'
        info=os.lstat(root+'/'+parts[-1])
        return 'present' if stat.S_ISSOCK(info.st_mode) and info.st_uid==uid else 'unsafe'
    except FileNotFoundError:
        return 'absent'
    except OSError:
        return 'unknown'
def namespaces():
    try:
        with open('/proc/sys/user/max_user_namespaces','r') as f:
            return 'yes' if int(f.read(32))>0 else 'no'
    except (OSError,ValueError):
        return 'unknown'
def capability():
    uid=os.geteuid()
    if uid==0:
        raise ValueError()
    return ('SHADOWOPS_A1_ROOTLESS_METADATA operator=nonroot docker='+executable('docker')+
        ' rootlesskit='+executable('rootlesskit')+' podman='+executable('podman')+
        ' uidmap='+('yes' if executable('newuidmap')==executable('newgidmap')=='yes' else 'no')+
        ' userns='+namespaces()+' docker_socket='+owned_socket(uid,('docker.sock',))+
        ' podman_socket='+owned_socket(uid,('podman','podman.sock')))
try:
    first=observe()
    if first != observe():
        raise ValueError()
    caps=capability()
    print('SHADOWOPS_A1_STAGING_RUNTIME_OBSERVED service=tactics-api source_sha='+first+' ready=true')
    print(caps)
except Exception:
    raise SystemExit(1) from None
PY
"""
RUNTIME_OBSERVE_OUTPUT = re.compile(r"SHADOWOPS_A1_STAGING_RUNTIME_OBSERVED service=tactics-api source_sha=([a-f0-9]{40}) ready=true")


def runtime_observation(output: str) -> str:
    lines=output.splitlines()
    match=RUNTIME_OBSERVE_OUTPUT.fullmatch(lines[0]) if len(lines)==1 else None
    if not match:
        raise InventoryError("Untrusted staging runtime observation")
    return ("SHADOWOPS_A1_STAGING_RUNTIME_OBSERVED service=tactics-api "
            f"source_sha={match.group(1)} ready=true image_attestation=not-verified "
            "authenticated_gameplay=not-verified host_mutations=none")

ROOTLESS_OUTPUT = re.compile(
    r"SHADOWOPS_A1_ROOTLESS_METADATA operator=nonroot docker=(yes|no) rootlesskit=(yes|no) "
    r"podman=(yes|no) uidmap=(yes|no) userns=(yes|no|unknown) "
    r"docker_socket=(present|absent|unsafe|unknown) podman_socket=(present|absent|unsafe|unknown)"
)

def observed_runtime_with_capability(output: str) -> str:
    lines = output.splitlines()
    if len(lines) != 2 or not ROOTLESS_OUTPUT.fullmatch(lines[1]):
        raise InventoryError("Untrusted staging runtime capability observation")
    match = ROOTLESS_OUTPUT.fullmatch(lines[1])
    docker, rootlesskit, podman, uidmap, userns, ds, ps = match.groups()
    if (docker == 'yes' and ds == 'present') or (podman == 'yes' and ps == 'present'):
        candidate = "owned-socket-observed"
    elif 'unsafe' in (ds, ps) or 'unknown' in (ds, ps, userns):
        candidate = "unverified"
    elif userns == 'yes' and uidmap == 'yes' and (podman == 'yes' or docker == rootlesskit == 'yes'):
        candidate = "tools-only"
    else:
        candidate = "not-observed"
    return (runtime_observation(lines[0]) + "\n" + lines[1] +
            " candidate=" + candidate + " runtime_use=not-verified host_mutations=none")

def shared_gate_verdict(output: str) -> str:
    expected=f"{SHARED_GATE_MARKER} revision={SHARED_GATE_REVISION} tests=6 nonroot=true temp_cleanup=true"
    if output.splitlines()!=[expected]:
        raise InventoryError("Untrusted shared gate pilot result")
    return expected+" existing_services=not-modified host_mutations=temporary-fixture-only runtime_admission=not-verified"


def runtime_pilot_verdict(output: str) -> str:
    expected = f"SHADOWOPS_A1_RUNTIME_PILOT_OK revision={PILOT_REVISION} tests=26 nonroot=true temp_cleanup=true"
    if output.splitlines() != [expected]:
        raise InventoryError("Untrusted disposable runtime pilot result")
    return expected + " existing_services=not-modified host_mutations=temporary-fixture-only"


TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELED"}


def assert_v2_command_safe(command, proof):
    from a1_runtime_control_v2_probe import command as approved
    if len(command.encode())>4096 or command!=approved(proof):
        raise InventoryError("Only exact V2 observation command is permitted")


def assert_command_safe(command: str) -> None:
    if command not in (HOST_COMMAND, WRAPPER_COMMAND, CAPACITY_COMMAND, RUNTIME_OBSERVE_COMMAND, PILOT_COMMAND, ROOTLESS_COMMAND, DEDICATED_COMMAND, CONTROL_COMMAND, COMPONENT_STATUS_COMMAND, FLEET_CENSUS_COMMAND, SHARED_GATE_COMMAND, BACKUP_ACCESS_COMMAND) or len(command.encode()) > 4096:
        raise InventoryError("Only the fixed host observation command is permitted")
    if command in (DEDICATED_COMMAND, CONTROL_COMMAND):
        return
    for forbidden in ("sudo ", "docker run", "docker compose up", "docker compose down",
                      "docker rm", "systemctl restart", "terraform", "ssh ", "git fetch",
                      "curl -X", "https://api.", "PRIVATE_KEY", "JWT_SECRET"):
        if forbidden in command:
            raise InventoryError("Host probe contains a forbidden operation")


def execute(sdk: Any, config: dict[str, str], *, pause=time.sleep,
            clock=time.monotonic, probe: str = "host", expected_digest: str = "", v2_proof=None) -> None:
    if probe not in ("host", "wrapper", "capacity", "runtime-observe", "runtime-pilot", "runtime-rootless", "runtime-dedicated", "runtime-control", "component-status", "fleet-census", "shared-gate-pilot", "runtime-control-v2", "registered-backup-access"):
        raise InventoryError("Unknown host probe")
    if probe in ("wrapper","component-status") and not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise InventoryError("Missing trusted wrapper digest")
    if probe not in ("wrapper","component-status") and expected_digest:
        raise InventoryError("Host readiness probe does not accept a digest")
    if probe=="runtime-control-v2":
        from a1_runtime_control_v2_probe import command as v2_command
        fixed=v2_command(v2_proof)
        assert_v2_command_safe(fixed,v2_proof)
    else:
        if v2_proof is not None:raise InventoryError("Unexpected V2 evidence")
        fixed = {"host": HOST_COMMAND, "wrapper": WRAPPER_COMMAND, "capacity": CAPACITY_COMMAND, "runtime-observe": RUNTIME_OBSERVE_COMMAND, "runtime-pilot": PILOT_COMMAND, "runtime-rootless": ROOTLESS_COMMAND, "runtime-dedicated": DEDICATED_COMMAND, "runtime-control": CONTROL_COMMAND, "component-status": COMPONENT_STATUS_COMMAND, "fleet-census": FLEET_CENSUS_COMMAND, "shared-gate-pilot": SHARED_GATE_COMMAND, "registered-backup-access": BACKUP_ACCESS_COMMAND}[probe]
        assert_command_safe(fixed)
    # Fixed host identity, shape and plugin health validated before any command.
    compartment_id, instance_id = verified_run_command_host(sdk, config)
    models = sdk.compute_instance_agent.models
    command = models.InstanceAgentCommandContent(
        source=models.InstanceAgentCommandSourceViaTextDetails(text=fixed),
        output=models.InstanceAgentCommandOutputViaTextDetails(output_type="TEXT"),
    )
    details = models.CreateInstanceAgentCommandDetails(
        compartment_id=compartment_id,
        execution_time_out_in_seconds=340 if probe in ("runtime-rootless", "runtime-dedicated", "runtime-control-v2") else 120,
        target=models.InstanceAgentCommandTarget(instance_id=instance_id),
        content=command,
        display_name={"host": "shadowops-existing-a1-read-only-probe",
                      "wrapper": "shadowops-chronicles-wrapper-read-only-probe",
                      "capacity": "shadowops-a1-capacity-read-only-probe",
                      "runtime-observe": "shadowops-a1-staging-runtime-read-only-probe",
                      "runtime-pilot": "shadowops-a1-staging-disposable-runtime-pilot",
                      "runtime-rootless": "shadowops-a1-staging-rootless-signed-fixture-pilot",
                      "runtime-dedicated": "shadowops-a1-staging-dedicated-signed-fixture-pilot",
                      "runtime-control": "shadowops-a1-staging-runtime-control-observe",
                      "component-status": "shadowops-a1-staging-component-status",
                      "fleet-census": "shadowops-a1-staging-fleet-census",
                      "shared-gate-pilot":"shadowops-a1-staging-shared-gate-pilot",
                      "runtime-control-v2":"shadowops-a1-runtime-control-v2-read-only",
                      "registered-backup-access":"shadowops-a1-registered-backup-access-read-only"}[probe],
    )
    client = sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    created = client.create_instance_agent_command(create_instance_agent_command_details=details).data
    command_id = str(getattr(created, "id", "") or "")
    if not command_id:
        raise InventoryError("OCI host probe returned no command ID")
    deadline = clock() + 450
    while clock() < deadline:
        execution = client.get_instance_agent_command_execution(
            instance_agent_command_id=command_id,
            instance_id=instance_id,
        ).data
        state = str(getattr(execution, "lifecycle_state", "UNKNOWN") or "UNKNOWN")
        if state in TERMINAL:
            content = getattr(execution, "content", None)
            code = getattr(content, "exit_code", None)
            output = str(getattr(content, "text", "") or "")
            if probe == "registered-backup-access":
                try:
                    verdict, passed=classify_backup_access(output,state,code)
                except ValueError:
                    raise InventoryError("Untrusted backup access observation") from None
                print(verdict,flush=True)
                if not passed:raise InventoryError("Backup access observation blocked")
                return
            if probe == "runtime-control":
                try:
                    verdict, passed = classify_control(output,state,code)
                except ValueError:
                    raise InventoryError("Untrusted runtime control observation") from None
                print(verdict,flush=True)
                if not passed:raise InventoryError("Runtime control observation blocked")
                return
            if probe in ("runtime-rootless", "runtime-dedicated"):
                try:
                    verdict, passed = (classify_dedicated if probe == "runtime-dedicated" else classify_rootless)(output, state, code)
                except ValueError:
                    raise InventoryError("Untrusted rootless fixture result") from None
                print(verdict, flush=True)
                if not passed:
                    raise InventoryError("Rootless fixture pilot blocked")
                return
            # The legacy host-readiness observation historically tolerated
            # missing exit_code. A wrapper CURRENT verdict is a stronger claim:
            # require OCI to attest an actual integer zero, not None, False,
            # a string or a partial/malformed execution response.
            valid_exit = (type(code) is int and code == 0) if probe in ("wrapper", "capacity", "runtime-observe", "runtime-pilot", "component-status", "fleet-census", "shared-gate-pilot", "runtime-control-v2") else code in (0, None)
            if state != "SUCCEEDED" or not valid_exit:
                raise InventoryError("OCI host probe execution failed")
            if probe == "wrapper":
                verdict = wrapper_verdict(output, expected_digest)
                print(verdict, flush=True)
                if verdict != "CHRONICLES_API_WRAPPER_CURRENT":
                    raise InventoryError("Installed Chronicles wrapper not current")
            elif probe == "component-status":
                try:
                    verdict, passed=classify_component_status(output,expected_digest)
                except (ValueError,TypeError,KeyError,AttributeError):
                    raise InventoryError("Untrusted component status") from None
                print(verdict,flush=True)
                if not passed:raise InventoryError("Component status not current")
            elif probe == "runtime-control-v2":
                from a1_runtime_control_v2_probe import classify
                print(classify(output,v2_proof),flush=True)
            elif probe == "fleet-census":
                try:
                    verdict = classify_fleet_census(output)
                except (ValueError,TypeError,KeyError,AttributeError):
                    raise InventoryError("Untrusted fleet census") from None
                print(verdict,flush=True)
            elif probe == "capacity":
                print(capacity_verdict(output), flush=True)
            elif probe == "runtime-observe":
                print(observed_runtime_with_capability(output), flush=True)
            elif probe == "shared-gate-pilot":
                print(shared_gate_verdict(output),flush=True)
            elif probe == "runtime-pilot":
                print(runtime_pilot_verdict(output), flush=True)
            else:
                if HOST_READY not in {line.strip() for line in output.splitlines()}:
                    raise InventoryError("OCI host probe success marker missing")
                # Never echo remote stdout to runner logs.
                print(HOST_READY)
            return
        pause(2)
    raise InventoryError("OCI host probe timed out")


def self_test() -> None:
    assert_command_safe(HOST_COMMAND)
    try:
        assert_command_safe("sudo docker ps")
    except InventoryError:
        pass
    else:
        raise AssertionError("Arbitrary command accepted")
    assert_command_safe(WRAPPER_COMMAND)
    assert_command_safe(CAPACITY_COMMAND)
    assert_command_safe(RUNTIME_OBSERVE_COMMAND)
    assert_command_safe(PILOT_COMMAND)
    assert_command_safe(ROOTLESS_COMMAND)
    assert_command_safe(DEDICATED_COMMAND)
    assert_command_safe(CONTROL_COMMAND)
    assert_command_safe(FLEET_CENSUS_COMMAND)
    assert_command_safe(SHARED_GATE_COMMAND)
    assert_command_safe(BACKUP_ACCESS_COMMAND)
    digest = "a" * 64
    assert wrapper_verdict("CHRONICLES_API_WRAPPER_SHA256 " + digest, digest) == "CHRONICLES_API_WRAPPER_CURRENT"
    print("SHADOWOPS_OCI_HOST_PROBE_SELF_TEST_OK")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("run", "self-test", "wrapper", "capacity", "runtime-observe", "runtime-pilot", "runtime-rootless", "runtime-dedicated", "runtime-control", "component-status", "fleet-census", "shared-gate-pilot", "runtime-control-v2"))
    args = parser.parse_args()
    if args.operation == "self-test":
        self_test()
        return 0
    try:
        import oci
        import os
        digest = local_wrapper_digest() if args.operation in ("wrapper","component-status") else ""
        v2_proof=None
        if args.operation=="runtime-control-v2":
            from a1_runtime_control_v2_probe import discover
            v2_proof=discover(os.environ["INFRA_SHA"])
        execute(oci, config_from_env(oci, os.environ),
                probe={"wrapper": "wrapper", "capacity": "capacity", "runtime-observe": "runtime-observe", "runtime-pilot": "runtime-pilot", "runtime-rootless": "runtime-rootless", "runtime-dedicated": "runtime-dedicated", "runtime-control": "runtime-control", "component-status":"component-status", "fleet-census":"fleet-census", "shared-gate-pilot":"shared-gate-pilot", "runtime-control-v2":"runtime-control-v2", "run": "host"}[args.operation],
                expected_digest=digest,v2_proof=v2_proof)
    except (InventoryError, Exception) as exc:
        # Fail closed without logging SDK exception details or remote output.
        print("SHADOWOPS_OCI_HOST_PROBE_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
