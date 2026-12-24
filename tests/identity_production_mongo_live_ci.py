#!/usr/bin/env python3
"""Authenticated/TLS MongoDB 7 integration fixture, localhost-only, no real secrets.

Never invoke the protected production CLI apply. The module-level provision()
is used directly against a disposable container with a deliberately different
replica set and port. Runtime proof is independently performed by real Go code.
"""
from __future__ import annotations

import importlib.util
import json
import platform
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

from pymongo import MongoClient
from pymongo.errors import OperationFailure, PyMongoError

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/identity_production_mongo_operator.py"
spec = importlib.util.spec_from_file_location("production_mongo_operator", SOURCE)
operator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operator)

PORT = 27029
REPLICA = "identity-prod-ci-rs"
CONTAINER = "identity-prod-mongo-fixture-ci"
ROOT_USER = "identity_test_root"
ARM_IMAGE = "mongo@sha256:8bb4442761a63a8dda452744082cdac9644b429807eb977b42324a63cef59ca4"
LOAD_CONTAINER = "identity-prod-capacity-contention-ci"


def run(*args: str, cwd: Path | None = None, env: dict | None = None, output: bool = False, timeout: int = 140):
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        # Do not echo process arguments or stderr: driver errors can contain
        # credentials from the synthetic Mongo URI.
        raise AssertionError("disposable fixture command failed")
    if output:
        print(result.stdout.strip())
    return result.stdout.strip()


def tls_material(path: Path):
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", str(path / "ca.key"), "-out", str(path / "ca.pem"),
        "-subj", "/CN=disposable identity mongo test CA")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(path / "server.key"), "-out", str(path / "server.csr"),
        "-subj", "/CN=localhost")
    (path / "server.ext").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n")
    run("openssl", "x509", "-req", "-in", str(path / "server.csr"),
        "-CA", str(path / "ca.pem"), "-CAkey", str(path / "ca.key"),
        "-CAcreateserial", "-days", "1", "-out", str(path / "server.crt"),
        "-extfile", str(path / "server.ext"))
    (path / "mongo.pem").write_bytes(
        (path / "server.crt").read_bytes() + (path / "server.key").read_bytes()
    )
    (path / "replica.key").write_bytes(subprocess.check_output(
        ["openssl", "rand", "-base64", "500"]))
    path.chmod(0o755)


def start_mongo(path: Path, cpu: str | None = None):
    # MongoDB internal keyfile enables authenticated replica-set use.
    # Only bind loopback; no host data volumes or public/external Mongo URI.
    script = """
set -euo pipefail
cp /fixture/ca.pem /tmp/ca.pem
cp /fixture/mongo.pem /tmp/mongo.pem
cp /fixture/replica.key /tmp/replica.key
chown mongodb:mongodb /tmp/mongo.pem /tmp/replica.key
chmod 0400 /tmp/mongo.pem /tmp/replica.key
exec gosu mongodb mongod --replSet identity-prod-ci-rs --keyFile /tmp/replica.key \\
 --bind_ip 127.0.0.1 --port 27029 --wiredTigerCacheSizeGB 0.25 \\
 --tlsMode requireTLS --tlsCertificateKeyFile /tmp/mongo.pem \\
 --tlsCAFile /tmp/ca.pem --tlsAllowConnectionsWithoutCertificates
"""
    limits = ("--cpuset-cpus", cpu, "--cpus", "0.75", "--memory", "768m",
              "--memory-swap", "768m") if cpu is not None else ()
    run("docker", "run", "-d", "--name", CONTAINER, "--network", "host", *limits,
        "--mount", f"type=bind,src={path},dst=/fixture,readonly",
        "--entrypoint", "bash", ARM_IMAGE if cpu is not None else "mongo:7.0", "-c", script)


def client(uri: str, ca: Path) -> MongoClient:
    return MongoClient(uri, tls=True, tlsCAFile=str(ca),
                       serverSelectionTimeoutMS=2500, connectTimeoutMS=2500,
                       retryWrites=False)


def ready_without_auth(ca: Path):
    uri = f"mongodb://127.0.0.1:{PORT}/admin?directConnection=true&tls=true"
    for attempt in range(35):
        try:
            c = client(uri, ca)
            hello = c.admin.command({"hello": 1})
            if hello.get("isWritablePrimary") is not None:
                return c
        except PyMongoError:
            pass
        state = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", CONTAINER],
            capture_output=True, text=True, timeout=10).stdout.strip()
        if state.startswith(("exited ", "dead ")):
            # No database credentials exist yet at this point. Limit output
            # to the disposable mongod startup diagnostic.
            logs = subprocess.run(["docker", "logs", "--tail", "12", CONTAINER],
                                  capture_output=True, text=True, timeout=10)
            print("EPHEMERAL_MONGO_EXIT=" + state, flush=True)
            print("EPHEMERAL_MONGO_DIAGNOSTIC=" + (logs.stderr or logs.stdout)[-2600:], flush=True)
            raise AssertionError("disposable TLS MongoDB container exited")
        time.sleep(1)
    raise AssertionError("disposable TLS MongoDB did not start")


def must_deny(func, reason: str):
    try:
        func()
    except OperationFailure as exc:
        if exc.code != 13:
            raise AssertionError("unexpected Mongo error for " + reason) from None
    else:
        raise AssertionError("overprivileged runtime Mongo principal: " + reason)


def assert_runtime_boundaries(runtime):
    auth = runtime.admin.command({"connectionStatus": 1, "showPrivileges": True})["authInfo"]
    assert len(auth["authenticatedUsers"]) == 1
    assert auth["authenticatedUsers"][0]["user"] == operator.USER
    assert auth["authenticatedUserRoles"] == operator.USER_ROLES
    assert operator.expected_grants(auth["authenticatedUserPrivileges"])
    db = runtime[operator.DB]
    assert db["sessions"].find_one({}) is None
    # Destructive operations are denied on account and token collections;
    # only the session collection has remove for logout/revocation.
    must_deny(lambda: db["native_accounts"].delete_one({"_id": "synthetic"}),
              "delete native account")
    must_deny(lambda: db["production_application_tokens"].delete_one({"_id": "synthetic"}),
              "delete bound token")
    must_deny(lambda: db.create_collection("forbidden"), "create collection")
    must_deny(lambda: db["native_accounts"].drop(), "drop collection")
    must_deny(lambda: runtime["shadowops_identity_staging"]["sessions"].find_one({}),
              "cross-environment read")
    must_deny(lambda: runtime.admin.command({"usersInfo": 1}),
              "admin user inventory")


def assert_limits(name: str, cpu: str, nano: int, memory: int):
    raw = run("docker", "inspect", "--format",
              "[{{.HostConfig.NanoCpus}},{{.HostConfig.Memory}},{{.HostConfig.MemorySwap}},{{json .HostConfig.CpusetCpus}}]", name)
    if json.loads(raw) != [nano, memory, memory, cpu]:
        raise AssertionError("disposable container resource limits differ")


def restart_tight_mongo(p: Path, cpu: str, runtime_uri: str):
    # This is the same disposable fixture, never a remote/production host.
    # Check recovery to an authenticated primary under the smaller quota,
    # after the synthetic background load has started.
    run("docker", "update", "--cpus", "0.25", CONTAINER)
    assert_limits(CONTAINER, cpu, 250_000_000, 768 * 1024**2)
    start = time.monotonic()
    run("docker", "restart", "--time", "10", CONTAINER)
    runtime = client(runtime_uri, p / "ca.pem")
    try:
        until = start + 60
        while time.monotonic() < until:
            try:
                hello = runtime.admin.command({"hello": 1})
                if hello.get("setName") == REPLICA and hello.get("isWritablePrimary"):
                    if not operator.expected_grants(runtime.admin.command(
                            {"connectionStatus": 1, "showPrivileges": True})[
                                "authInfo"]["authenticatedUserPrivileges"]):
                        raise AssertionError("tight fixture runtime role differs")
                    break
            except PyMongoError:
                pass
            time.sleep(1)
        else:
            raise AssertionError("tight fixture primary recovery timed out")
    finally:
        runtime.close()
    if run("docker", "exec", CONTAINER, "cat", "/sys/fs/cgroup/cpu.max") != "25000 100000":
        raise AssertionError("tight fixture live Mongo quota differs")
    if run("docker", "exec", CONTAINER, "cat", "/sys/fs/cgroup/memory.max") != "805306368":
        raise AssertionError("tight fixture live Mongo memory cap differs")
    print(f"CAPACITY_MONGO_RESTART phase=shared_pilot elapsed_ms={int((time.monotonic()-start)*1000)}", flush=True)


def capacity_rehearsal(p: Path, cpu: str, env: dict, runtime_uri: str):
    assert_limits(CONTAINER, cpu, 750_000_000, 768 * 1024**2)
    for phase in ("baseline", "contended", "shared_pilot"):
        loaded = False
        try:
            tight = phase == "shared_pilot"
            background = "0.40" if tight else "0.20"
            identity_cpu = "0.20" if tight else "0.60"
            if phase != "baseline":
                # Fixed, bounded synthetic contention only on this ephemeral
                # hosted runner's selected CPU; never on the deployed A1.
                run("docker", "run", "-d", "--name", LOAD_CONTAINER, "--network", "none",
                    "--cpuset-cpus", cpu, "--cpus", background, "--memory", "32m",
                    "--memory-swap", "32m", "--read-only", "--entrypoint", "bash",
                    ARM_IMAGE, "-c", "timeout 240 bash -c 'while :; do :; done'")
                loaded = True
                assert_limits(LOAD_CONTAINER, cpu, 400_000_000 if tight else 200_000_000, 32 * 1024**2)
            if tight:
                restart_tight_mongo(p, cpu, runtime_uri)
            result = subprocess.run(
                ["docker", "run", "--rm", "--network", "host", "--cpuset-cpus", cpu,
                 "--cpus", identity_cpu, "--memory", "512m", "--memory-swap", "512m",
                 "--read-only", "--user", "65532:65532", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges:true",
                 "--mount", f"type=bind,src={p / 'capacity.test'},dst=/fixture/capacity.test,readonly",
                 "--mount", f"type=bind,src={p / 'ca.pem'},dst={p / 'ca.pem'},readonly",
                 "-e", "GITHUB_ACTIONS=true", "-e", "CI=true",
                 "-e", "IDENTITY_PRODUCTION_MONGO_LIVE_CI=1", "-e", "IDENTITY_PRODUCTION_BOUNDED_CI=1",
                 "-e", "IDENTITY_PRODUCTION_TEST_RUNTIME_PASSWORD", "-e", "IDENTITY_PRODUCTION_TEST_CA_FILE",
                 "-e", "GOMAXPROCS=1", "-e", f"IDENTITY_PRODUCTION_CAPACITY_PHASE={phase}",
                 "--entrypoint", "/fixture/capacity.test", ARM_IMAGE,
                 "-test.v", "-test.run", "^TestDisposableProductionCapacity$", "-test.timeout=110s"],
                env=env, capture_output=True, text=True, timeout=125)
            # Print only test-generated finite aggregate markers and status;
            # never forward arbitrary client/body/credential errors.
            import re
            lines = [line.strip() for line in result.stdout.splitlines()
                     if re.fullmatch(r"[a-z_]+\.go:[0-9]+: CAPACITY_[A-Z_]+ [A-Za-z0-9 .=_-]+", line.strip())]
            for line in lines:
                print(line.split(": ", 1)[1], flush=True)
            if result.returncode or not any(f"CAPACITY_RESULT phase={phase} cycles=8 errors=0" in line for line in lines):
                print(f"CAPACITY_FIXTURE_FAILED phase={phase} exit={result.returncode}", flush=True)
                raise AssertionError("disposable capacity rehearsal failed")
            if loaded and run("docker", "inspect", "-f", "{{.State.Running}}", LOAD_CONTAINER) != "true":
                raise AssertionError("synthetic background load exited during rehearsal")
            if tight:
                for metric in ("memory.peak", "cpu.stat"):
                    raw = " ".join(run("docker", "exec", CONTAINER, "cat", "/sys/fs/cgroup/" + metric).split())
                    # Newer kernels expose dotted counter names (for example
                    # core_sched.force_idle_usec). Permit only numeric values
                    # and kernel-style keys, not arbitrary command output.
                    pattern = (r"[0-9]+" if metric == "memory.peak" else
                               r"[a-z][a-z0-9_.]* [0-9]+(?: [a-z][a-z0-9_.]* [0-9]+)*")
                    if not re.fullmatch(pattern, raw):
                        print(f"CAPACITY_MONGO_COUNTER_INVALID metric={metric}", flush=True)
                        raise AssertionError("invalid Mongo resource counters")
                    print(f"CAPACITY_MONGO_CGROUP phase={phase} metric={metric} {raw}", flush=True)
            print(f"CAPACITY_FIXTURE_OK phase={phase}", flush=True)
        finally:
            if loaded:
                subprocess.run(["docker", "rm", "-f", LOAD_CONTAINER],
                               capture_output=True, timeout=40, check=False)


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true" or
            os.environ.get("IDENTITY_PRODUCTION_MONGO_LIVE_CI") != "1" or
            os.environ.get("CI") != "true"):
        raise AssertionError("refusing non-CI executable fixture")
    bounded = os.environ.get("IDENTITY_PRODUCTION_BOUNDED_CI") == "1"
    cpu = None
    if bounded:
        if platform.machine() != "aarch64":
            raise AssertionError("capacity fixture requires native ARM64")
        cpu = str(min(os.sched_getaffinity(0)))
    # Ensure the runner is not already listening on our reserved port.
    import socket
    sock = socket.socket()
    try:
        if sock.connect_ex(("127.0.0.1", PORT)) == 0:
            raise AssertionError("refusing to overwrite existing Mongo listener")
    finally:
        sock.close()
    with tempfile.TemporaryDirectory(prefix="identity-prod-mongo-ci-", dir="/tmp") as temp:
        p = Path(temp)
        tls_material(p)
        if bounded:
            run("go", "test", "-c", "-o", str(p / "capacity.test"), "./production",
                cwd=ROOT / "services/identity", env={**os.environ, "CGO_ENABLED": "0"}, timeout=240)
            (p / "capacity.test").chmod(0o755)
            (p / "ca.pem").chmod(0o644)
        root_pass = secrets.token_hex(32)
        runtime_pass = secrets.token_hex(32)
        started = False
        try:
            start_mongo(p, cpu)
            started = True
            print("DISPOSABLE_MONGO_CONTAINER_CREATED", flush=True)
            bootstrap = ready_without_auth(p / "ca.pem")
            try:
                bootstrap.admin.command({"replSetInitiate": {
                    "_id": REPLICA,
                    "members": [{"_id": 0, "host": f"127.0.0.1:{PORT}"}],
                }})
                for attempt in range(50):
                    if bootstrap.admin.command({"hello": 1}).get("isWritablePrimary"):
                        break
                    time.sleep(1)
                else:
                    raise AssertionError("ephemeral replica primary unavailable")
                bootstrap.admin.command({"createUser": ROOT_USER,
                    "pwd": root_pass, "roles": [{"role": "root", "db": "admin"}]})
            finally:
                bootstrap.close()
            root_uri = (
                f"mongodb://{ROOT_USER}:{quote(root_pass)}@127.0.0.1:{PORT}/admin?"
                f"tls=true&authSource=admin&replicaSet={REPLICA}"
            )
            root = client(root_uri, p / "ca.pem")
            runtime_uri = (
                f"mongodb://{operator.USER}:{quote(runtime_pass)}@127.0.0.1:{PORT}/"
                f"{operator.DB}?tls=true&authSource={operator.DB}&replicaSet={REPLICA}"
            )
            try:
                hello = root.admin.command({"hello": 1})
                if hello.get("setName") != REPLICA or not hello.get("isWritablePrimary"):
                    raise AssertionError("expected fresh local replica missing")
                before = operator.provision(root[operator.DB])
                if before["role"] or before["user"]:
                    raise AssertionError("fixture not empty")
                result = operator.provision(root[operator.DB], runtime_pass, apply=True)
                if not all((result["role"], result["user"],
                            result["collections"] == 3, result["indexes_ready"])):
                    raise AssertionError("Mongo provisioning incomplete")
                if result != operator.provision(root[operator.DB], apply=True):
                    raise AssertionError("idempotent reinspection differs")
                runtime = client(runtime_uri, p / "ca.pem")
                try:
                    assert_runtime_boundaries(runtime)
                finally:
                    runtime.close()
                print("DISPOSABLE_MONGO_TLS_RBAC_ALLOWED_DENIED_PASSED")
                env = {**os.environ,
                    "IDENTITY_PRODUCTION_TEST_RUNTIME_PASSWORD": runtime_pass,
                    "IDENTITY_PRODUCTION_TEST_CA_FILE": str(p / "ca.pem"),
                    "IDENTITY_PRODUCTION_MONGO_EXPECT_DRIFT": "0",
                }
                if bounded:
                    capacity_rehearsal(p, cpu, env, runtime_uri)
                    return
                run("go", "test", "-race", "-count=1", "-v",
                    "./production", "-run", "^TestDisposableTLSMongoProductionRoleAndFailClosedDrift$",
                    cwd=ROOT / "services/identity", env=env, output=True)
                # Malicious operator drift: grant a second, broader role.
                # Real Go service must now refuse to start.
                root[operator.DB].command({"grantRolesToUser": operator.USER,
                    "roles": [{"role": "readWrite", "db": operator.DB}]})
                try:
                    operator.snapshot(root[operator.DB])
                except operator.Refused:
                    pass
                else:
                    raise AssertionError("operator failed to reject broadened runtime role")
                env["IDENTITY_PRODUCTION_MONGO_EXPECT_DRIFT"] = "1"
                run("go", "test", "-race", "-count=1", "-v",
                    "./production", "-run", "^TestDisposableTLSMongoProductionRoleAndFailClosedDrift$",
                    cwd=ROOT / "services/identity", env=env, output=True)
                print("DISPOSABLE_MONGO_ROLE_BROADENING_FAIL_CLOSED_PASSED")
            finally:
                root.close()
        finally:
            if started:
                subprocess.run(["docker", "rm", "-f", CONTAINER],
                               capture_output=True, timeout=40, check=False)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Deliberately never emit the driver exception: it might embed
        # synthetic credentials or server addresses.
        print("DISPOSABLE_MONGO_TLS_RBAC_TEST_FAILED (" + type(exc).__name__ + ")",
              file=sys.stderr)
        sys.exit(1)
