"""Read-only host checks with synthetic Docker inventory/host capacity."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import project_registered_backend as backend
import project_registered_backend_host_plan as host
from project_registered_backend_snapshot import SnapshotBlocked

PROJECT = "tactics-of-matthias"
SPEC = backend.target(PROJECT)


def docker_fake(rows=(), bindings=(), networks=()):
    def run(args, **kwargs):
        if args[1] == "ps":
            data = "\n".join(json.dumps(row) for row in rows)
        elif args[1] == "inspect":
            data = "\n".join(json.dumps(row) for row in bindings)
        elif args[1:3] == ["network", "ls"]:
            data = "\n".join(networks)
        else:
            raise AssertionError(args)
        return subprocess.CompletedProcess(args, 0, data, "")
    return run


class HostPlanTests(unittest.TestCase):
    def plan(self, **overrides):
        kwargs = dict(inventory=Mock(), memory=lambda: 2048, disk=lambda: 4096,
                      architecture=lambda: "aarch64", port=lambda p: p == 18083, exists=lambda p: False)
        kwargs.update(overrides)
        return host.plan_first(PROJECT, ROOT, **kwargs)

    def test_capacity_is_observation_not_authorization(self):
        plan = self.plan()
        self.assertEqual(plan["requested_mib"], 320)
        self.assertEqual(plan["loopback_port"], 18083)
        self.assertEqual(plan["writes"], 0)
        self.assertFalse(plan["deployment_authorized"])

    def test_first_host_fails_closed(self):
        for overrides, reason in [
            (dict(memory=lambda: 1343), "host-memory-insufficient"),
            (dict(disk=lambda: 2047), "host-disk-insufficient"),
            (dict(architecture=lambda: "x86_64"), "unexpected-host-architecture"),
            (dict(port=lambda _: False), "backend-port-reserved"),
            (dict(exists=lambda _: True), "existing-backend-requires-update-admission"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(SnapshotBlocked, reason):
                self.plan(**overrides)

    def test_existing_or_stopped_container_cannot_be_overwritten(self):
        foreign = dict(ID="a"*12, Labels="com.docker.compose.project=foreign,com.docker.compose.service=api",
                       Names="foreign-api", Ports="")
        reserved = {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18083"}]}
        with self.assertRaisesRegex(SnapshotBlocked, "backend-port-reserved"):
            host.census(SPEC, docker_fake([foreign], [reserved]))
        same = {**foreign, "Labels": "com.docker.compose.project=shadowops-tactics-staging,com.docker.compose.service=api"}
        with self.assertRaisesRegex(SnapshotBlocked, "existing-backend-requires-update-admission"):
            host.census(SPEC, docker_fake([same], [None]))
        with self.assertRaisesRegex(SnapshotBlocked, "backend-network-already-exists"):
            host.census(SPEC, docker_fake(networks=["shadowops-tactics-staging"]))
        # An unrelated stopped service is allowed, but never touched.
        host.census(SPEC, docker_fake([foreign], [None]))

    def test_existing_chronicles_guard_is_retained(self):
        from shared_a1_host_guard import SharedHostError
        legacy = dict(ID="a"*12, Labels="com.docker.compose.project=shadowops-chronicles,com.docker.compose.service=api",
                      Names="legacy-api", Ports="")
        with self.assertRaises(SharedHostError):
            host.census(SPEC, docker_fake([legacy], [None]))


if __name__ == "__main__":
    unittest.main()
