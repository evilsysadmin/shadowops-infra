"""Validate actual Compose interpolation; no containers, secrets or external network needed."""
import json
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1] / "observability/chronicles-deploys"


def config(*files, network="shadowops-monitoring_default"):
    env = {**os.environ, "GITHUB_TOKEN": "synthetic-ci-only",
           "FLEET_OBSERVATION_ENABLED": "true", "SHADOWOPS_MONITORING_NETWORK": network}
    args = ["docker", "compose", "--project-name", "fleet-contract"]
    for name in files:
        args += ["-f", name]
    return json.loads(subprocess.check_output(
        args + ["config", "--format", "json"], cwd=ROOT, env=env, text=True, timeout=30))


class FleetMonitoringComposeTests(unittest.TestCase):
    def test_compose_workflow_cancels_only_superseded_prs(self):
        workflow = (ROOT.parents[1] / ".github/workflows/compose-runtime.yml").read_text()
        self.assertIn("group: compose-runtime-${{ github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id }}", workflow)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn("push:\n    branches: [main]", workflow)
        self.assertIn("pull_request:", workflow)
        self.assertNotIn("secrets.", workflow)

    def test_only_prometheus_joins_existing_network(self):
        base = config("compose.yaml")
        merged = config("compose.yaml", "compose.monitoring.yaml")
        self.assertEqual(set(merged["services"]), {"exporter", "prometheus"})
        self.assertEqual(merged["services"]["exporter"], base["services"]["exporter"])
        self.assertEqual(set(merged["services"]["exporter"]["networks"]), {"default"})
        baseline = dict(base["services"]["prometheus"])
        joined = dict(merged["services"]["prometheus"])
        self.assertEqual(set(baseline.pop("networks")), {"default"})
        networks = joined.pop("networks")
        self.assertEqual(set(networks), {"default", "monitoring"})
        self.assertIn("fleet-prometheus", networks["monitoring"]["aliases"])
        self.assertEqual(joined, baseline)
        self.assertEqual(merged["volumes"], base["volumes"])
        self.assertEqual(merged["name"], base["name"])
        ports = joined["ports"]
        self.assertEqual(len(ports), 1)
        self.assertEqual(ports[0]["host_ip"], "127.0.0.1")
        self.assertEqual(str(ports[0]["published"]), "9098")
        self.assertEqual(ports[0]["target"], 9090)
        self.assertNotIn("ports", merged["services"]["exporter"])
        self.assertTrue(merged["networks"]["monitoring"]["external"])
        self.assertEqual(merged["networks"]["monitoring"]["name"], "shadowops-monitoring_default")
        self.assertNotIn("monitoring", base["networks"])

    def test_operator_network_override_is_external(self):
        data = config("compose.yaml", "compose.monitoring.yaml", network="private-lgtm")
        self.assertEqual(data["networks"]["monitoring"]["name"], "private-lgtm")
        self.assertTrue(data["networks"]["monitoring"]["external"])

    def test_direct_overlay_only_joins_isolated_scrape_network(self):
        base = config("compose.yaml", "compose.monitoring.yaml")
        merged = config("compose.yaml", "compose.monitoring.yaml", "compose.fleet-direct.yaml")
        self.assertEqual(merged["services"]["prometheus"], base["services"]["prometheus"])
        baseline = dict(base["services"]["exporter"])
        direct = dict(merged["services"]["exporter"])
        self.assertEqual(set(baseline.pop("networks")), {"default"})
        networks = direct.pop("networks")
        self.assertEqual(set(networks), {"default", "fleet_scrape"})
        self.assertIn("fleet-exporter", networks["fleet_scrape"]["aliases"])
        self.assertEqual(direct, baseline)
        self.assertNotIn("ports", direct)
        self.assertTrue(merged["networks"]["fleet_scrape"]["external"])
        self.assertEqual(merged["networks"]["fleet_scrape"]["name"], "shadowops-fleet-scrape")
        self.assertEqual(merged["volumes"], base["volumes"])
        self.assertEqual(merged["name"], base["name"])

    def test_build_context_allowlists_only_runtime_files(self):
        rules = [line for line in (ROOT / ".dockerignore").read_text().splitlines()
                 if line and not line.startswith("#")]
        self.assertEqual(rules, ["*", "!Dockerfile", "!exporter.py", "!fleet_observation.py"])


if __name__ == "__main__":
    unittest.main()
