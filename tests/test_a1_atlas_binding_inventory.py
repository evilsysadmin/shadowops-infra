"""Synthetic tests: no Docker daemon, credentials or cloud access."""
import importlib.util
import pathlib
import unittest
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location(
    "a1_atlas_binding_inventory",
    pathlib.Path(__file__).resolve().parents[1] / "scripts/a1_atlas_binding_inventory.py",
)
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


def sample():
    return dict(project=inventory.PROJECT, service="identity", running=True,
                image="ghcr.io/evilsysadmin/shadowops-identity@sha256:" + "a" * 64,
                revision="b" * 40,
                mounts=[dict(Destination=inventory.TARGET, Type="bind", RW=False,
                             Source=inventory.ROOT + "atlas-bridgesquad-service.json")])


class BindingInventoryTests(unittest.TestCase):
    def test_all_known_bindings_are_observations_only(self):
        for path, label in inventory.KNOWN.items():
            with self.subTest(path=path):
                row = sample()
                row["mounts"][0]["Source"] = path
                observed = inventory.classify(row)
                self.assertEqual(observed["binding"], label)
                self.assertTrue(observed["mount_verified"])
                for key in ("database_binding_verified", "atlas_permissions_verified",
                            "consumer_readiness_verified", "canonical_migration_verified"):
                    self.assertIs(observed[key], False)

    def test_unknown_path_is_not_echoed(self):
        row = sample()
        row["mounts"][0]["Source"] = "/private/DO-NOT-PRINT"
        with self.assertRaisesRegex(inventory.InventoryBlocked, "^unknown-config-path$"):
            inventory.classify(row)

    def test_mutable_image_wrong_owner_or_stopped_blocked(self):
        for key, value in (("image", "latest"), ("project", "production"),
                           ("running", False), ("revision", None)):
            row = sample()
            row[key] = value
            with self.assertRaises(inventory.InventoryBlocked):
                inventory.classify(row)

    def test_unsafe_mounts_blocked(self):
        for change in ({"RW": True}, {"Type": "volume"}, {"Destination": "/other"}):
            row = sample()
            row["mounts"][0].update(change)
            with self.assertRaises(inventory.InventoryBlocked):
                inventory.classify(row)
        row = sample()
        row["mounts"] *= 2
        with self.assertRaises(inventory.InventoryBlocked):
            inventory.classify(row)

    def test_duplicate_or_absent_container_stops_before_inspect(self):
        for output in ("", "a" * 64 + "\n" + "b" * 64 + "\n"):
            calls = []
            def runner(args, **kwargs):
                calls.append(args)
                return SimpleNamespace(returncode=0, stdout=output)
            with self.assertRaises(inventory.InventoryBlocked):
                inventory.census(runner)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][:2], ["docker", "ps"])

    def test_inspection_is_scoped_and_never_requests_env(self):
        import json
        cid = "a" * 64
        row = dict(sample(), id=cid)
        calls = []
        def runner(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout=cid + "\n" if len(calls) == 1
                                   else json.dumps(row))
        self.assertEqual(inventory.census(runner)["binding"], "atlas-bridgesquad-checkpoint")
        self.assertEqual(calls[1][:2], ["docker", "inspect"])
        self.assertNotIn(".Config.Env", calls[1][-2])
        self.assertEqual(calls[1][-1], cid)


if __name__ == "__main__":
    unittest.main()
