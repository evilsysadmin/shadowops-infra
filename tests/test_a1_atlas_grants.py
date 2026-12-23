"""Synthetic tests; no MongoDB, network or real credentials."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_grants as grants


def fixture():
    uri = "mongodb+srv://{}:synthetic@fixture.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin"
    return dict(environment="staging", mongo_privilege_mode="database-scoped",
                mongo_ca_pem="", mongo_uri=uri.format("runtime"),
                admin_inventory_mongo_uri=uri.format("inventory"),
                consumers={"chronicles": "soc1_" + "A" * 43})


def reply(user):
    return {"authInfo": {
        "authenticatedUsers": [{"user": user, "db": "admin"}],
        "authenticatedUserRoles": [{"role": "readWrite", "db": grants.DATABASE}],
        "authenticatedUserPrivileges": [
            {"resource": {"db": grants.DATABASE, "collection": ""}, "actions": ["find", "insert"]}],
    }}


class GrantsTests(unittest.TestCase):
    def setUp(self):
        self.config = fixture()
        self.row = {"binding": "atlas-bridgesquad-checkpoint"}
        self.queries = []
        self.registered = frozenset({"chronicles"})

    def inspect(self, uri):
        _, user = grants._connection(uri)
        self.queries.append(user)
        return reply(user)

    def test_both_effective_grants_and_no_secret_output(self):
        result = grants.audit(lambda: self.row, lambda _: deepcopy(self.config),
                              self.registered, self.inspect)
        self.assertEqual(self.queries, ["runtime", "inventory"])
        self.assertTrue(result["host_config_runtime_grants_verified"])
        self.assertTrue(result["host_config_inventory_grants_verified"])
        for key in ("atlas_permissions_verified", "mounted_file_contents_verified",
                    "collection_least_privilege_verified", "apply_admitted"):
            self.assertFalse(result[key])
        for private in ("synthetic", "fixture.mongodb.net", "soc1_"):
            self.assertNotIn(private, json.dumps(result))

    def test_scope_and_extra_roles(self):
        for resource in ({"db": "admin"}, {"db": ""}, {"cluster": True},
                         {"db": grants.DATABASE, "anyResource": True},
                         {"db": "shadowops_identity_production"}):
            with self.subTest(resource=resource):
                record = reply("runtime")
                record["authInfo"]["authenticatedUserPrivileges"].append(
                    {"resource": resource, "actions": ["find"]})
                with self.assertRaises(grants.AuditBlocked):
                    grants.validate_status(record, "runtime")
        record = reply("runtime")
        record["authInfo"]["authenticatedUserRoles"].append({"role": "root", "db": "admin"})
        with self.assertRaises(grants.AuditBlocked):
            grants.validate_status(record, "runtime")

    def test_wrong_user_and_missing_grants(self):
        with self.assertRaises(grants.AuditBlocked):
            grants.validate_status(reply("other"), "runtime")
        record = reply("runtime")
        record["authInfo"]["authenticatedUserPrivileges"] = []
        with self.assertRaises(grants.AuditBlocked):
            grants.validate_status(record, "runtime")

    def test_missing_driver_is_distinct_and_other_errors_redacted(self):
        from unittest.mock import patch
        with patch.dict(sys.modules, {"pymongo": None}):
            with self.assertRaisesRegex(grants.AuditBlocked, "^driver-dependencies-missing$"):
                grants.query(self.config["mongo_uri"])
            with self.assertRaisesRegex(grants.AuditBlocked, "^driver-dependencies-missing$"):
                grants.audit(lambda: self.row, lambda _: self.config, self.registered)
        def fail(uri):
            raise grants.AuditBlocked(uri)
        with self.assertRaisesRegex(grants.AuditBlocked, "^effective-grants-query-failed$"):
            grants.audit(lambda: self.row, lambda _: self.config, self.registered, fail)

    def test_query_error_redacted(self):
        def fail(uri):
            raise RuntimeError(uri)
        with self.assertRaisesRegex(grants.AuditBlocked, "^effective-grants-query-failed$"):
            grants.audit(lambda: self.row, lambda _: self.config, self.registered, fail)

    def test_local_binding_no_queries(self):
        self.row["binding"] = "local-policy-path"
        with self.assertRaises(grants.AuditBlocked):
            grants.audit(lambda: self.row, lambda _: self.config, self.registered, self.inspect)
        self.assertEqual(self.queries, [])

    def test_race_blocks(self):
        def inspect(uri):
            result = self.inspect(uri)
            self.config["extra"] = True
            return result
        with self.assertRaisesRegex(grants.AuditBlocked, "changed-during-audit"):
            grants.audit(lambda: self.row, lambda _: deepcopy(self.config),
                         self.registered, inspect)


if __name__ == "__main__":
    unittest.main()
