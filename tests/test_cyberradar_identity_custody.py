import base64
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import identity_staging_bundle as bundle
from identity_staging_atlas_cyberradar_config import candidate_config, RadarConfigBlocked


def key(n):
    return base64.urlsafe_b64encode(bytes([n])*32).decode().rstrip("=")


def fixture():
    b = dict.fromkeys(bundle.KEYS, "synthetic")
    b.update(schema=1, environment="staging",
             mongo_root_password="a"*64, mongo_application_password="b"*64,
             mongo_replica_key="A"*684, signing_seed=key(1), backup_key=key(2)+"=",
             tunnel_token="fixture_"+"a"*64,
             consumers={"chronicles":"soc1_"+key(3),"snooker":"soc1_"+key(4)},
             admin_inventory={"mongo_password":"c"*64,"access_history":True})
    for field in ("ca_certificate_pem","tls_certificate_pem"):
        b[field]="-----BEGIN CERTIFICATE-----"
    for field in ("ca_private_key_pem","tls_private_key_pem"):
        b[field]="-----BEGIN PRIVATE KEY-----"
    b["mongo_certificate_key_pem"]="PRIVATE KEY CERTIFICATE"
    return b


class RadarCustodyTests(unittest.TestCase):
    def test_default_off_and_idempotent_isolated_bundle(self):
        old=fixture()
        before=deepcopy(old)
        bundle.validate(old)
        self.assertNotIn("cyberradar", bundle.service_config(old)["consumers"])
        with patch.object(bundle,"random32",return_value=key(5)) as generate:
            new=bundle.enable_cyberradar(old)
            self.assertEqual(bundle.enable_cyberradar(new),new)
            generate.assert_called_once()
        expected=deepcopy(old)
        expected["consumers"]["cyberradar"]="soc1_"+key(5)
        self.assertEqual(new,expected)
        self.assertEqual(old,before)
        new["admin_inventory"]["access_history"]=False
        self.assertEqual(old,before)

    def test_bundle_rejects_collisions_and_production(self):
        for n in (1,2,3,4):
            with patch.object(bundle,"random32",return_value=key(n)):
                with self.assertRaises(bundle.BundleError):
                    bundle.enable_cyberradar(fixture())
        old=fixture()
        old["environment"]="production"
        with self.assertRaises(bundle.BundleError):
            bundle.enable_cyberradar(old)

    def configs(self):
        old=fixture()
        active=bundle.service_config(old)
        active.update(mongo_uri="mongodb+srv://app:fixture@cluster.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin",
                      admin_inventory_mongo_uri="mongodb+srv://inventory:fixture@cluster.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin",
                      mongo_ca_pem="",mongo_privilege_mode="database-scoped")
        with patch.object(bundle,"random32",return_value=key(5)):
            vault=bundle.service_config(bundle.enable_cyberradar(old))
        return active,vault

    def test_exact_atlas_extension_and_no_mutations(self):
        old,new=self.configs()
        before=deepcopy((old,new))
        result=candidate_config(old,new)
        expected=deepcopy(old)
        expected["consumers"]["cyberradar"]="soc1_"+key(5)
        self.assertEqual(result,expected)
        self.assertEqual((old,new),before)
        result["consumers"]["chronicles"]="changed"
        self.assertEqual((old,new),before)

    def test_atlas_rejects_nonisolated_or_unrelated_changes(self):
        for mutate in (
            lambda a,v:v["consumers"].pop("cyberradar"),
            lambda a,v:v["consumers"].pop("snooker"),
            lambda a,v:v["consumers"].update(snooker="soc1_"+key(6)),
            lambda a,v:v["consumers"].update(cyberradar="soc1_"+key(3)),
            lambda a,v:v["consumers"].update(cyberradar="soc1_"+key(1)),
            lambda a,v:v["consumers"].update(cyberradar="soc1_"+key(5)[:-1]+"R"),
            lambda a,v:v.update(signing_seed=key(8)),
            lambda a,v:v.update(tls_private_key_pem="changed"),
            lambda a,v:a.update(environment="production"),
            lambda a,v:a.update(mongo_privilege_mode="admin"),
            lambda a,v:a.update(admin_inventory_mongo_uri=a["mongo_uri"]),
            lambda a,v:a.update(admin_inventory_mongo_uri=a["admin_inventory_mongo_uri"].replace("cluster.mongodb.net","other.mongodb.net")),
        ):
            old,new=self.configs()
            mutate(old,new)
            before=deepcopy((old,new))
            with self.assertRaises(RadarConfigBlocked):
                candidate_config(old,new)
            self.assertEqual((old,new),before)


if __name__ == "__main__":
    unittest.main()
