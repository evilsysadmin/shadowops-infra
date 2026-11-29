from importlib.util import spec_from_file_location, module_from_spec
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location("radar_entry", ROOT/"host/identity-atlas-staging-cyberradar.py")
entry = module_from_spec(spec)
spec.loader.exec_module(entry)
ARGS = ["deploy","ocid1.vault.oc1.fixtureidentifier","staradvs","a"*40,
        "sha256:"+"b"*64,"c"*40,"sha256:"+"d"*64]


class RadarEntrypointTests(unittest.TestCase):
    def test_fixed_helpers_and_exact_release_pair(self):
        load, update = Mock(), Mock(return_value={"source_sha":"c"*40})
        result = entry.execute(ARGS, uid=lambda:0, load=load, update=update)
        self.assertEqual(result,{"source_sha":"c"*40})
        self.assertEqual([c.args for c in load.call_args_list],
                         [(name,entry.SBIN/filename) for name,filename in entry.HELPERS.items()])
        previous,candidate=update.call_args.args
        self.assertEqual(previous["config"],entry.PREDECESSORS["staradvs"])
        self.assertEqual(candidate["config"],entry.RADAR)
        self.assertEqual(candidate["digest"],ARGS[-1])
        self.assertEqual(update.call_args.kwargs["vault"],ARGS[1])

    def test_invalid_requests_and_nonroot_never_load_helpers(self):
        load,update=Mock(),Mock()
        for args,uid in ((ARGS,1000),(ARGS[:-1],0),(["status"],0),
                         ([*ARGS[:2],"/tmp/config",*ARGS[3:]],0),
                         ([*ARGS[:-1],ARGS[4]],0)):
            with self.assertRaises(ValueError):
                entry.execute(args,uid=lambda:uid,load=load,update=update)
        load.assert_not_called()
        update.assert_not_called()

    def test_installer_contract_without_running_it(self):
        installer=ROOT/"host/install-identity-staging.sh"
        subprocess.run(["bash","-n",str(installer)],check=True)
        text=installer.read_text()
        self.assertIn('install -o root -g root -m 0700 "$repo/host/identity-atlas-staging-cyberradar.py" /usr/local/sbin/shadowops-identity-atlas-cyberradar',text)
        for module in ("identity_staging_atlas_cyberradar_config","radar_atlas_activation",
                       "radar_atlas_connectivity","radar_atlas_host_observation","radar_atlas_host_operator",
                       "radar_atlas_private_config","radar_atlas_release_pair","radar_identity_image_admission"):
            self.assertIn("scripts/"+module+".py",text)
            self.assertIn("/usr/local/lib/shadowops/"+module+".py",text)
            self.assertIn(" "+module,text)
        self.assertNotIn("cyberradar",(ROOT/"host/identity-staging.sudoers").read_text().lower())


if __name__ == "__main__":
    unittest.main()
