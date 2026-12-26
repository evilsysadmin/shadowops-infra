"""Invitation transition uses the real shared rollback engine with fake host."""
from copy import deepcopy
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from identity_staging_invite_activation import InviteReleasePolicy, FIELD, initial_invitation_transition
from project_registered_identity_transition import ReleasePolicy, INVITE_CONFIG
from identity_staging_atlas_activation import ActivationBlocked
from test_radar_atlas_activation import Fixture
from test_cyberradar_identity_custody import key
from identity_staging_atlas_transition import AtlasTransitionBlocked

ROOT=Path(__file__).resolve().parents[1]


class InvitationActivationTests(unittest.TestCase):
    def fixture(self, directory):
        f=Fixture(directory)
        policy=InviteReleasePolicy(root=ROOT)
        for app,n in (("universe-portal",7),("blackprotocol",8)):
            f.active["consumers"][app]="soc1_"+key(n)
            f.vault["consumers"][app]="soc1_"+key(n)
        f.active["registered_origins"]=policy.consumer._runtime_origins(f.active["consumers"])
        f.vault[FIELD]="e"*64
        f.previous={**f.previous,"config":ReleasePolicy("shadowops-black-protocol",root=ROOT).candidate_config}
        f.current=f.previous
        f.configs={f.previous["config"]:deepcopy(f.active)}
        f.candidate=initial_invitation_transition(f.previous,f.previous["source_sha"],f.previous["digest"],policy=policy)
        f.journal=policy.checkpoint(directory,expected_uid=os.getuid())
        return f,policy

    def run_transition(self,f,policy):
        with patch.object(policy,"validate_compose"):
            return policy.activate(f.previous,f.candidate,active=f.active,vault_service=f.vault,journal=f.journal,
                restore_ready=lambda:f.restore,custody_ready=lambda:f.vault_stable,image_admitted=lambda _:f.admitted,
                observe=lambda:f.current,public_sha=lambda:f.current["source_sha"],
                load_config=lambda p:deepcopy(f.configs[p]),stage_config=f.stage,compose_config=lambda _: {},
                preflight=f.probe,callbacks_ready=f.ready,activate=f.activate)

    def test_same_image_only_one_new_field_and_unchanged_callbacks(self):
        with tempfile.TemporaryDirectory() as directory:
            f,policy=self.fixture(directory)
            result=self.run_transition(f,policy)
            self.assertEqual(f.candidate, {**f.previous, "config":INVITE_CONFIG})
            self.assertEqual(f.configs[INVITE_CONFIG],{**f.active,FIELD:"e"*64})
            self.assertEqual(f.changes,[f.candidate])
            self.assertEqual(f.callbacks[0],f.callbacks[-1])
            self.assertEqual(result["consumer_count"],len(f.active["consumers"]))
            self.assertNotIn("e"*64,str(result))
            self.assertFalse(f.journal.path.exists())
            # Every subsequent registered project recognizes the invitation mount.
            self.assertTrue(ReleasePolicy("shadowops-black-protocol",root=ROOT).registered_config(INVITE_CONFIG))

    def test_bad_config_drift_or_rotation_blocks_without_activation(self):
        for mutate in (lambda f:f.vault.pop(FIELD),lambda f:f.vault.update({FIELD:"bad"}),
                       lambda f:f.vault.update(signing_seed="changed"),
                       lambda f:f.active.update({FIELD:"b"*64}),
                       lambda f:f.vault["consumers"].update(blackprotocol="soc1_"+key(9))):
            with tempfile.TemporaryDirectory() as directory:
                f,policy=self.fixture(directory)
                mutate(f)
                with self.assertRaises((ValueError,ActivationBlocked)):
                    self.run_transition(f,policy)
                self.assertEqual(f.changes,[])

    def test_failed_candidate_rolls_back_to_same_image_closed_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            f,policy=self.fixture(directory)
            f.bad_candidate=True
            with self.assertRaises(AtlasTransitionBlocked):
                self.run_transition(f,policy)
            self.assertEqual(f.changes,[f.candidate,f.previous])
            self.assertNotIn(FIELD,f.configs[f.previous["config"]])
            self.assertFalse(f.journal.path.exists())

    def test_explicit_root_command_refuses_wrong_scope_and_validates_image_pair(self):
        loader=SourceFileLoader("invite_root",str(ROOT/"host/identity-atlas-staging-cyberradar.py"))
        spec=spec_from_loader(loader.name,loader); host=module_from_spec(spec);loader.exec_module(host)
        vault="ocid1.vault.oc1.eu-frankfurt-1.aaaaaaaaaaaaaaaa"
        argv=["activate-registration-invite",vault,"a"*40,"sha256:"+"b"*64]
        seen=[]
        host.execute_registration_invite_activation(argv,uid=lambda:0,load=lambda *a:object(),
            operate=lambda *args,**kw:seen.append((args,kw)))
        self.assertEqual(seen[0][0],tuple(argv[2:]))
        self.assertEqual(seen[0][1]["vault"],vault)
        for invalid,uid in ((argv,1000),(argv[:-1],0),([argv[0],"wrong",*argv[2:]],0),
                            ([argv[0],vault,"invalid",argv[3]],0)):
            with self.assertRaises(ValueError):
                host.execute_registration_invite_activation(invalid,uid=lambda:uid,
                    load=lambda *a:self.fail("must not load helper"))
