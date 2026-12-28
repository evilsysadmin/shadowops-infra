from pathlib import Path
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_component_manifest as m
import a1_service_work_plan as work

SRC="host/chronicles-api-deploy.py"
TARGET="/usr/local/sbin/shadowops-chronicles-api"
INSTALL="host/install-chronicles-api.sh"

class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.git("init","-q")
        self.git("config","user.email","fixture@example.invalid")
        self.git("config","user.name","fixture")
        self.write(SRC,"source A")
        self.write(INSTALL,"installer A")
        self.write("scripts/shared_a1_host_guard.py","guard A")
        self.write("docs/example.md","example A")
        self.base=self.commit("before manifest")
        self.data={"schema":1,"environment":"staging","mode":"inventory-only",
                   "owner":{"uid":0,"gid":0},"components":[
          {"id":"shared-host-guard","stage":"inventory-only","services":["identity-staging"],
           "depends_on":[],"files":[{"source":"scripts/shared_a1_host_guard.py",
                  "target":"/usr/local/lib/shadowops/shared_a1_host_guard.py","mode":"0644"}]},
          {"id":"chronicles-api-wrapper","stage":"pilot-observe","services":["chronicles-api"],
           "depends_on":["shared-host-guard"],"files":[{"source":SRC,"target":TARGET,"mode":"0755"}]}],
          "installers":[{"source":INSTALL,"component":"chronicles-api-wrapper","scope":"fixture"}]}
        self.write_manifest()
        self.adopted=self.commit("manifest only")

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args],stderr=subprocess.DEVNULL).decode().strip()

    def write(self,path,text):
        p=self.root/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(text)

    def write_manifest(self,value=None):
        self.write(m.MANIFEST,json.dumps(self.data if value is None else value))

    def commit(self,message):
        self.git("add","-A");self.git("commit","-qm",message)
        return self.git("rev-parse","HEAD")

    def test_adopt_without_fake_change_and_unrelated_doc(self):
        report=m.compare(self.root,self.base,self.adopted)
        self.assertEqual(report["install_required"],[])
        self.assertEqual(report["affected_services"],[])
        self.assertFalse(report["mutation_authorized"])
        self.write("docs/example.md","new doc")
        report=m.compare(self.root,self.adopted,self.commit("docs only"))
        self.assertEqual(report["affected_services"],[])

    def test_wrapper_change_and_dependency_invalidation(self):
        self.write(SRC,"source B")
        wrapper=self.commit("wrapper")
        report=m.compare(self.root,self.adopted,wrapper)
        self.assertEqual(report["install_required"],["chronicles-api-wrapper"])
        self.assertEqual(report["affected_services"],["chronicles-api"])
        self.write("scripts/shared_a1_host_guard.py","guard B")
        report=m.compare(self.root,wrapper,self.commit("guard"))
        self.assertEqual(report["install_required"],["shared-host-guard"])
        self.assertEqual(report["affected_components"],["chronicles-api-wrapper","shared-host-guard"])
        self.assertEqual(report["affected_services"],["chronicles-api","identity-staging"])

    def test_installer_and_manifest_change_require_review(self):
        self.write(INSTALL,"changed authorized installer")
        report=m.compare(self.root,self.adopted,self.commit("installer change"))
        self.assertEqual(report["policy_review"],["installer-inventory"])
        self.assertEqual(report["affected_services"],["chronicles-api"])
        value=copy.deepcopy(self.data)
        value["components"][0]["services"].append("another-service")
        self.write_manifest(value)
        report=m.compare(self.root,self.adopted,self.commit("policy change"))
        self.assertIn("shared-host-guard",report["policy_review"])
        self.assertFalse(report["mutation_authorized"])

    def test_refuse_unreviewed_target_mode_duplicate_and_cycles(self):
        changes=[
            lambda d:d["components"][1]["files"][0].update(target="/etc/passwd"),
            lambda d:d["components"][1]["files"][0].update(target="/etc/shadowops/chronicles-api-production/compose.yaml"),
            lambda d:d["components"][0]["files"][0].update(mode="0777"),
            lambda d:d["components"][0]["files"].append(dict(d["components"][1]["files"][0])),
            lambda d:d["components"][0]["depends_on"].append("chronicles-api-wrapper"),
            lambda d:d["components"][1]["files"][0].update(source="host/../host/chronicles-api-deploy.py"),
            lambda d:d.update(mode="apply"),
            lambda d:d.update(owner={"uid":False,"gid":0}),
        ]
        for change in changes:
            value=copy.deepcopy(self.data);change(value);self.write_manifest(value)
            sha=self.commit("bad manifest")
            with self.assertRaises(m.Blocked):
                m.manifest(self.root,sha)

    def test_inventory_must_include_every_installer(self):
        self.write("host/install-unclassified.sh","unreviewed")
        with self.assertRaisesRegex(m.Blocked,"inventory-incomplete"):
            m.manifest(self.root,self.commit("unclassified installer"))

    def test_no_symlink_or_uncommitted_source(self):
        self.write(SRC,"dirty source")
        report=m.compare(self.root,self.adopted,self.adopted)
        self.assertEqual(report["install_required"],[])
        path=self.root/SRC
        path.unlink();path.symlink_to("/etc/passwd")
        sha=self.commit("invalid symlink")
        with self.assertRaisesRegex(m.Blocked,"ordinary-tracked-file"):
            m.compare(self.root,self.adopted,sha)

    def _service_fixture(self, patterns=None):
        workflow=".github/workflows/chronicles-api-staging.yml"
        self.write(workflow, json.dumps({"on":{"pull_request":{"paths":patterns or [
            workflow, "scripts/candidate.sh", "tests/test_chronicles*"]}}}))
        self.write("scripts/candidate.sh","candidate A")
        return workflow,self.commit("workflow coverage")

    def test_selective_service_noop_requires_complete_exact_evidence(self):
        workflow,base=self._service_fixture()
        self.write("docs/example.md","unrelated docs")
        head=self.commit("unrelated")
        self.assertFalse(work.impact(self.root,base,head,"chronicles-api",workflow))
        self.write("scripts/candidate.sh","candidate B")
        changed=self.commit("candidate")
        self.assertTrue(work.impact(self.root,head,changed,"chronicles-api",workflow))
        self.write("tests/test_chronicles_new.py","test")
        added=self.commit("test")
        self.assertTrue(work.impact(self.root,changed,added,"chronicles-api",workflow))
        (self.root/"tests/test_chronicles_new.py").unlink()
        deleted=self.commit("remove test")
        self.assertTrue(work.impact(self.root,added,deleted,"chronicles-api",workflow))

    def test_selective_service_tracks_installed_dependency_even_outside_workflow_paths(self):
        workflow,base=self._service_fixture()
        self.write("scripts/shared_a1_host_guard.py","guard changed")
        head=self.commit("shared dependency")
        self.assertTrue(work.impact(self.root,base,head,"chronicles-api",workflow))
        self.write(SRC,"source B")
        new=self.commit("wrapper")
        self.assertTrue(work.impact(self.root,head,new,"chronicles-api",workflow))

    def test_selective_service_unknown_inputs_cannot_report_unaffected(self):
        workflow,base=self._service_fixture(["scripts/**"])
        self.write("docs/example.md","doc only")
        head=self.commit("unrelated")
        for before,after,service in [(base,head,"chronicles-api"),
                                     ("0"*40,head,"chronicles-api"),
                                     (head,base,"chronicles-api"),
                                     (base,head,"unknown-service")]:
            with self.assertRaises(m.Blocked):
                work.impact(self.root,before,after,service,workflow)

    def test_fixed_wrapper_verdict_bound_to_current_exact_bytes(self):
        observed={"component":"chronicles-api-wrapper","expected_digest":"sha256:"+hashlib.sha256(b"source A").hexdigest(),"verdict":"OUTDATED"}
        result=m.compare_wrapper(self.root,self.adopted,observed)
        self.assertEqual(result["status"],"outdated")
        self.assertFalse(result["ready"])
        self.assertFalse(result["mutation_authorized"])
        for verdict in ("CURRENT","MISSING","UNSAFE"):
            self.assertEqual(m.compare_wrapper(self.root,self.adopted,dict(observed,verdict=verdict))["ready"],verdict=="CURRENT")
        for bad in (dict(observed,expected_digest="sha256:"+"a"*64),dict(observed,component="identity-staging"),dict(observed,verdict="APPLY")):
            with self.assertRaises(m.Blocked):
                m.compare_wrapper(self.root,self.adopted,bad)

if __name__=="__main__":
    unittest.main()
