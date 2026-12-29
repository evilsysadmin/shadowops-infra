import importlib.util
import pathlib
import unittest
path=pathlib.Path(__file__).resolve().parents[1]/"scripts"/"portal_main_admission.py"
spec=importlib.util.spec_from_file_location("portal_main_admission",path)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A="a"*40
B="b"*40
def compare(*paths):
    return {"status":"ahead","total_commits":2,"files":[{"filename":p} for p in paths]}
class Tests(unittest.TestCase):
    def test_exact_is_allowed(self):self.assertEqual(m.check(A,A),"same-sha")
    def test_unrelated_chronicles_is_allowed(self):
        self.assertEqual(m.check(A,B,compare("scripts/chronicles_watch.py",".github/workflows/chronicles-staging-watch.yml")),"unrelated-infra-only")
    def test_relevant_portal_change_is_blocked(self):
        for name in ("portal/src/world.js","scripts/portal_pages.py","scripts/portal_root_release.py",
                     "tests/test_portal_pages.py",".github/workflows/portal-pages-staging.yml",
                     ".github/workflows/portal-root-release.yml",".github/workflows/shadowops-portal-ci.yml"):
            with self.assertRaisesRegex(ValueError,"superseded"):m.check(A,B,compare(name))
    def test_exact_game_probe_paths_are_unrelated_but_mixed_changes_block(self):
        for name in m.SYNTHETIC_GAME_ONLY:
            with self.subTest(name=name):
                self.assertEqual(m.check(A,B,compare(name)),"unrelated-infra-only")
                with self.assertRaisesRegex(ValueError,"superseded"):
                    m.check(A,B,compare(name,"portal/src/world.js"))
                info=compare(name)
                info["files"][0]["previous_filename"]="portal/src/world.js"
                with self.assertRaisesRegex(ValueError,"superseded"):
                    m.check(A,B,info)
                self.assertRaises(ValueError,m.check,A,B,compare(name+".new"))
    def test_game_probe_paths_match_exact_push_filters_and_offline_ci(self):
        root=path.parent.parent
        flow=(root/".github/workflows/shadowops-portal-ci.yml").read_text()
        _,push=flow.split("  push:\n",1)
        excluded={line.strip()[4:-1] for line in push.splitlines() if line.strip().startswith("- '!portal/")}
        self.assertEqual(excluded,m.SYNTHETIC_GAME_ONLY)
        offline=(root/".github/workflows/portal-synthetic-contracts.yml").read_text()
        for name in m.SYNTHETIC_GAME_ONLY:
            self.assertEqual(offline.count("- '"+name+"'"),2)
            self.assertIn(name,offline.split("run: |",1)[1])
        self.assertNotIn("secrets.",offline)
        self.assertNotIn("workflow_run:",offline)
    def test_identity_change_supersedes_protected_candidate(self):
        for name in ("edge/portal-identity-gate.mjs",
                     "edge/protected-web-identity-gate.template.mjs",
                     "scripts/project_identity_worker.py",
                     "scripts/project_onboarding.py",
                     "config/identity/platform-contract.json",
                     "scripts/project_registered_identity.py",
                     "services/identity/issuance/applications.go"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError,"superseded"):
                    m.check(A,B,compare(name))
                info=compare("docs/renamed.md")
                info["files"][0]["previous_filename"]=name
                with self.assertRaisesRegex(ValueError,"superseded"):
                    m.check(A,B,info)
    def test_renaming_protected_source_blocks(self):
        info=compare("docs/rename.md")
        info["files"][0]["previous_filename"]="portal/src/world.js"
        with self.assertRaises(ValueError):m.check(A,B,info)
    def test_missing_or_ambiguous_comparison_blocks(self):
        for diff in (None,{"status":"diverged","total_commits":2,"files":[]},
                     {"status":"ahead","total_commits":101,"files":[]},
                     {"status":"ahead","total_commits":1,"files":[{"filename":"docs/x"}]*300}):
            with self.assertRaises(ValueError):m.check(A,B,diff)
if __name__=="__main__":unittest.main()
