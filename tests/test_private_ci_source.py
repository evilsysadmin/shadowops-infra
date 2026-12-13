import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("source_admission", ROOT / "host/private-ci-source-plan.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
SHA = "a" * 40


def fixture(repo):
    base = {"archived": False, "fork": False, "owner": {"login": "evilsysadmin"}, "permissions": {"admin": True}}
    return {
        "user": {"login": "evilsysadmin", "type": "User"},
        "repos/" + module.DESTINATION: {**base, "full_name": module.DESTINATION, "private": True, "visibility": "private"},
        "repos/" + repo: {**base, "full_name": repo, "private": False, "visibility": "public", "default_branch": "main"},
        "repos/" + repo + "/branches/main": {"name": "main", "protected": True, "commit": {"sha": SHA}},
    }


class PrivateCiSourceContract(unittest.TestCase):
    def test_fixed_source_recipes_and_no_dispatch(self):
        for repo, recipe in module.SOURCES.items():
            result = module.plan(repo, SHA, fixture(repo).__getitem__)
            self.assertEqual(result["recipe"], recipe["recipe"])
            self.assertEqual(result["sha"], SHA)
            self.assertFalse(result["dispatch"])
            self.assertFalse(result["required_check_equivalent"])
        for repo, sha in [("evilsysadmin/other", SHA), ("evilsysadmin/chess-studio", "main"), ("evilsysadmin/chess-studio", "$(id)")]:
            with self.assertRaises(ValueError):
                module.plan(repo, sha, lambda _: self.fail("unexpected network lookup"))

    def test_admission_fails_closed_for_wrong_account_or_unprotected_or_changed_source(self):
        repo = "evilsysadmin/chess-studio"
        for endpoint, change in [
            ("user", {"login": "nullforgeops"}),
            ("repos/" + module.DESTINATION, {"private": False}),
            ("repos/" + module.DESTINATION, {"visibility": "public"}),
            ("repos/" + repo, {"fork": True}),
            ("repos/" + repo, {"archived": True}),
            ("repos/" + repo, {"default_branch": "dev"}),
            ("repos/" + repo, {"permissions": {"admin": False}}),
            ("repos/" + repo + "/branches/main", {"protected": False}),
            ("repos/" + repo + "/branches/main", {"commit": {"sha": "b" * 40}}),
        ]:
            with self.subTest(endpoint=endpoint, change=change):
                data = fixture(repo)
                data[endpoint].update(change)
                with self.assertRaises(ValueError):
                    module.plan(repo, SHA, data.__getitem__)

    def test_canary_is_manual_private_and_secret_free(self):
        workflow = (ROOT / "ops/private-ci/templates/canary.yml").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("permissions: {}", workflow)
        self.assertIn("github.event.repository.private == true", workflow)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-ci'", workflow)
        self.assertIn("runs-on: [shadowops-ci-canary]", workflow)
        self.assertIn("docker run --rm --network none --read-only --cap-drop ALL", workflow)
        self.assertNotIn("pull_request", workflow)
        self.assertNotIn("actions/checkout", workflow)
        self.assertNotIn("secrets.", workflow)


if __name__ == "__main__":
    unittest.main()
