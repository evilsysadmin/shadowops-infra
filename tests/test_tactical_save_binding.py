import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tactical_staging_publish as publisher

SECRET = {"type": "secret_text"}


def project(production, preview=None):
    return {"deployment_configs": {"production": {"env_vars": production},
                                   "preview": {"env_vars": preview or {}}}}


class SaveBinding(unittest.TestCase):
    def test_save_secret_is_optional_and_nothing_else_is_tolerated(self):
        for good in ({publisher.KEY: SECRET},
                     {publisher.KEY: SECRET, publisher.SAVE_KEY: SECRET}):
            publisher.require_existing_binding(project(good))
        for bad in ({}, {publisher.SAVE_KEY: SECRET},
                    {publisher.KEY: SECRET, "OTHER": SECRET},
                    {publisher.KEY: SECRET, publisher.SAVE_KEY: {"type": "plain_text"}},
                    {publisher.KEY: SECRET, publisher.SAVE_KEY: None}):
            with self.assertRaises(publisher.ReadinessBlocked):
                publisher.require_existing_binding(project(bad))

    def test_preview_never_holds_the_save_secret(self):
        with self.assertRaises(publisher.ReadinessBlocked):
            publisher.require_existing_binding(
                project({publisher.KEY: SECRET}, {publisher.SAVE_KEY: SECRET}))


if __name__ == "__main__":
    unittest.main()
