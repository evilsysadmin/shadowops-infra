import sys
import unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import tactical_composite_release as receipt
A,B="a"*40,"b"*40
D="sha256:"+"c"*64
W="d"*64
TAG=receipt.composite(A,D,W)

def project(tag=TAG,sha=A):
    return {"canonical_deployment":{"environment":"production","is_skipped":False,
        "latest_stage":{"status":"success"},"deployment_trigger":{"type":"ad_hoc",
        "metadata":{"branch":"main","commit_dirty":False,"commit_hash":sha,"commit_message":tag}}}}

class CompositeTests(unittest.TestCase):
    def test_composite_changes_with_each_input(self):
        self.assertRegex(TAG,r"^shadowops-release-v1:[a-f0-9]{64}$")
        self.assertEqual(TAG,receipt.composite(A,D,W))
        for args in [(B,D,W),(A,"sha256:"+"e"*64,W),(A,D,"f"*64)]:
            self.assertNotEqual(TAG,receipt.composite(*args))
        for args in [("bad",D,W),(A,"bad",W),(A,D,"bad")]:
            with self.assertRaises(ValueError):
                receipt.composite(*args)

    def test_verified_package_is_source_of_tag(self):
        root=Path("/not-used")
        with patch.object(receipt.package,"verify",return_value={"files":{"_worker.js":{"sha256":W}}}) as verify:
            self.assertEqual(receipt.verified_tag(root,A,D),TAG)
            verify.assert_called_once_with(root,A,D)
        with patch.object(receipt.package,"verify",side_effect=ValueError("tamper")):
            with self.assertRaises(ValueError):
                receipt.verified_tag(root,A,D)

    def test_only_canonical_production_metadata_counts(self):
        self.assertEqual(receipt.canonical_tag(project(),A),("marked",TAG))
        for raw in (None,"human commit message",TAG+"\nsecret"):
            self.assertEqual(receipt.canonical_tag(project(raw),A),("unmarked",None))
        self.assertEqual(receipt.canonical_tag(project(sha=B),A),("canonical-mismatch",None))
        foreign=project()
        foreign["canonical_deployment"]["environment"]="preview"
        self.assertEqual(receipt.canonical_tag(foreign,A),("canonical-mismatch",None))
        self.assertEqual(receipt.canonical_tag({"latest_deployment":project()["canonical_deployment"]},A),("missing-canonical",None))

    def test_bounded_observation_distinguishes_match_from_mismatch(self):
        with patch.object(receipt.publisher,"require_private",side_effect=[project(None),project()]):
            self.assertEqual(receipt.observe(None,A,TAG,sleep=lambda _:None),"match")
        with patch.object(receipt.publisher,"require_private",return_value=project(receipt.composite(B,D,W))):
            self.assertEqual(receipt.observe(None,A,TAG,attempts=1),"mismatch")

    def test_current_observation_reports_drift_and_source_advancement(self):
        proof={"source_sha":A,"artifact_digest":D}
        expected=receipt.composite(A,D,receipt.package.digest(receipt.package.EDGE.read_bytes()))
        with patch.object(receipt.admission,"admit",return_value=proof) as admit, \
             patch.object(receipt.admission,"current_sha",return_value=A), \
             patch.object(receipt.publisher,"require_private",return_value=project(expected)):
            self.assertEqual(receipt.observe_current(None,None,None,A),("match",expected))
            admit.assert_called_once_with(None,A,None)
        with patch.object(receipt.admission,"admit",return_value=proof), \
             patch.object(receipt.admission,"current_sha",return_value=A), \
             patch.object(receipt.publisher,"require_private",return_value=project(TAG)):
            self.assertEqual(receipt.observe_current(None,None,None,A),("mismatch",expected))
        with patch.object(receipt.admission,"admit",return_value=proof), \
             patch.object(receipt.admission,"current_sha",return_value=B), \
             patch.object(receipt.publisher,"require_private",return_value=project(expected)):
            self.assertEqual(receipt.observe_current(None,None,None,A),("source-advanced",expected))

    def test_current_observation_has_no_publish_output(self):
        text=(ROOT/".github/workflows/tactical-staging.yml").read_text()
        block=text.split("name: Observe composite drift on current source (advisory only)",1)[1].split("      - id: admit",1)[0]
        self.assertIn("steps.decide.outputs.reason == 'current'",text)
        self.assertLess(text.index("name: Observe composite drift on current source"),text.index("      - id: admit"))
        self.assertIn("continue-on-error: true",block)
        self.assertIn("observe-current",block)
        self.assertNotIn("GITHUB_OUTPUT",block)
        self.assertNotIn("wrangler",block)

    def test_workflow_observation_never_grants_write_authority(self):
        text=(ROOT/".github/workflows/tactical-staging.yml").read_text()
        upload = 'project_pages_publish.py tactical-staging "$RUNNER_TEMP/tactical-pages" "$SOURCE_SHA" "$DIGEST"'
        self.assertIn(upload, text)
        self.assertLess(text.index("unset GH_TOKEN INFRA_GH_TOKEN"), text.index(upload))
        self.assertNotIn("wrangler@", text)
        shared = (ROOT / "scripts/project_pages_publish.py").read_text()
        self.assertIn('tag = composite.composite(', shared)
        self.assertIn('argv.extend(("--commit-message", tag))', shared)
        block=text.split("name: Observe composite canonical metadata (advisory only)",1)[1]
        self.assertIn("continue-on-error: true",block)
        self.assertNotIn("GITHUB_OUTPUT",block)
        self.assertNotIn("wrangler@",block)

if __name__=="__main__":
    unittest.main()
