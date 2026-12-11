import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_infra_revision as revision
A, B, C = "a"*40, "b"*40, "c"*40

def evidence(files, **changes):
    return {"status":"ahead","ahead_by":1,"behind_by":0,
            "base_commit":{"sha":A},"merge_base_commit":{"sha":A},
            "files":files,**changes}

def doc(path="docs/project-onboarding.md", **changes):
    return {"filename":path,"status":"modified",**changes}

class Reader:
    def __init__(self, heads, changes=None):
        self.heads=iter(heads)
        self.changes=changes
        self.calls=[]
    def __call__(self,path):
        self.calls.append(path)
        if path.endswith("/commits/main"):
            return {"sha":next(self.heads)}
        if path.endswith("/compare/"+A+"..."+B+"?per_page=1"):
            return self.changes
        raise AssertionError(path)

class InfraRevisionTests(unittest.TestCase):
    def test_exact_head_requires_no_compare(self):
        reader=Reader([A])
        self.assertEqual(revision.fence(reader,A),"exact")
        self.assertEqual(len(reader.calls),1)

    def test_docs_only_advancement(self):
        reader=Reader([B,B],evidence([doc()]))
        self.assertEqual(revision.fence(reader,A),"docs-only")

    def test_runtime_changes_and_renames_block(self):
        for row in (doc("scripts/project_onboarding.py"),
                    doc(".github/workflows/tactical-staging.yml"),
                    doc("config/projects/tactical-shadowops.json"),
                    doc("tests/test_tactical.py"),
                    doc("docs/tool.py"),
                    doc(status="renamed",previous_filename="scripts/old.py")):
            with self.subTest(row=row), self.assertRaises(revision.RevisionBlocked):
                revision.fence(Reader([B],evidence([doc(),row])),A)

    def test_incomplete_or_divergent_comparison_blocks(self):
        for comparison in (None,evidence([]),evidence([doc()]*300),
                evidence([doc()],status="diverged",behind_by=1),
                evidence([doc()],merge_base_commit={"sha":C}),
                evidence([doc()],ahead_by=True)):
            with self.subTest(comparison=str(comparison)[:100]), self.assertRaises(revision.RevisionBlocked):
                revision.fence(Reader([B],comparison),A)

    def test_head_advances_during_comparison_blocks(self):
        with self.assertRaisesRegex(revision.RevisionBlocked,"advanced during"):
            revision.fence(Reader([B,C],evidence([doc()])),A)

    def test_both_workflow_fences_remain(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml").read_text()
        self.assertEqual(workflow.count("python3 scripts/tactical_infra_revision.py"),2)
        self.assertLess(workflow.index("python3 scripts/tactical_infra_revision.py"),
                        workflow.index("tactical_pages_provision.py project"))
        self.assertLess(workflow.rindex("python3 scripts/tactical_infra_revision.py"),
                        workflow.index("project_pages_publish.py tactical-staging"))

if __name__=="__main__":
    unittest.main()
