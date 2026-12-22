import unittest
from identity_image_source_admission import admit, Blocked

A, B, C = "a"*40, "b"*40, "c"*40
ROOT1, ROOT2, SERVICES, IDENTITY, GH, WORKFLOWS, WORKFLOW, SCRIPTS, ADMISSION = [
    format(i,"040x") for i in range(1,10)]


class Fake:
    def __init__(self, *, current=B, changed=None, ancestry="ahead", truncated=False):
        self.current = current
        self.changed = changed
        self.ancestry = ancestry
        self.truncated = truncated

    def get(self, path):
        if path == "/git/ref/heads/main":
            return {"ref":"refs/heads/main","object":{"type":"commit","sha":self.current}}
        if path.startswith("/compare/"):
            return {"status":self.ancestry,"behind_by":0,"ahead_by":1,"merge_base_commit":{"sha":A}}
        if path.startswith("/git/commits/"):
            sha=path.rsplit("/",1)[1]
            return {"sha":sha,"tree":{"sha":ROOT1 if sha==A else ROOT2}}
        if not path.startswith("/git/trees/"):
            raise AssertionError(path)
        sha=path.rsplit("/",1)[1]
        def row(name, oid, kind):
            return {"path":name,"sha":oid,"type":kind,
                    "mode":"040000" if kind=="tree" else "100644"}
        # The root differs but the three exact build/admission inputs are
        # identical except for the explicitly changed fixture.
        replacement={k:format(20+i,"040x") for i,k in enumerate(("identity","workflow","admission"))}
        second=sha==ROOT2
        service=SERVICES if not second or self.changed!="identity" else format(11,"040x")
        gh=GH if not second or self.changed!="workflow" else format(12,"040x")
        scripts=SCRIPTS if not second or self.changed!="admission" else format(13,"040x")
        trees={
            ROOT1:[row("services",SERVICES,"tree"),row(".github",GH,"tree"),row("scripts",SCRIPTS,"tree")],
            ROOT2:[row("services",service,"tree"),row(".github",gh,"tree"),row("scripts",scripts,"tree")],
            SERVICES:[row("identity",IDENTITY,"tree")],
            format(11,"040x"):[row("identity",replacement["identity"],"tree")],
            GH:[row("workflows",WORKFLOWS,"tree")],
            format(12,"040x"):[row("workflows",format(14,"040x"),"tree")],
            WORKFLOWS:[row("identity-service.yml",WORKFLOW,"blob")],
            format(14,"040x"):[row("identity-service.yml",replacement["workflow"],"blob")],
            SCRIPTS:[row("identity_image_source_admission.py",ADMISSION,"blob")],
            format(13,"040x"):[row("identity_image_source_admission.py",replacement["admission"],"blob")],
        }
        return {"sha":sha,"truncated":self.truncated,"tree":trees[sha]}


class AdmissionTests(unittest.TestCase):
    def test_exact_main(self):
        self.assertEqual(admit(Fake(current=A).get,A),"exact-main")

    def test_unrelated_main_change_with_identical_inputs(self):
        self.assertEqual(admit(Fake().get,A),"identical-identity-inputs")

    def test_each_security_input_blocks(self):
        for changed in ("identity","workflow","admission"):
            with self.subTest(changed=changed):
                self.assertEqual(admit(Fake(changed=changed).get,A),"superseded-identity-inputs")

    def test_divergence_and_truncation_are_blocked(self):
        for fake in (Fake(ancestry="diverged"),Fake(truncated=True)):
            with self.assertRaises(Blocked):
                admit(fake.get,A)

    def test_main_moving_repeatedly_is_blocked(self):
        fake=Fake()
        def get(path):
            if path=="/git/ref/heads/main":
                fake.current = C if fake.current==B else B
            return fake.get(path)
        with self.assertRaisesRegex(Blocked,"kept moving"):
            admit(get,A)

    def test_invalid_candidate_rejected_before_fetch(self):
        with self.assertRaises(Blocked):
            admit(lambda p: self.fail(p),"main")
