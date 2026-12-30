import datetime as dt
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_budget_publish as p
import a1_registered_budget as b

NOW=dt.datetime(2026,12,29,12,0,tzinfo=dt.timezone.utc)
INFRA="a"*40
LANE="registered-tactical"
TX="b"*64

class BudgetPublisher(unittest.TestCase):
    def setUp(self):
        self.admit=Mock(return_value=(INFRA,LANE,TX))
        self.observe=Mock(return_value={"subscription_plan":"free-tier-no-upgrade",
            "home_region_verified":True,"aggregate_approximate_storage":"under-1GiB",
            "reported_request_meter":"reported-under-25k","iam_scope":"exact-no-broad-runtime-grant",
            "bucket_shape":"empty-exact","bucket":{"present":True,"policy_exact":True,"below_dedicated_cap":True}})
        self.clock=Mock(return_value=NOW)
        self.sdk=Mock()
        self.cfg=patch.object(p.control,"config_from_env",return_value={"region":"eu-frankfurt-1"})
        self.cfg.start();self.addCleanup(self.cfg.stop)
    def receipt(self):return p.provider_receipt({},self.sdk,admit=self.admit,observe=self.observe,clock=self.clock)
    def test_provider_observation_is_truthful_bounded_v2_only(self):
        value=self.receipt()
        self.assertEqual(value["schema"],2)
        self.assertEqual(value["reported_request_bound"],25000)
        self.assertEqual(value["reported_window_end"],"2026-12-29T00:00:00Z")
        self.assertNotIn("complete_usage_verified",value)
        self.assertTrue(value["free_tier_no_upgrade"])
        token=p.encode(value)
        self.assertEqual(b.decode(token)[1],value)
        self.assertEqual(self.admit.call_count,2)
    def test_unknown_paid_partial_or_wrong_scope_never_signable(self):
        for key,bad in (("subscription_plan","paid-or-upgrade"),("reported_request_meter","unverified"),
                        ("aggregate_approximate_storage","under-10GiB"),("home_region_verified",False),
                        ("iam_scope","partial-no-broad-runtime-grant"),("bucket_shape","nonempty-or-size-unverified"),
                        ("bucket",{"present":True,"policy_exact":False,"below_dedicated_cap":True})):
            before=self.observe.return_value[key];self.observe.return_value[key]=bad
            with self.assertRaises(ValueError):self.receipt()
            self.observe.return_value[key]=before
        self.admit.side_effect=[(INFRA,LANE,TX),("c"*40,LANE,TX)]
        with self.assertRaises(ValueError):self.receipt()
    def test_occupied_custody_is_admitted_only_when_exact_and_below_cap(self):
        for shape in ("occupied-one-exact","occupied-multiple-exact"):
            self.observe.return_value["bucket_shape"]=shape
            self.assertEqual(self.receipt()["schema"],2)
        self.observe.return_value["bucket"]["below_dedicated_cap"]=False
        with self.assertRaises(ValueError):self.receipt()

    def test_signer_exact_canonical_data_from_provider_job_only(self):
        row=self.receipt()
        env={"GITHUB_JOB":"sign","BUDGET_PROVIDER_VERIFIED":"true","BUDGET_EVIDENCE_TOKEN":p.encode(row)}
        self.assertEqual(p.signer_receipt(env,admit=self.admit,clock=self.clock),p.component.canonical(row))
        for bad in (dict(env,GITHUB_JOB="observe"),dict(env,BUDGET_PROVIDER_VERIFIED="false"),
                    dict(env,BUDGET_EVIDENCE_TOKEN=p.encode(dict(row,transaction="c"*64)))):
            with self.assertRaises(ValueError):p.signer_receipt(bad,admit=self.admit,clock=self.clock)
        self.clock.return_value=NOW+b.TTL
        with self.assertRaises(ValueError):p.signer_receipt(env,admit=self.admit,clock=self.clock)
    def test_exact_owner_event_request_and_fresh_main(self):
        d=p.dispatch
        user={"id":d.OWNER_ID,"login":d.OWNER,"type":"User"}
        env={"GITHUB_REPOSITORY":d.REPO,"GITHUB_REPOSITORY_ID":str(d.REPO_ID),
            "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch",
            "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]",
            "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","DISPATCH_ISSUE":"123",
            "INFRA_SHA":INFRA,"LANE":LANE,"TRANSACTION":TX}
        issue={"number":123,"state":"open","author_association":"OWNER","user":user}
        created="2026-12-29T11:59:00Z"
        comment={"id":456,"author_association":"OWNER","user":user,"created_at":created,"updated_at":created,
                 "issue_url":f"https://api.github.com/repos/{d.REPO}/issues/123",
                 "body":f"/shadowops staging {p.OPERATION} {INFRA} {LANE} {TX}"}
        def verify(c=comment,m=INFRA,e=env):
            return p.admitted(e,call=Mock(side_effect=[issue,c,{"object":{"sha":m}}]),now=NOW)
        self.assertEqual(verify(),(INFRA,LANE,TX))
        for bad in (dict(comment,body=comment["body"]+" extra"),
                    dict(comment,author_association="CONTRIBUTOR"),
                    dict(comment,updated_at="2026-12-29T11:59:01Z")):
            with self.assertRaises(ValueError):verify(bad)
        with self.assertRaises(ValueError):verify(m="d"*40)
        with self.assertRaises(ValueError):verify(e=dict(env,GITHUB_ACTOR="evilsysadmin"))

    def test_day_one_and_cross_day_refuse(self):
        self.clock.return_value=NOW.replace(day=1)
        with self.assertRaises(ValueError):self.receipt()
        self.clock.side_effect=[NOW,NOW+dt.timedelta(days=1)]
        with self.assertRaises(ValueError):self.receipt()

    def test_environment_enablement_is_checked_inside_staging_before_provider_credentials(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/a1-registered-backup-budget.yml").read_text()
        observe, signer=workflow.split("\n  sign:\n", 1)
        observe=observe.split("\n  observe:\n", 1)[1]
        job_header, steps=observe.split("\n    steps:\n", 1)
        self.assertIn("environment: staging",job_header)
        self.assertNotIn("SHADOWOPS_REGISTERED_FREE_TIER_BUDGET_ENABLED",job_header)
        self.assertIn("BUDGET_ENABLED: ${{ vars.SHADOWOPS_REGISTERED_FREE_TIER_BUDGET_ENABLED }}",steps)
        self.assertIn('if [[ "$BUDGET_ENABLED" != enabled ]]; then',steps)
        self.assertIn("REGISTERED_BACKUP_BUDGET_DISABLED",steps)
        self.assertIn("exit 65",steps)
        self.assertLess(steps.index("exit 65"),steps.index("uses: actions/checkout"))
        self.assertLess(steps.index("exit 65"),steps.index("OCI_PRIVATE_KEY:"))
        self.assertIn("needs.observe.result == 'success'",signer)
        self.assertIn("needs.observe.outputs.verified == 'true'",signer)
        self.assertNotIn("SHADOWOPS_REGISTERED_FREE_TIER_BUDGET_ENABLED",signer)
        self.assertNotIn("OCI_PRIVATE_KEY:",signer)

if __name__=="__main__":unittest.main()
