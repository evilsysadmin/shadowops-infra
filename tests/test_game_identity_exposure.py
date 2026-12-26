import importlib.util
import pathlib
import sys
import unittest

MODULE = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "game_identity_exposure.py"
spec = importlib.util.spec_from_file_location("game_identity_exposure", MODULE)
e = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = e
spec.loader.exec_module(e)


class Coverage(unittest.TestCase):
    def test_workflow_sparse_inputs_and_pr_only_cancellation(self):
        flow = (MODULE.parents[1] / ".github/workflows/game-identity-exposure.yml").read_text()
        contracts, live = flow.split("\n  live:\n", 1)

        def sparse_paths(block):
            return block.split("          sparse-checkout: |\n", 1)[1].split(
                "          sparse-checkout-cone-mode: false", 1)[0].split()

        self.assertEqual(sparse_paths(contracts), [
            "/.github/workflows/game-identity-exposure.yml",
            "/scripts/game_identity_exposure.py",
            "/tests/test_game_identity_exposure.py",
        ])
        self.assertEqual(sparse_paths(live), ["/scripts/game_identity_exposure.py"])
        self.assertIn("group: game-identity-exposure-${{ github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id }}", flow)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", flow)
        self.assertIn("cron: '41 5 * * *'", flow)
        self.assertIn("github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'", live)
        self.assertIn("github.ref == 'refs/heads/main'", live)
        self.assertIn("github.repository == 'evilsysadmin/shadowops-infra'", live)
        self.assertIn("persist-credentials: false", contracts)
        self.assertIn("persist-credentials: false", live)
        self.assertNotIn("secrets.", flow)

    def test_all_game_repositories_have_unique_coverage(self):
        expected = {
            "chess-studio", "chronicles-of-matthias", "star-adventures",
            "tactics-of-matthias", "football-of-matthias", "pawn-action",
            "snooker-of-matthias", "matthias-bridge-squad",
            "tactical-shadowops", "ShadowOps-black-protocol",
        }
        self.assertEqual({g.slug for g in e.GAMES} | set(e.UNPUBLISHED), expected)
        self.assertFalse({g.slug for g in e.GAMES} & set(e.UNPUBLISHED))
        self.assertEqual(len({(g.slug, g.environment) for g in e.GAMES}), len(e.GAMES))
        self.assertEqual(len({g.hostname for g in e.GAMES}), len(e.GAMES))
        for game, surface, host in e.endpoints():
            self.assertTrue(host.endswith(".shadowops.dpdns.org")
                            if surface == "canonical" else host.endswith(".pages.dev"))
            self.assertNotIn("/", host)
            self.assertNotIn(":", host)
            self.assertIn(game.environment, ("staging", "production"))

    def test_new_staging_targets_and_holding_are_probed(self):
        targets = {(g.slug, g.environment): (g.hostname, g.pages_project) for g in e.GAMES}
        self.assertEqual(targets[("tactical-shadowops", "staging")],
                         ("staging.tactical.shadowops.dpdns.org", "tactical-staging"))
        self.assertEqual(targets[("matthias-bridge-squad", "staging")],
                         ("staging.bridgesquad.shadowops.dpdns.org", "bridgesquad-staging"))
        self.assertEqual(targets[("ShadowOps-black-protocol", "staging")],
                         ("staging.blackprotocol.shadowops.dpdns.org", "blackprotocol-staging"))
        self.assertIn("tactics-of-matthias", e.UNPUBLISHED)
        self.assertIn(("tactics-of-matthias", "staging", "canonical", "staging.tactics.shadowops.dpdns.org", "/", "GET"), list(e.probes()))
        self.assertIn(("universe-portal", "staging", "canonical", "staging.shadowops.dpdns.org", "/", "GET"), list(e.probes()))

    def test_generic_audit_never_guesses_pages_hostname_from_project(self):
        for game, surface, host in e.endpoints():
            self.assertEqual(surface, "canonical")
            self.assertEqual(host, game.hostname)
        self.assertFalse(any(host.endswith(".pages.dev") for _, _, _, host, _, _ in e.probes()))

    def test_anonymous_200_including_pages_dev_is_never_accepted(self):
        for surface in ("canonical", "pages-dev-main"):
            self.assertEqual(e.classify(200, surface), "anonymous_content_review")
            self.assertEqual(e.classify(206, surface), "anonymous_content_review")
            o = e.Observation("game", "staging", surface, "host", "/", "GET",
                              200, e.classify(200, surface))
            self.assertEqual(e.outcome([o]), ("REVIEW_ANONYMOUS_200", 1))

    def test_denials_are_not_live_identity_acceptance(self):
        self.assertEqual(e.classify(401, "canonical"), "guest_denied")
        self.assertEqual(e.classify(404, "pages-dev-main"), "alias_denied")
        self.assertEqual(e.classify(503, "canonical"), "fail_closed_unavailable")
        o = e.Observation("game", "staging", "canonical", "host", "/", "GET",
                          503, "fail_closed_unavailable")
        self.assertEqual(e.outcome([o]), ("NOT_FULLY_VERIFIED", 2))
        self.assertEqual(e.classify(302, "canonical"), "redirect_unverified")
        self.assertEqual(e.classify(0, "canonical"), "network_unverified")

    def test_audit_checks_get_and_head_without_user_credentials(self):
        calls = []
        def fake(url, method):
            calls.append((url, method))
            return 401 if ".shadowops.dpdns.org" in url else 404
        observations = e.audit(fake)
        self.assertEqual(len(observations),
                         len(list(e.probes())))
        self.assertEqual({method for _, method in calls}, {"GET", "HEAD", "POST"})
        self.assertEqual([url for url, method in calls if method=="POST"], [e.IDENTITY_LIST])
        self.assertEqual(e.outcome(observations), ("GUEST_DENIAL_OBSERVED", 0))
        self.assertTrue(all(url.startswith("https://") and "?" not in url
                            for url, _ in calls))

    def test_api_coverage_separate_and_never_treats_public_shell_as_safe(self):
        observations=e.audit(lambda url,method: 200 if url=="https://staging.chess-studio.shadowops.dpdns.org/" else 401)
        self.assertEqual(e.outcome(observations),("REVIEW_ANONYMOUS_200",1))
        self.assertEqual(e.outcome([o for o in observations if o.surface=="private-api"]),("GUEST_DENIAL_OBSERVED",0))
        observations=e.audit(lambda url,method: 200 if url==e.IDENTITY_LIST else 401)
        self.assertEqual(e.outcome([o for o in observations if o.surface=="private-api"]),("REVIEW_ANONYMOUS_200",1))
        self.assertEqual(e.outcome(observations),("REVIEW_ANONYMOUS_200",1))
        self.assertRaises(ValueError,e.fetch_status,"https://example.invalid/","POST")

    def test_unauthenticated_list_probe_does_not_read_response_body(self):
        from unittest.mock import Mock,patch
        opener=Mock();reply=Mock();reply.__enter__=Mock(return_value=reply);reply.__exit__=Mock(return_value=False)
        reply.status=200;opener.open.return_value=reply
        with patch.object(e.urllib.request,"build_opener",return_value=opener):
            self.assertEqual(e.fetch_status(e.IDENTITY_LIST,"POST"),200)
        reply.read.assert_not_called()
        req=opener.open.call_args.args[0]
        self.assertEqual(req.data,b'{"after":"","limit":1}')
        self.assertNotIn("Authorization",req.headers)
        self.assertNotIn("Cookie",req.headers)

    def test_unreachable_cannot_be_claimed_protected(self):
        observations = e.audit(lambda _url, _method: 0)
        self.assertEqual(e.outcome(observations), ("NOT_FULLY_VERIFIED", 2))


if __name__ == "__main__":
    unittest.main()
