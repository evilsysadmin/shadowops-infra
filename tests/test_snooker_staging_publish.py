import sys
import unittest
from unittest.mock import patch
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import snooker_staging_publish as pub
import snooker_pages_readiness as readiness
from snooker_pages_provision import ProvisionError

ACCOUNT = "a"*32
P = f"/accounts/{ACCOUNT}/pages/projects/{readiness.PROJECT}"
ZONE = "/zones?" + urlencode({"name": readiness.ZONE, "account.id": ACCOUNT})
DNS = "/zones/z-one/dns_records?" + urlencode({"name": readiness.HOST, "per_page": 100})
DOM = P + "/domains/" + readiness.HOST
PROOF = "soc1_" + "Q"*43

class Fake:
    account = ACCOUNT
    def __init__(self, *, private=True, unknown_binding=False):
        flags = ["global_fetch_strictly_public"]
        self.project = {
            "name": readiness.PROJECT, "production_branch": "main",
            "subdomain": "snooker-staging.pages.dev", "source": None, "domains": [],
            "latest_deployment": {"url": "https://release.snooker-staging.pages.dev"},
            "canonical_deployment": {"url": "https://snooker-staging.pages.dev"},
            "deployment_configs": {
                "production": {"fail_open": not private, "compatibility_flags": flags,
                               "env_vars": {"UNKNOWN": {"type": "plain_text"}} if unknown_binding else {}},
                "preview": {"fail_open": False, "compatibility_flags": flags,
                            "env_vars": {}},
            },
        }
        self.domain = None
        self.dns = []
        self.writes = []

    def get(self, path):
        if path == ZONE: return [{"name": readiness.ZONE, "id": "z-one"}]
        if path == P: return self.project
        if path == DOM: return self.domain
        if path == DNS: return list(self.dns)
        raise AssertionError(path)

    def write(self, method, path, value):
        self.writes.append((method, path))
        if method == "PATCH":
            production = value["deployment_configs"]["production"]
            if set(production) != {"env_vars"}:
                raise AssertionError("Secret binding must PATCH only its single env var")
            if set(production["env_vars"]) != {pub.KEY}:
                raise AssertionError("Only the dedicated Snooker credential may be bound")
            self.project["deployment_configs"]["production"]["env_vars"] = production["env_vars"]
            return self.project
        if path == P + "/domains":
            self.domain = {"name": readiness.HOST, "status": "active"}
            self.project["domains"] = [readiness.HOST, "snooker-staging.pages.dev"]
            return self.domain
        if path == "/zones/z-one/dns_records":
            self.dns.append({"name": readiness.HOST, "type": "CNAME", "proxied": True,
                             "content": "snooker-staging.pages.dev"})
            return self.dns[0]
        raise AssertionError(path)

class PublishTests(unittest.TestCase):
    def test_real_binding_client_only_allows_the_dedicated_production_secret(self):
        client = pub.BindingClient({'CLOUDFLARE_ACCOUNT_ID':ACCOUNT, 'CLOUDFLARE_API_TOKEN':'synthetic'})
        good = {'deployment_configs': {'production': {'env_vars': {
            pub.KEY: {'type':'secret_text', 'value':PROOF}}}}}
        import copy
        bad = []
        for mutate in (
            lambda x: x['deployment_configs']['production']['env_vars'][pub.KEY].update(value='invalid'),
            lambda x: x['deployment_configs']['production']['env_vars'][pub.KEY].update(type='plain_text'),
            lambda x: x['deployment_configs'].update(preview={}),
            lambda x: x['deployment_configs']['production'].update(fail_open=True),
            lambda x: x['deployment_configs']['production']['env_vars'].update(OTHER={'type':'plain_text','value':'x'}),
        ):
            candidate=copy.deepcopy(good);mutate(candidate);bad.append(candidate)
        with patch.object(pub, 'write_authorized', return_value={'ok':True}) as transport:
            for candidate in bad:
                with self.subTest(candidate=str(candidate)[:60]), self.assertRaises(ProvisionError):
                    client.write('PATCH', P, candidate)
            with self.assertRaises(ProvisionError):client.write('PATCH', P+'/other', good)
            with self.assertRaises(ProvisionError):client.write('POST', P, good)
            transport.assert_not_called()
            self.assertEqual(client.write('PATCH', P, good), {'ok':True})
            transport.assert_called_once()

    def test_binding_flow_reaches_transport_and_confirms_policy(self):
        client = pub.BindingClient({'CLOUDFLARE_ACCOUNT_ID':ACCOUNT, 'CLOUDFLARE_API_TOKEN':'synthetic'})
        cloud = Fake()
        def persist(**request):
            cloud.project['deployment_configs']['production']['env_vars'] = request['value']['deployment_configs']['production']['env_vars']
            return cloud.project
        with patch.object(client, 'get', side_effect=cloud.get), patch.object(pub, 'write_authorized', side_effect=persist) as transport:
            self.assertEqual(pub.bind(client, PROOF), {'identity':'bound', 'value_logged':'false'})
            transport.assert_called_once()

    def test_isolated_proof_only_binds_to_private_production(self):
        cloud = Fake()
        pub.bind(cloud, PROOF)
        self.assertEqual(cloud.writes, [("PATCH", P)])
        cfg = cloud.project["deployment_configs"]
        self.assertEqual(set(cfg["production"]["env_vars"]), {pub.KEY})
        self.assertEqual(cfg["preview"]["env_vars"], {})
        self.assertIs(cfg["production"]["fail_open"], False)

    def test_binding_block_preflight_reports_only_fixed_stage(self):
        for cloud, stage in (
            (Fake(private=False), "preflight-project"),
            (Fake(unknown_binding=True), "preflight-production-vars"),
        ):
            with self.subTest(stage=stage), self.assertRaises(pub.BindingBlocked) as ctx:
                pub.bind(cloud, PROOF)
            self.assertEqual(ctx.exception.stage, stage)
            self.assertEqual(cloud.writes, [])
            self.assertNotIn(PROOF, str(ctx.exception))

    def test_binding_cloudflare_http_error_reports_safe_status_not_response(self):
        class Rejected(Fake):
            def write(self, method, path, value):
                self.writes.append((method, path))
                raise ProvisionError("Cloudflare write rejected (HTTP 400)")
        cloud = Rejected()
        with self.assertRaises(pub.BindingBlocked) as ctx:
            pub.bind(cloud, PROOF)
        self.assertEqual(ctx.exception.stage, "patch-http-400")
        self.assertEqual(cloud.writes, [("PATCH", P)])
        self.assertNotIn(PROOF, str(ctx.exception))

    def test_provider_numeric_code_is_bounded_and_secret_free(self):
        from snooker_pages_provision import safe_provider_code
        self.assertEqual(
            safe_provider_code(b'{"errors":[{"code":8000013,"message":"secret=VERY_SECRET"}]}'),
            "8000013",
        )
        for raw in (b'{"errors":[{"code":false}]}',
                    b'{"errors":[{"code":"8000013"}]}',
                    b'{"errors":[{"code":1},{"code":2}]}',
                    b'{"errors":[{"code":0}]}',
                    b'{"errors":[{"code":1000000000}]}',
                    b'secret=VERY_SECRET'):
            with self.subTest(raw=raw):
                self.assertIsNone(safe_provider_code(raw))

        class Rejected(Fake):
            def write(self, method, path, value):
                raise ProvisionError("Cloudflare write rejected (HTTP 400) API 8000013")
        with self.assertRaises(pub.BindingBlocked) as ctx:
            pub.bind(Rejected(), PROOF)
        self.assertEqual(ctx.exception.stage, "patch-http-400")
        self.assertEqual(ctx.exception.provider_code, "8000013")
        self.assertNotIn(PROOF, str(ctx.exception))

    def test_binding_unknown_provider_error_is_redacted(self):
        class Rejected(Fake):
            def write(self, method, path, value):
                raise ProvisionError("password=VERY_SECRET")
        with self.assertRaises(pub.BindingBlocked) as ctx:
            pub.bind(Rejected(), PROOF)
        self.assertEqual(ctx.exception.stage, "patch-rejected")
        self.assertNotIn("VERY_SECRET", str(ctx.exception))

    def test_binding_postpatch_inventory_is_verified(self):
        class BadConvergence(Fake):
            def write(self, method, path, value):
                self.writes.append((method, path))
                # Simulate a provider claiming success without persisting
                # the isolated secret; no deployment may follow.
                return self.project
        cloud = BadConvergence()
        with self.assertRaises(pub.BindingBlocked) as ctx:
            pub.bind(cloud, PROOF)
        self.assertEqual(ctx.exception.stage, "postpatch-binding")
        self.assertEqual(cloud.writes, [("PATCH", P)])

    def test_unknown_binding_or_fail_open_denies_without_writes(self):
        for cloud in (Fake(private=False), Fake(unknown_binding=True)):
            with self.subTest(cloud=cloud.__dict__), self.assertRaises(ProvisionError):
                pub.bind(cloud, PROOF)
            self.assertEqual(cloud.writes, [])
        with self.assertRaises(ProvisionError):
            pub.bind(Fake(), "soc1_not-a-real-proof")

    def test_domain_creation_denies_public_alias_and_requires_bound_proof(self):
        cloud = Fake()
        with self.assertRaises(ProvisionError):
            pub.attach_domain(cloud, lambda _:404)
        self.assertEqual(cloud.writes, [])
        pub.bind(cloud, PROOF)
        cloud.writes.clear()
        with self.assertRaises(ProvisionError):
            pub.attach_domain(cloud, lambda _:200)
        self.assertEqual(cloud.writes, [])
        pub.attach_domain(cloud, lambda _:404)
        self.assertEqual(cloud.writes, [("POST", P+"/domains"), ("POST", "/zones/z-one/dns_records")])
        cloud.writes.clear()
        pub.attach_domain(cloud, lambda _:404)
        self.assertEqual(cloud.writes, [])

    def test_foreign_dns_can_never_be_overwritten(self):
        cloud = Fake()
        pub.bind(cloud, PROOF)
        cloud.writes.clear()
        cloud.dns = [{"name": readiness.HOST, "type": "CNAME", "proxied": True,
                      "content": "foreign.pages.dev"}]
        with self.assertRaises((readiness.InventoryError, ProvisionError)):
            pub.attach_domain(cloud, lambda _:404)
        self.assertEqual(cloud.writes, [])

    def test_issuer_login_must_advertise_exact_snooker_origin(self):
        pub.issuer_ready(lambda _: b"ready https://staging.snooker.shadowops.dpdns.org/?shadowops=central")
        for body in (b"login football", b"redirect https://staging.snooker.shadowops.dpdns.org.evil/"):
            with self.assertRaises(ProvisionError):
                pub.issuer_ready(lambda _:body)

    def test_guest_smoke_requires_both_alias_and_custom_host_denial(self):
        aliases = pub.actual_alias_hosts(Fake().project)
        self.assertEqual(set(aliases), {"snooker-staging.pages.dev", "release.snooker-staging.pages.dev"})
        pub.smoke_guest(lambda u:404 if "pages.dev" in u else 401, aliases=aliases)
        for stage,location in [("alias-notes","pages.dev"),("custom-notes",readiness.HOST)]:
            def status(u):return 200 if location in u and u.endswith("/release-notes.json") else (404 if "pages.dev" in u else 401)
            with self.assertRaises(pub.GuestDenialBlocked) as err:pub.smoke_guest(status,aliases=aliases)
            self.assertEqual(err.exception.stage,stage)
        with self.assertRaises(ProvisionError):
            pub.smoke_guest(lambda u:200, aliases=aliases)
        with self.assertRaises(ProvisionError):
            pub.smoke_guest(lambda u:404)

    def test_guest_http_probe_preserves_redirect_status_without_following_location(self):
        class RedirectResponse:
            def open(self, request, timeout):
                self.assertion_url = request.full_url
                self.assertion_timeout = timeout
                # Cloudflare's actual 302 must be observed as 302; a default
                # urllib opener would follow Location and often report 200.
                raise pub.urllib.error.HTTPError(
                    request.full_url, 302, "Found",
                    {"Location": "https://unexpected.example/login"}, None)

        opener = RedirectResponse()
        url = "https://" + readiness.HOST + "/"
        with patch.object(pub.urllib.request, "build_opener", return_value=opener) as make:
            self.assertEqual(pub.probe(url), 302)
        self.assertEqual(opener.assertion_url, url)
        self.assertEqual(opener.assertion_timeout, 15)
        handler = make.call_args.args[0]
        self.assertIsInstance(handler, pub._NoRedirect)
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {},
                                                   "https://unexpected.example/login"))

    def test_redirected_login_is_a_guest_denial_failure_not_success(self):
        aliases = pub.actual_alias_hosts(Fake().project)
        status = lambda url: 404 if "pages.dev" in url else 302
        with self.assertRaises(pub.GuestDenialBlocked) as captured:
            pub.smoke_guest(status, aliases=aliases)
        self.assertEqual(captured.exception.stage, "custom-root")
        self.assertEqual(captured.exception.observed, "302")

    def test_guest_failure_reports_exact_route_class_and_only_http_status(self):
        aliases = pub.actual_alias_hosts(Fake().project)
        cases = [
            (lambda u: 200 if "pages.dev" in u and u.endswith("/") else
                (404 if "pages.dev" in u else 401), "alias-root", "200"),
            (lambda u: 404 if "pages.dev" in u or u.endswith("/") else 401,
                "custom-root", "404"),
            (lambda u: 404 if "pages.dev" in u else
                (503 if "/assets/" in u else 401), "custom-asset", "503"),
        ]
        for probe, stage, observed in cases:
            with self.subTest(stage=stage), self.assertRaises(pub.GuestDenialBlocked) as ctx:
                pub.smoke_guest(probe, aliases=aliases)
            self.assertEqual(ctx.exception.stage, stage)
            self.assertEqual(ctx.exception.observed, observed)
            self.assertNotIn("https://", str(ctx.exception))

    def test_guest_transport_failure_is_bounded_and_redacted(self):
        def unavailable(_):
            raise pub.ProvisionError("PRIVATE_DNS_OR_CREDENTIAL")
        with self.assertRaises(pub.GuestDenialBlocked) as ctx:
            pub.smoke_guest(unavailable, aliases=["snooker-staging.pages.dev"])
        self.assertEqual(ctx.exception.stage, "alias-root")
        self.assertEqual(ctx.exception.observed, "unavailable")
        self.assertNotIn("PRIVATE", str(ctx.exception))

    def test_guest_audit_is_read_only_for_existing_domain(self):
        cloud = Fake()
        pub.bind(cloud, PROOF)
        cloud.writes.clear()
        cloud.domain = {"name": readiness.HOST, "status": "active"}
        cloud.dns = [{"name": readiness.HOST, "type": "CNAME", "proxied": True,
                      "content": "snooker-staging.pages.dev"}]
        # The publicly observable smoke only invokes read_status.
        pub.smoke_guest(lambda url: 404 if "pages.dev" in url else 401,
                        aliases=pub.actual_alias_hosts(pub.require_private(cloud)))
        self.assertEqual(cloud.writes, [])


    def test_canonical_production_release_matches_exact_main_sha_without_writes(self):
        source_sha = "a" * 40
        cloud = Fake()
        production = cloud.project["canonical_deployment"]
        production.update({
            "environment": "production", "is_skipped": False,
            "latest_stage": {"status": "success"},
            "deployment_trigger": {
                "type": "ad_hoc",
                "metadata": {"branch": "main", "commit_dirty": False,
                             "commit_hash": source_sha},
            },
        })
        # A newer preview must never be mistaken for production.
        cloud.project["latest_deployment"]["deployment_trigger"] = {
            "type": "ad_hoc",
            "metadata": {"branch": "preview", "commit_dirty": False,
                         "commit_hash": "b" * 40},
        }
        self.assertEqual(pub.audit_canonical_release(cloud, source_sha), source_sha)
        self.assertEqual(cloud.writes, [], "release audit performs no Cloudflare writes")

    def test_canonical_release_audit_identifies_stale_or_ambiguous_production(self):
        source_sha = "a" * 40
        for variant, stage in (
            ("missing", "canonical-missing"),
            ("preview", "canonical-invalid"),
            ("dirty", "canonical-invalid"),
            ("failed", "canonical-invalid"),
            ("unrecognized", "canonical-invalid"),
            ("badsha", "canonical-invalid"),
            ("stale", "source-mismatch"),
        ):
            cloud = Fake()
            candidate = {
                "environment": "production", "is_skipped": False,
                "latest_stage": {"status": "success"},
                "deployment_trigger": {"type": "ad_hoc", "metadata": {
                    "branch": "main", "commit_dirty": False, "commit_hash": source_sha,
                }},
            }
            if variant == "missing":
                cloud.project["canonical_deployment"] = None
            else:
                if variant == "preview": candidate["environment"] = "preview"
                if variant == "dirty": candidate["deployment_trigger"]["metadata"]["commit_dirty"] = True
                if variant == "failed": candidate["latest_stage"]["status"] = "failure"
                if variant == "unrecognized": candidate["deployment_trigger"]["type"] = "foreign"
                if variant == "badsha": candidate["deployment_trigger"]["metadata"]["commit_hash"] = "BAD"
                if variant == "stale": candidate["deployment_trigger"]["metadata"]["commit_hash"] = "b" * 40
                cloud.project["canonical_deployment"] = candidate
            with self.subTest(variant=variant), self.assertRaises(pub.ReleaseAlignmentBlocked) as error:
                pub.audit_canonical_release(cloud, source_sha)
            self.assertEqual(error.exception.stage, stage)
            self.assertEqual(error.exception.deployed_sha, "b" * 40 if variant == "stale" else None)
            self.assertEqual(cloud.writes, [])
            self.assertNotIn("https://", str(error.exception))

    def test_canonical_audit_rejects_bad_expected_sha_and_open_pages(self):
        for sha in ("", "main", "f" * 39, "F" * 40):
            with self.subTest(sha=sha), self.assertRaises(pub.ReleaseAlignmentBlocked):
                pub.audit_canonical_release(Fake(), sha)
        with self.assertRaises(ProvisionError):
            pub.audit_canonical_release(Fake(private=False), "a" * 40)

    def test_post_publish_gate_accepts_only_verified_canonical_source(self):
        source_sha = "a" * 40
        cloud = Fake()
        current = cloud.project["canonical_deployment"]
        current.update({
            "environment": "production", "is_skipped": False,
            "latest_stage": {"status": "success"},
            "deployment_trigger": {"type": "ad_hoc", "metadata": {
                "branch": "main", "commit_dirty": False, "commit_hash": source_sha,
            }},
        })
        slept = []
        self.assertEqual(pub.verify_published_canonical(
            cloud, source_sha, sleep=slept.append), source_sha)
        self.assertEqual(slept, [])
        self.assertEqual(cloud.writes, [])

    def test_post_publish_gate_allows_bounded_pages_propagation_only(self):
        from unittest.mock import patch
        cloud = Fake()
        calls = []
        def delayed(_client, expected):
            calls.append(expected)
            if len(calls) < 3:
                raise pub.ReleaseAlignmentBlocked("source-mismatch", "b" * 40)
            return expected
        slept = []
        with patch.object(pub, "audit_canonical_release", side_effect=delayed):
            result = pub.verify_published_canonical(
                cloud, "a" * 40, attempts=3, sleep=slept.append)
        self.assertEqual(result, "a" * 40)
        self.assertEqual(calls, ["a" * 40] * 3)
        self.assertEqual(slept, [3, 3])
        self.assertEqual(cloud.writes, [])

    def test_post_publish_gate_stops_after_retry_budget_without_claiming_success(self):
        from unittest.mock import patch
        cloud = Fake()
        slept = []
        with patch.object(pub, "audit_canonical_release",
                          side_effect=pub.ReleaseAlignmentBlocked("source-mismatch", "b" * 40)) as probe:
            with self.assertRaises(pub.ReleaseAlignmentBlocked) as blocked:
                pub.verify_published_canonical(
                    cloud, "a" * 40, attempts=4, sleep=slept.append)
        self.assertEqual(blocked.exception.stage, "source-mismatch")
        self.assertEqual(probe.call_count, 4)
        self.assertEqual(slept, [3] * 3)
        self.assertEqual(cloud.writes, [])

    def test_post_publish_gate_fails_immediately_for_unsafe_policy_or_bad_input(self):
        from unittest.mock import patch
        cloud = Fake(private=False)
        slept = []
        with self.assertRaises(ProvisionError):
            pub.verify_published_canonical(
                cloud, "a" * 40, sleep=slept.append)
        self.assertEqual(slept, [])
        with patch.object(pub, "audit_canonical_release") as audit:
            for value in ("wrong", "B" * 40, "", None):
                with self.subTest(value=value), self.assertRaises(pub.ReleaseAlignmentBlocked):
                    pub.verify_published_canonical(Fake(), value, sleep=slept.append)
            self.assertEqual(audit.call_count, 0)
        self.assertEqual(cloud.writes, [])


    def test_post_publish_audit_is_a_job_dependency_not_an_async_race(self):
        publisher = (Path(__file__).resolve().parents[1]
                     / ".github/workflows/snooker-pages-release.yml").read_text()
        audit = (Path(__file__).resolve().parents[1]
                 / ".github/workflows/snooker-staging-readiness-audit.yml").read_text()
        self.assertIn("  post_publish_audit:", publisher)
        self.assertIn("needs: [contracts, publish]", publisher)
        self.assertIn("needs.contracts.result == 'success'", publisher)
        self.assertIn("github.event_name == 'push'", publisher)
        self.assertIn("github.event_name == 'workflow_dispatch'", publisher)
        self.assertIn("github.ref == 'refs/heads/main'", publisher)
        self.assertIn("name: staging", publisher)
        self.assertIn("snooker_staging_publish.py smoke-audit", publisher)
        self.assertIn("snooker_staging_publish.py release-audit", publisher)
        self.assertIn("if: ${{ !cancelled() }}", publisher)
        self.assertIn("PUBLISH_RESULT: ${{ needs.publish.result }}", publisher)
        self.assertIn("always()", publisher)
        self.assertIn("permissions:\n      contents: read", publisher)
        self.assertIn("cron: '17 7 * * *'", audit)
        self.assertIn("github.event_name == 'schedule'", audit)
        self.assertIn("github.event_name == 'workflow_dispatch'", audit)
        self.assertNotIn("workflow_run:", audit)
        self.assertNotIn("github.event_name == 'push' ||", audit)
        self.assertNotIn("wrangler pages deploy", audit)

    def test_daily_readiness_shared_sdk_and_dependency_paths(self):
        flow = (Path(__file__).resolve().parents[1]
                / ".github/workflows/snooker-staging-readiness-audit.yml").read_text()
        pr = flow.split("  pull_request:\n", 1)[1].split("  push:\n", 1)[0]
        push = flow.split("  push:\n", 1)[1].split("  workflow_dispatch:", 1)[0]
        pr_paths = {line.strip() for line in pr.splitlines() if line.strip().startswith("- '")}
        push_paths = {line.strip() for line in push.splitlines() if line.strip().startswith("- '")}
        self.assertEqual(pr_paths, push_paths)
        for path in (".github/actions/setup-oci-sdk/**", "scripts/snooker_source_admission.py", "scripts/snooker_pages_provision.py", "scripts/snooker_pages_readiness.py", "scripts/snooker_staging_operator.py", "tests/test_snooker_pages_provision.py", "tests/test_snooker_source_admission.py"):
            self.assertIn(f"- '{path}'", pr_paths)
        contracts, audit = flow.split("\n  audit:\n", 1)
        self.assertNotIn("uses: ./.github/actions/setup-oci-sdk", contracts)
        self.assertNotIn("secrets.", contracts)
        self.assertEqual(audit.count("uses: ./.github/actions/setup-oci-sdk"), 1)
        self.assertNotIn("pip install", audit)
        self.assertIn("cron: '17 7 * * *'", flow)
        self.assertIn("cancel-in-progress: false", flow)

    def test_daily_readiness_workflow_never_publishes_and_reports_fail_closed_gates(self):
        # The scheduled audit must remain a read-only staging check, not a
        # hidden automatic deploy or a green job with missing Vault proof.
        workflow = (Path(__file__).resolve().parents[1]
                    / ".github/workflows/snooker-staging-readiness-audit.yml").read_text()
        self.assertIn("cron: '17 7 * * *'", workflow)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("name: staging", workflow)
        self.assertIn("SNOOKER_VAULT_PROOF_STATUS status=unavailable", workflow)
        self.assertIn("sys.exit(1)", workflow)
        self.assertIn("id: guest", workflow)
        self.assertIn("id: deployed", workflow)
        self.assertEqual(workflow.count("if: ${{ !cancelled() }}"), 2)
        self.assertIn("if: ${{ always() }}", workflow)
        self.assertIn("$GITHUB_STEP_SUMMARY", workflow)
        self.assertNotIn("wrangler pages deploy", workflow)
        self.assertNotIn("snooker_pages_provision.py project", workflow)


    def test_auto_release_detects_stale_green_source_and_skips_current(self):
        sha = "a" * 40
        cloud = Fake()
        cloud.domain = {"name": readiness.HOST, "status": "active"}
        cloud.dns = [{"name": readiness.HOST, "type": "CNAME", "proxied": True,
                      "content": "snooker-staging.pages.dev"}]
        cloud.project["domains"] = [readiness.HOST, "snooker-staging.pages.dev"]
        cloud.project["deployment_configs"]["production"]["env_vars"] = {
            pub.KEY: {"type": "secret_text"},
        }
        production = cloud.project["canonical_deployment"]
        production.update({
            "environment": "production", "is_skipped": False,
            "latest_stage": {"status": "success"},
            "deployment_trigger": {
                "type": "ad_hoc", "metadata": {
                    "branch": "main", "commit_dirty": False, "commit_hash": "b" * 40,
                },
            },
        })
        guest = lambda url: 404 if "pages.dev" in url else 401
        calls = []
        kwargs = {"read_status": guest, "check_issuer": lambda: calls.append("issuer")}
        self.assertEqual(pub.plan_automatic_release(cloud, sha, **kwargs),
                         {"publish": True, "reason": "source-mismatch"})
        self.assertEqual(calls, ["issuer"])
        self.assertEqual(cloud.writes, [])
        production["deployment_trigger"]["metadata"]["commit_hash"] = sha
        self.assertEqual(pub.plan_automatic_release(cloud, sha, **kwargs),
                         {"publish": False, "reason": "current"})
        self.assertEqual(cloud.writes, [])

    def test_auto_release_never_activates_absent_or_untrusted_staging(self):
        sha = "a" * 40
        cloud = Fake()
        calls = []
        kwargs = {"read_status": lambda _: calls.append("guest") or 401,
                  "check_issuer": lambda: calls.append("issuer")}
        with self.assertRaises(ProvisionError):
            pub.plan_automatic_release(cloud, sha, **kwargs)
        self.assertEqual(calls, [])
        self.assertEqual(cloud.writes, [])
        cloud.domain = {"name": readiness.HOST, "status": "active"}
        cloud.dns = [{"name": readiness.HOST, "type": "CNAME", "proxied": True,
                      "content": "snooker-staging.pages.dev"}]
        with self.assertRaises(ProvisionError):
            pub.plan_automatic_release(cloud, sha, **kwargs)
        self.assertEqual(calls, [], "missing proof must reject before requests")
        self.assertEqual(cloud.writes, [])

    def test_auto_release_refuses_guest_bypass_and_invalid_deployment(self):
        sha = "a" * 40
        cloud = Fake()
        cloud.domain = {"name": readiness.HOST, "status": "active"}
        cloud.dns = [{"name": readiness.HOST, "type": "CNAME", "proxied": True,
                      "content": "snooker-staging.pages.dev"}]
        cloud.project["deployment_configs"]["production"]["env_vars"] = {
            pub.KEY: {"type": "secret_text"},
        }
        for status in (200, 302, 404, 503):
            with self.subTest(status=status), self.assertRaises(pub.GuestDenialBlocked):
                pub.plan_automatic_release(
                    cloud, sha,
                    read_status=lambda url: 404 if "pages.dev" in url else status,
                    check_issuer=lambda: None)
            self.assertEqual(cloud.writes, [])
        with self.assertRaises(pub.ReleaseAlignmentBlocked) as blocked:
            pub.plan_automatic_release(
                cloud, sha,
                read_status=lambda url: 404 if "pages.dev" in url else 401,
                check_issuer=lambda: None)
        self.assertEqual(blocked.exception.stage, "canonical-invalid")
        self.assertEqual(cloud.writes, [])
        with self.assertRaises(pub.ReleaseAlignmentBlocked):
            pub.plan_automatic_release(cloud, "invalid", check_issuer=lambda: None)

    def test_auto_release_does_not_mask_identity_outage(self):
        sha = "a" * 40
        cloud = Fake()
        cloud.domain = {"name": readiness.HOST, "status": "active"}
        cloud.dns = [{"name": readiness.HOST, "type": "CNAME", "proxied": True,
                      "content": "snooker-staging.pages.dev"}]
        cloud.project["deployment_configs"]["production"]["env_vars"] = {
            pub.KEY: {"type": "secret_text"},
        }
        with self.assertRaises(ProvisionError):
            pub.plan_automatic_release(cloud, sha,
                check_issuer=lambda: (_ for _ in ()).throw(
                    ProvisionError("Identity unavailable")))
        self.assertEqual(cloud.writes, [])


    def test_expired_artifact_cannot_break_healthy_automatic_noop(self):
        # Source artifacts last seven days. The periodic reconciler must
        # check the live private deployment BEFORE asking for an old ZIP.
        flow = (Path(__file__).resolve().parents[1]
                / ".github/workflows/snooker-pages-release.yml").read_text()
        self.assertLess(flow.index("- id: source"), flow.index("- id: decide"))
        self.assertLess(flow.index("- id: decide"), flow.index("- id: admit"))
        self.assertIn("if: steps.decide.outputs.publish == 'true'\n"
                      "        env:\n"
                      "          SOURCE_SHA: ${{ steps.source.outputs.source_sha }}", flow)
        self.assertIn("proof=src.admit(reader,os.environ['SOURCE_SHA'])", flow)
        self.assertIn("steps.admit.outputs.artifact_id", flow)
        self.assertIn("steps.admit.outputs.artifact_digest", flow)
        self.assertIn("source_sha='+sha", flow)
        # No-op still requires private Pages, issuer readiness, denied guests
        # and matching canonical SHA via auto-plan. Never release on PR.
        self.assertIn("snooker_staging_publish.py auto-plan", flow)
        self.assertIn("github.ref == 'refs/heads/main'", flow)

    def test_daily_readiness_does_not_fail_on_expired_source_zip(self):
        flow = (Path(__file__).resolve().parents[1]
                / ".github/workflows/snooker-staging-readiness-audit.yml").read_text()
        self.assertIn("sha=src.current_sha(src.GithubReader(os.environ['GH_TOKEN']))", flow)
        self.assertNotIn("snooker_source_admission.py check-current", flow)
        self.assertIn("snooker_staging_publish.py smoke-audit", flow)
        self.assertIn("snooker_staging_publish.py release-audit", flow)
        self.assertIn("CI proof required only to publish", flow)
        self.assertNotIn("wrangler pages deploy", flow)

    def test_auto_delivery_workflow_requires_protected_events_and_no_pr_deploy(self):
        workflow = (Path(__file__).resolve().parents[1]
                    / ".github/workflows/snooker-pages-release.yml").read_text()
        self.assertNotIn("  schedule:\n", workflow)
        self.assertNotIn("github.event_name == 'schedule'", workflow)
        self.assertIn("github.event_name == 'workflow_dispatch'", workflow)
        self.assertIn("github.event_name == 'push'", workflow)
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("name: staging", workflow)
        self.assertIn("snooker_staging_publish.py auto-plan", workflow)
        self.assertIn("steps.decide.outputs.publish == 'true'", workflow)
        self.assertIn("release-verify", workflow)
        self.assertIn("'tests/snooker-identity-gate.test.mjs'", workflow)
        self.assertIn("'edge/snooker-identity-gate.mjs'", workflow)
        # PR-only concurrency must not broaden the protected publisher's event guard.
        publish = workflow.split("  publish:", 1)[1].split("  post_publish_audit:", 1)[0]
        self.assertNotIn("github.event_name == 'pull_request'", publish)
        self.assertIn("|| 'shadowops-snooker-private-pages-delivery' }}", workflow)
        self.assertIn("format('shadowops-snooker-pages-pr-{0}', github.run_id)", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertIn("queue: max", workflow)

    def test_prewrite_revision_fence_and_bounded_recovery(self):
        import json
        import os
        import subprocess
        import tempfile
        import textwrap
        workflow = (Path(__file__).resolve().parents[1]
                    / ".github/workflows/snooker-pages-release.yml").read_text()
        fence = textwrap.dedent(workflow.split("        id: revision_fence\n", 1)[1]
                                .split("        run: |\n", 1)[1]
                                .split("      - name:", 1)[0])
        recovery = workflow.split("\n  recover-infra-revision:\n", 1)[1].split("\n  post_publish_audit:", 1)[0]
        self.assertIn("needs.publish.result == 'failure'", recovery)
        self.assertIn("github.run_attempt == 1", recovery)
        self.assertIn("inputs.recovery_from == ''", recovery)
        self.assertIn("inputs.recovery_infra_sha == ''", recovery)
        self.assertIn("inputs.recovery_source_sha == ''", recovery)
        self.assertIn("needs.publish.outputs.recovery_source != ''", recovery)
        self.assertIn("vars.SNOOKER_INFRA_RECOVERY != 'disabled'", recovery)
        self.assertIn("actions: write", recovery)
        self.assertNotIn("secrets.", recovery)
        self.assertNotIn("checkout@", recovery)
        self.assertIn('[[ "$GITHUB_SHA" == "$RECOVERY_INFRA_SHA" ]]', workflow)
        self.assertEqual(workflow.count("fresh_infra_sha=$current"), 1)
        self.assertLess(workflow.index("id: revision_fence"),
                        workflow.index("snooker_pages_provision.py project"))
        self.assertIn('test "$(gh api repos/evilsysadmin/shadowops-infra/commits/main --jq .sha)" = "$GITHUB_SHA"',
                      workflow.split("name: Verify immutable release candidate and source again", 1)[1])
        dispatch = textwrap.dedent(recovery.split("        run: |\n", 1)[1])
        old, fresh, other, source = "a"*40, "b"*40, "c"*40, "d"*40
        compare = {"status": "ahead", "ahead_by": 1, "behind_by": 0,
                   "base_commit": {"sha": old}, "merge_base_commit": {"sha": old}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gh = root / "gh"
            gh.write_text("""#!/bin/bash
case "$*" in
  'api repos/evilsysadmin/snooker-of-matthias/commits/main --jq .sha')
    echo "$GAME_MAIN";;
  'api repos/evilsysadmin/shadowops-infra/commits/main --jq .sha')
    if [[ -f "$SEEN" ]]; then echo "$INFRA_AFTER"; else touch "$SEEN"; echo "$INFRA_MAIN"; fi;;
  "api repos/evilsysadmin/shadowops-infra/compare/$GITHUB_SHA...$INFRA_MAIN?per_page=1")
    echo "$COMPARE";;
  "workflow run snooker-pages-release.yml --repo evilsysadmin/shadowops-infra --ref main -f recovery_from=123 -f recovery_infra_sha=$FRESH_SHA -f recovery_source_sha=$SOURCE_SHA")
    echo sent >> "$CALLS"; exit "$DISPATCH_RC";;
  *) exit 97;;
esac
""")
            gh.chmod(0o755)
            output, seen, calls = root / "output", root / "seen", root / "calls"
            env = dict(os.environ, PATH=directory+os.pathsep+os.environ["PATH"],
                       GITHUB_SHA=old, SOURCE_SHA=source, GITHUB_OUTPUT=str(output),
                       SEEN=str(seen), CALLS=str(calls), GITHUB_RUN_ID="123", FRESH_SHA=fresh)
            for main, after, game, evidence, rc, expected in (
                (old, old, source, compare, 0, ""),
                (fresh, fresh, source, compare, 1, f"fresh_infra_sha={fresh}\n"),
                (fresh, other, source, compare, 1, ""),
                (fresh, fresh, other, compare, 1, ""),
                (fresh, fresh, source, {**compare, "status": "diverged"}, 1, ""),
                (fresh, fresh, source, {}, 1, ""),
            ):
                with self.subTest(main=main, after=after, game=game, evidence=evidence):
                    output.write_text("")
                    seen.unlink(missing_ok=True)
                    result = subprocess.run(["bash", "-c", fence],
                        env=dict(env, INFRA_MAIN=main, INFRA_AFTER=after, GAME_MAIN=game,
                                 COMPARE=json.dumps(evidence)), capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, rc, result.stderr)
                    self.assertEqual(output.read_text(), expected)
            for main, dispatch_rc, rc, expected in (
                (fresh, "0", 0, "sent\n"), (other, "0", 0, ""), (fresh, "1", 1, "sent\n"),
            ):
                with self.subTest(main=main, dispatch_rc=dispatch_rc):
                    seen.unlink(missing_ok=True)
                    calls.write_text("")
                    result = subprocess.run(["bash", "-c", dispatch],
                        env=dict(env, INFRA_MAIN=main, INFRA_AFTER=main, DISPATCH_RC=dispatch_rc),
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, rc, result.stderr)
                    self.assertEqual(calls.read_text(), expected)

    def test_recovery_source_resolution_refuses_another_revision(self):
        import os
        import sys
        import tempfile
        import textwrap
        import types
        from unittest.mock import patch
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/snooker-pages-release.yml').read_text()
        step = workflow.split('name: Read exact current game main before deciding whether to publish', 1)[1]
        code = textwrap.dedent(step.split("python3 - <<'PY'\n", 1)[1].split('\n          PY', 1)[0])
        source, other = 'a'*40, 'b'*40
        fake = types.SimpleNamespace(GithubReader=lambda token: token, current_sha=lambda reader: source)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            for expected, accepted in ((source, True), (other, False), ('', True)):
                with self.subTest(expected=expected):
                    output.write_text('')
                    env = {'GH_TOKEN':'test', 'GITHUB_OUTPUT':str(output), 'RECOVERY_SOURCE_SHA':expected}
                    with patch.dict(os.environ, env), patch.dict(sys.modules, {'snooker_source_admission':fake}):
                        if accepted:
                            exec(code, {})
                        else:
                            with self.assertRaises(SystemExit): exec(code, {})
                    self.assertEqual(output.read_text(), 'source_sha='+source+'\n' if accepted else '')

    def test_foreign_or_missing_deployment_alias_blocks_domain_writes(self):
        for candidate in ("https://foreign.pages.dev", "http://release.snooker-staging.pages.dev",
                          "https://release.snooker-staging.pages.dev.evil.test", None):
            cloud = Fake()
            pub.bind(cloud, PROOF)
            cloud.writes.clear()
            if candidate is None:
                cloud.project.pop("latest_deployment")
                cloud.project.pop("canonical_deployment")
            else:
                cloud.project["latest_deployment"]["url"] = candidate
            with self.subTest(candidate=candidate), self.assertRaises(ProvisionError):
                pub.attach_domain(cloud, lambda _:404)
            self.assertEqual(cloud.writes, [])
