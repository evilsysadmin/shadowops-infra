"""No-network R2 create-once tests: zero existing-resource mutations."""
from __future__ import annotations

import io
import json
import sys
import unittest
import urllib.error
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_private_r2_create as create
from pawn_action_private_r2 import BUCKET
from cloudflare_control_plane import API, InventoryError

ACCOUNT = "a" * 32
ENV = {"CLOUDFLARE_ACCOUNT_ID": ACCOUNT,
       "CLOUDFLARE_API_TOKEN": "read-only-fixture",
       "PAWN_ACTION_PAGES_PROVISION_TOKEN": "separate-create-fixture"}


class WorkflowIntegrationTests(unittest.TestCase):
    def test_create_and_privacy_gates_precede_upload_and_cover_noop(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/pawn-action-private-release.yml").read_text()
        main = workflow.index("- name: Require current reviewed infra main")
        create_step = workflow.index("- name: Reconcile dedicated private R2 bucket")
        privacy = workflow.index("- name: Verify dedicated R2 bucket privacy")
        upload = workflow.index("- name: Upload only exact private immutable objects")
        self.assertLess(main, create_step)
        self.assertLess(create_step, privacy)
        self.assertLess(privacy, upload)
        create_block = workflow[create_step:privacy]
        privacy_block = workflow[privacy:upload]
        self.assertIn("steps.reconcile.outputs.action == 'activate'", create_block)
        self.assertIn("create --confirm-bucket pawn-action-staging-private", create_block)
        self.assertIn("inputs.operation == 'reconcile'", privacy_block)
        self.assertNotIn("steps.reconcile.outputs.action", privacy_block)
        self.assertIn("pawn_action_private_r2_create.py verify-private", privacy_block)

    def test_verify_operation_uses_same_narrow_bucket_reader(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/pawn-action-private-release.yml").read_text()
        start = workflow.index("- name: Verify private R2 bucket without writes")
        end = workflow.index("- name:", start + len("- name:"))
        step = workflow[start:end]
        self.assertIn("PAWN_ACTION_PAGES_PROVISION_TOKEN", step)
        self.assertIn("pawn_action_private_r2_create.py verify-private", step)


class ReadOnlyCloudflare:
    account = ACCOUNT

    def __init__(self, state="absent"):
        self.state = state
        self.calls = []

    def get(self, path, *, allow_missing=False):
        self.calls.append(path)
        root = f"/accounts/{self.account}/r2/buckets/{BUCKET}"
        if path == root:
            if self.state == "absent":
                if not allow_missing:
                    raise AssertionError("Bucket may be absent only in preflight")
                return 404, None
            return 200, {"name": BUCKET}
        if path == root + "/domains/managed":
            return 200, {"enabled": self.state == "public"}
        if path == root + "/domains/custom":
            return 200, {"domains": []}
        raise AssertionError("Unexpected endpoint " + path)


class CreateOnlyCloudflare:
    account = ACCOUNT

    def __init__(self, reader, *, outcome="success"):
        self.reader = reader
        self.outcome = outcome
        self.posts = 0

    def create_bucket(self):
        self.posts += 1
        if self.outcome == "conflict":
            raise create.ProvisionError("R2 create rejected (HTTP 409)")
        if self.outcome == "timeout":
            raise create.ProvisionError("R2 creation outcome unknown")
        if self.outcome == "mismatch":
            raise create.ProvisionError("R2 create response did not confirm exact bucket")
        self.reader.state = "public" if self.outcome == "exposed" else "private"
        return {"name": BUCKET}


class VerifyPrivateTests(unittest.TestCase):
    def test_exact_bucket_privacy_is_checked_without_creation(self):
        for state, expected in (("private", 0), ("absent", 1), ("public", 1)):
            with self.subTest(state=state):
                reader = ReadOnlyCloudflare(state)
                with patch.object(create, "BucketInventory", return_value=reader), \
                     patch.object(create.BucketCreator, "create_bucket") as create_bucket, \
                     redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(create.main(["verify-private"], ENV), expected)
                    create_bucket.assert_not_called()
                self.assertEqual(reader.calls[0], f"/accounts/{ACCOUNT}/r2/buckets/{BUCKET}")
                self.assertLessEqual(len(reader.calls), 3)


class FakeHTTP:
    def __init__(self, *, status=200, body=None):
        self.status = status
        self.body = body if body is not None else {
            "success": True, "result": {"name": BUCKET},
        }

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self, length):
        assert length == 32769
        if isinstance(self.body, bytes):
            return self.body
        return json.dumps(self.body).encode("utf-8")


class CreateOnlyTests(unittest.TestCase):
    def test_plan_is_offline_and_needs_no_secret_or_cloud_calls(self):
        with patch.object(create, "CloudflareReadClient") as reader, \
             patch.object(create, "BucketCreator") as writer, \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(create.main(["plan"], {}), 0)
            reader.assert_not_called()
            writer.assert_not_called()
        result = json.loads(output.getvalue().split("PAWN_ACTION_R2_CREATE_PLAN ")[1])
        self.assertEqual(result["bucket"], BUCKET)
        self.assertEqual(result["writes"], 0)

    def test_absent_bucket_created_once_and_verified_private(self):
        read = ReadOnlyCloudflare()
        write = CreateOnlyCloudflare(read)
        outcome = create.create_once(read, write, BUCKET)
        self.assertEqual(outcome, {"bucket": BUCKET,
                                  "state": "created_private", "private": "true"})
        self.assertEqual(write.posts, 1)
        self.assertEqual(len(read.calls), 4)
        self.assertEqual(read.calls[0], read.calls[1])
        self.assertFalse(any("chess-studio-assets" in p for p in read.calls))

    def test_repeat_create_is_idempotent_without_post(self):
        read = ReadOnlyCloudflare("private")
        write = CreateOnlyCloudflare(read)
        result = create.create_once(read, write, BUCKET)
        self.assertEqual(result["state"], "already_private")
        self.assertEqual(write.posts, 0)
        self.assertEqual(len(read.calls), 3)

    def test_existing_public_bucket_refused_without_post(self):
        read = ReadOnlyCloudflare("public")
        write = CreateOnlyCloudflare(read)
        with self.assertRaises(InventoryError):
            create.create_once(read, write, BUCKET)
        self.assertEqual(write.posts, 0)

    def test_exact_confirmation_before_any_get_or_post(self):
        for confirmation in ("", "chess-studio-assets", "pawn-action",
                             BUCKET + "-evil", "football-staging"):
            with self.subTest(confirmation=confirmation):
                read = ReadOnlyCloudflare()
                write = CreateOnlyCloudflare(read)
                with self.assertRaises(create.ProvisionError):
                    create.create_once(read, write, confirmation)
                self.assertEqual(write.posts, 0)
                self.assertEqual(read.calls, [])

    def test_reader_writer_account_mismatch_before_network(self):
        read = ReadOnlyCloudflare()
        write = CreateOnlyCloudflare(read)
        write.account = "b" * 32
        with self.assertRaises(create.ProvisionError):
            create.create_once(read, write, BUCKET)
        self.assertEqual(write.posts, 0)
        self.assertEqual(read.calls, [])

    def test_conflict_unknown_timeout_never_retries_or_adopts(self):
        for failure in ("conflict", "timeout", "mismatch"):
            with self.subTest(failure=failure):
                read = ReadOnlyCloudflare()
                write = CreateOnlyCloudflare(read, outcome=failure)
                with self.assertRaises(create.ProvisionError):
                    create.create_once(read, write, BUCKET)
                self.assertEqual(write.posts, 1)
                self.assertEqual(read.state, "absent")

    def test_postcheck_public_fails_without_second_post_or_rollback(self):
        read = ReadOnlyCloudflare()
        write = CreateOnlyCloudflare(read, outcome="exposed")
        with self.assertRaises(InventoryError):
            create.create_once(read, write, BUCKET)
        self.assertEqual(write.posts, 1)
        self.assertEqual(read.state, "public")

    def test_creator_uses_one_exact_200_api_post_and_only_bucket_name(self):
        writer = create.BucketCreator(ENV)
        def fake_http(request, timeout):
            self.assertEqual(timeout, 20)
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.full_url, API + f"/accounts/{ACCOUNT}/r2/buckets")
            self.assertEqual(json.loads(request.data), {"name": BUCKET})
            self.assertEqual(request.get_header("Authorization"), "Bearer separate-create-fixture")
            return FakeHTTP()
        with patch.object(create.urllib.request, "urlopen", side_effect=fake_http) as http:
            self.assertEqual(writer.create_bucket()["name"], BUCKET)
            http.assert_called_once()

    def test_non_success_or_incomplete_api_response_never_accepted(self):
        invalid = [
            FakeHTTP(status=201),
            FakeHTTP(body={"success": False, "result": {"name": BUCKET}}),
            FakeHTTP(body={"success": True, "result": {"name": "chess-studio-assets"}}),
            FakeHTTP(body={"success": True, "result": None}),
            FakeHTTP(body=b"not-json"),
            FakeHTTP(body=b"x" * 32769),
        ]
        writer = create.BucketCreator(ENV)
        for response in invalid:
            with self.subTest(status=response.status, body=str(response.body)[:35]):
                with patch.object(create.urllib.request, "urlopen",
                                  return_value=response):
                    with self.assertRaises(create.ProvisionError):
                        writer.create_bucket()

    def test_unknown_api_failure_is_not_logged_or_automatically_retried(self):
        writer = create.BucketCreator(ENV)
        with patch.object(create.urllib.request, "urlopen",
                          side_effect=RuntimeError("secret leak read-only-fixture")) as http:
            with self.assertRaises(create.ProvisionError) as issue:
                writer.create_bucket()
            self.assertNotIn("secret", str(issue.exception))
            http.assert_called_once()

    def test_provisioning_credential_contract_before_io(self):
        for change in (
            {"PAWN_ACTION_PAGES_PROVISION_TOKEN": ""},
            {"CLOUDFLARE_ACCOUNT_ID": "football"},
        ):
            with self.subTest(change=change):
                with self.assertRaises(create.ProvisionError):
                    create.BucketCreator({**ENV, **change})

    def test_create_uses_only_provisioning_token_for_inventory_and_creation(self):
        env = {key: value for key, value in ENV.items() if key != "CLOUDFLARE_API_TOKEN"}
        with patch.object(create, "create_once", return_value={"private": "true"}) as run, \
             patch.object(create, "CloudflareReadClient") as general, \
             redirect_stdout(io.StringIO()):
            self.assertEqual(create.main(["create", "--confirm-bucket", BUCKET], env), 0)
            general.assert_not_called()
        reader, writer, confirm = run.call_args.args
        self.assertIsInstance(reader, create.BucketInventory)
        self.assertEqual(reader.token, writer.token)
        self.assertEqual(reader.account, writer.account)
        self.assertEqual(confirm, BUCKET)

    def test_scoped_inventory_rejects_all_unrelated_targets_before_io(self):
        reader = create.BucketInventory(create.BucketCreator(ENV))
        with patch.object(create.urllib.request, "build_opener") as opener:
            for path in (reader.root + "/objects", reader.root + "2",
                         reader.root + "/domains/custom?x=1", "/zones",
                         reader.root.replace(ACCOUNT, "b"*32)):
                with self.assertRaises(InventoryError):
                    reader.get(path)
            with self.assertRaises(InventoryError):
                reader.get(reader.root + "/domains/custom", allow_missing=True)
            opener.assert_not_called()

    def test_scoped_inventory_uses_get_and_same_token(self):
        reader = create.BucketInventory(create.BucketCreator(ENV))
        with patch.object(create.urllib.request, "build_opener") as opener:
            opener.return_value.open.return_value = FakeHTTP()
            self.assertEqual(reader.get(reader.root), (200, {"name": BUCKET}))
            req = opener.return_value.open.call_args.args[0]
            self.assertEqual(req.get_method(), "GET")
            self.assertEqual(req.full_url, API + reader.root)
            self.assertEqual(req.get_header("Authorization"), "Bearer separate-create-fixture")

    def test_only_confirmed_missing_bucket_is_accepted(self):
        reader = create.BucketInventory(create.BucketCreator(ENV))
        with patch.object(create.urllib.request, "build_opener") as opener:
            for status, code in ((404, 10006), (404, 10000), (403, 10006)):
                error = urllib.error.HTTPError("https://example.invalid", status, "private-message",
                    {}, io.BytesIO(json.dumps({"errors": [{"code": code}]}).encode()))
                opener.return_value.open.side_effect = error
                if (status, code) == (404, 10006):
                    self.assertEqual(reader.get(reader.root, allow_missing=True), (404, None))
                else:
                    with self.assertRaises(InventoryError):
                        reader.get(reader.root, allow_missing=True)

    def test_cli_missing_confirmation_denies_even_if_tokens_present(self):
        with patch.object(create, "CloudflareReadClient") as reader, \
             patch.object(create, "BucketCreator") as creator, \
             redirect_stderr(io.StringIO()):
            self.assertEqual(create.main(["create"], ENV), 1)
            reader.assert_not_called()
            creator.assert_not_called()

    def test_diagnose_checks_both_credentials_without_any_write(self):
        with patch.object(create, "diagnostic_probe", return_value={"http": 200, "apiSuccess": True}) as probe, \
             patch.object(create.BucketCreator, "create_bucket") as write, \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(create.main(["diagnose"], ENV), 0)
            write.assert_not_called()
        calls = [call.args for call in probe.call_args_list]
        self.assertEqual(len(calls), 8)
        self.assertEqual([call[2] for call in calls], ["list", "bucket", "managed", "custom"] * 2)
        self.assertEqual([call[0] for call in calls], [ENV["CLOUDFLARE_API_TOKEN"]] * 4
                         + [ENV["PAWN_ACTION_PAGES_PROVISION_TOKEN"]] * 4)
        self.assertTrue(all(call[1].startswith("/accounts/" + ACCOUNT + "/r2/buckets") for call in calls))
        self.assertNotIn(ENV["CLOUDFLARE_API_TOKEN"], output.getvalue())
        self.assertNotIn(ENV["PAWN_ACTION_PAGES_PROVISION_TOKEN"], output.getvalue())
        self.assertEqual(output.getvalue().count("PAWN_ACTION_R2_DIAGNOSTIC "), 8)

    def test_diagnostic_probe_get_only_and_sanitized_error(self):
        error = urllib.error.HTTPError("https://example.invalid", 403, "private-message",
                                      {"CF-Ray": "private-ray"}, io.BytesIO(
                                          json.dumps({"errors": [{"code": 10000,
                                                                   "message": "private-body"}]}).encode()))
        with patch.object(create.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect = error
            result = create.diagnostic_probe("private-token", "/accounts/" + ACCOUNT + "/r2/buckets", "list")
            req = opener.return_value.open.call_args.args[0]
            self.assertEqual(req.get_method(), "GET")
            self.assertEqual(req.get_header("Authorization"), "Bearer private-token")
            self.assertIn("api_codes=10000", result["error"])
            self.assertNotIn("private", result["error"])

    def test_no_mutation_capabilities_beyond_bucket_create(self):
        source = Path(create.__file__).read_text(encoding="utf-8")
        for forbidden in ("method=\"PUT\"", "method=\"PATCH\"",
                          "method=\"DELETE\"", "delete_bucket(", "put_object(",
                          "chess-studio-assets"):
            self.assertNotIn(forbidden, source)
        self.assertIn("method=\"POST\"", source)


if __name__ == "__main__":
    unittest.main()
