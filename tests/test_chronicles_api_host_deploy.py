"""Offline contracts for the Chronicles API host deployer and its provisioning."""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("chronicles_api_host_deploy",
                                              ROOT / "host" / "chronicles-api-deploy.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)
import chronicles_api_provision as provision  # noqa: E402
import oci_chronicles_api_release as release  # noqa: E402

DIGEST = "sha256:" + "b" * 64
VAULT = "ocid1.vault.oc1.eu-frankfurt-1.abcdefghijkl"
SECRETS = {"MONGO_URL": "mongodb+srv://chronicles_staging:pw@cluster.example.mongodb.net/",
           "JWT_SECRET": "j" * 64, "INVITE_CODE": "MATTHIAS", "TUNNEL_TOKEN": "t" * 80}


def bundle_b64(values=SECRETS):
    text = "".join(f"{k}={v}\n" for k, v in values.items())
    return base64.b64encode(text.encode()).decode()


def hardened(image, **extra):
    return {"image": image, "platform": "linux/arm64", "user": "65532:65532", "read_only": True,
            "init": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], **extra}


def policy(digest=DIGEST):
    return {"name": "shadowops-chronicles-staging", "services": {
        "chronicles-api": hardened(
            "ghcr.io/evilsysadmin/chronicles-api@" + digest,
            env_file=[{"path": str(api.API_ENV), "required": True}],
            ports=[{"host_ip": "127.0.0.1", "published": "18081", "target": 8080, "protocol": "tcp"}]),
        "chronicles-tunnel": hardened(api.TUNNEL_IMAGE,
                                      env_file=[{"path": str(api.TUNNEL_ENV), "required": True}]),
    }}


class ActiveIdentityBackupTests(unittest.TestCase):
    def test_no_atlas_marker_uses_existing_local_gate(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temp:
            state = pathlib.Path(temp)
            with patch.object(api, 'verify_identity_backup') as local:
                api.verify_active_identity_backup(state, runner=lambda *a, **k: self.fail('unexpected Atlas verifier'))
                local.assert_called_once_with(state / 'last-backup.json')

    def test_atlas_marker_requires_exact_success_and_never_falls_back(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        state = pathlib.Path('/private/identity-fixture')
        metadata = SimpleNamespace(st_mode=0o100600, st_uid=0)
        with patch.object(pathlib.Path, 'lstat', return_value=metadata), \
                patch.object(api, 'identity_lifecycle_exposed', return_value=False), \
                patch.object(api, 'check_root_file') as trusted, \
                patch.object(api, 'verify_identity_backup') as local:
            def run(args, **kwargs):
                self.assertEqual(args, ['/usr/local/sbin/shadowops-identity-atlas-backup', 'verify'])
                self.assertEqual(kwargs['env'], {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
                return subprocess.CompletedProcess(args, 0, 'IDENTITY_ATLAS_STAGING_BACKUP_VERIFIED\n', '')
            api.verify_active_identity_backup(state, runner=run)
            trusted.assert_called_once_with(pathlib.Path('/usr/local/sbin/shadowops-identity-atlas-backup'))
            for result in [subprocess.CompletedProcess([], 1, 'IDENTITY_ATLAS_STAGING_BACKUP_VERIFIED', ''),
                           subprocess.CompletedProcess([], 0, 'wrong marker', '')]:
                with self.assertRaises(api.ReleaseError):
                    api.verify_active_identity_backup(state, runner=lambda *a, **k: result)
            local.assert_not_called()

    def test_unsafe_atlas_marker_never_falls_back(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        for mode, uid in [(0o120777, 0), (0o100644, 0), (0o100600, 1000)]:
            with patch.object(pathlib.Path, 'lstat', return_value=SimpleNamespace(st_mode=mode, st_uid=uid)), \
                    patch.object(api, 'identity_lifecycle_exposed', return_value=False), \
                    patch.object(api, 'verify_identity_backup') as local:
                with self.assertRaises(api.ReleaseError):
                    api.verify_active_identity_backup(runner=lambda *a, **k: self.fail('unsafe marker reached verifier'))
                local.assert_not_called()

    def test_exposed_v3_requires_exact_receipt_and_never_uses_legacy(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        marker='IDENTITY_ATLAS_LIFECYCLE_V3_VERIFIED reader_sha='+'a'*40+' backup_sha256='+'b'*64
        with patch.object(api,'identity_lifecycle_exposed',return_value=True), \
                patch.object(pathlib.Path,'lstat',return_value=SimpleNamespace(st_mode=0o100600,st_uid=0)), \
                patch.object(api,'check_root_file') as trusted, patch.object(api,'verify_identity_backup') as legacy:
            def run(args,**kwargs):
                self.assertEqual(args,['/usr/local/sbin/shadowops-identity-atlas-backup-v3','verify'])
                self.assertEqual(kwargs['env'],{'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
                return subprocess.CompletedProcess(args,0,marker+'\n','')
            api.verify_active_identity_backup(runner=run)
            trusted.assert_called_once_with(pathlib.Path('/usr/local/sbin/shadowops-identity-atlas-backup-v3'))
            for code,stdout in [(1,marker),(0,'IDENTITY_ATLAS_STAGING_BACKUP_VERIFIED'),(0,marker+' extra'),(0,marker.replace('b'*64,'b'*63))]:
                with self.assertRaises(api.ReleaseError): api.verify_active_identity_backup(runner=lambda *a,**k:subprocess.CompletedProcess([],code,stdout,''))
            legacy.assert_not_called()

    def test_exposed_marker_missing_atlas_or_unsafe_never_falls_back(self):
        from unittest.mock import patch
        with patch.object(api,'identity_lifecycle_exposed',return_value=True), patch.object(pathlib.Path,'lstat',side_effect=FileNotFoundError), patch.object(api,'verify_identity_backup') as legacy:
            with self.assertRaises(api.ReleaseError): api.verify_active_identity_backup(runner=lambda *a,**k:self.fail('unexpected verifier'))
            legacy.assert_not_called()
        with patch.object(api,'identity_lifecycle_exposed',side_effect=api.ReleaseError('unsafe marker')), patch.object(api,'verify_identity_backup') as legacy:
            with self.assertRaises(api.ReleaseError): api.verify_active_identity_backup(runner=lambda *a,**k:self.fail('unexpected verifier'))
            legacy.assert_not_called()

    def test_shared_lifecycle_marker_guard_is_fail_closed(self):
        from unittest.mock import patch
        from identity_staging_backup import BackupError
        import identity_staging_atlas_admission as admission
        with tempfile.TemporaryDirectory() as temp:
            state=pathlib.Path(temp)
            self.assertFalse(api.identity_lifecycle_exposed(state))
            (state/'lifecycle-v3-exposed').write_text('fixture')
            with patch.object(api,'check_root_file'), patch.object(admission,'lifecycle_exposed',return_value=True):
                self.assertTrue(api.identity_lifecycle_exposed(state))
            for result in (False,BackupError('unsafe')):
                with patch.object(api,'check_root_file'), patch.object(admission,'lifecycle_exposed',side_effect=result if isinstance(result,Exception) else None,return_value=result):
                    with self.assertRaises(api.ReleaseError): api.identity_lifecycle_exposed(state)

    def test_backup_reader_bootstrap_changes_only_existing_wrapper(self):
        installer = ROOT / 'host/install-chronicles-api-backup-reader.sh'
        self.assertEqual(subprocess.run(['bash','-n',str(installer)],capture_output=True).returncode,0)
        text=installer.read_text()
        for required in ('git -C "$repo" rev-parse HEAD','git -C "$repo" status --porcelain','/usr/local/sbin/shadowops-chronicles-api','cmp -s "$source" "$dest"','mv -T -- "$tmp" "$dest"'):
            self.assertIn(required,text)
        for forbidden in ('systemctl','docker ','compose.api.production','/etc/sudoers','oci secrets','pip install'):
            self.assertNotIn(forbidden,text)


class Runner:
    def __init__(self, config=None, vault_out=None, fail_at=None):
        self.config = config or policy()
        self.vault_out = bundle_b64() if vault_out is None else vault_out
        self.fail_at, self.commands = fail_at, []

    def __call__(self, args, **kwargs):
        self.commands.append(args)
        if self.fail_at and self.fail_at in args:
            return subprocess.CompletedProcess(args, 1, "private", "private")
        if args[0] == str(api.OCI_PYTHON):
            return subprocess.CompletedProcess(args, 0, self.vault_out, "")
        if "config" in args:
            return subprocess.CompletedProcess(args, 0, json.dumps(self.config), "")
        return subprocess.CompletedProcess(args, 0, "", "")


def run_deploy(runner, tmp):
    state, runtime = pathlib.Path(tmp, "state"), pathlib.Path(tmp, "runtime")
    return api.deploy(DIGEST, VAULT, runner=runner, guard=lambda _r: None, smoke=lambda: None,
                      state=state, runtime=runtime, require_root=False), state, runtime


class ChroniclesApiHostDeployTests(unittest.TestCase):
    def test_invocation_requires_digest_and_vault(self):
        self.assertEqual(api.validate_request("deploy", DIGEST, VAULT), (DIGEST, VAULT))
        for args in (("deploy", DIGEST, ""), ("deploy", "sha256:BAD", VAULT), ("rm", DIGEST, VAULT),
                     ("deploy", DIGEST, "ocid1.vault.x; rm -rf /")):
            with self.subTest(args=args), self.assertRaises(api.ReleaseError):
                api.validate_request(*args)

    def test_deploy_writes_private_env_files_and_brings_up_both_services(self):
        runner = Runner()
        with tempfile.TemporaryDirectory() as tmp:
            marker, state, runtime = run_deploy(runner, tmp)
            self.assertEqual(marker, "CHRONICLES_API_OCI_STAGING_SMOKE_OK digest=" + DIGEST)
            api_env = (runtime / "api.env").read_text()
            tunnel_env = (runtime / "tunnel.env").read_text()
            self.assertEqual((runtime / "api.env").stat().st_mode & 0o777, 0o600)
            self.assertEqual((runtime / "tunnel.env").stat().st_mode & 0o777, 0o600)
            self.assertIn("MONGO_URL='" + SECRETS["MONGO_URL"] + "'", api_env)
            self.assertIn("MONGO_DB_NAME='chronicles_staging'", api_env)
            self.assertIn("CORS_ORIGINS='https://staging.chronicles.shadowops.dpdns.org'", api_env)
            # Without a Resend key in the bundle, recovery stays off.
            self.assertIn("ENABLE_EMAIL_RECOVERY='false'", api_env)
            self.assertNotIn("RESEND_API_KEY", api_env)
            self.assertNotIn("TUNNEL_TOKEN", api_env)
            self.assertEqual(tunnel_env, "TUNNEL_TOKEN='" + SECRETS["TUNNEL_TOKEN"] + "'\n")
            self.assertTrue((state / "last-verified-api.json").exists())
        up = [c for c in runner.commands if "up" in c][0]
        self.assertEqual(up[-2:], ["chronicles-api", "chronicles-tunnel"])
        # Vault is read by the fixed OCI venv, never through a shell.
        vault_call = runner.commands[0]
        self.assertEqual(vault_call[:3], [str(api.OCI_PYTHON), "-I", "-c"])

    def test_resend_key_in_the_bundle_turns_recovery_on(self):
        values = dict(SECRETS, RESEND_API_KEY="re_" + "k" * 30)
        with tempfile.TemporaryDirectory() as tmp:
            _marker, _state, runtime = run_deploy(Runner(vault_out=bundle_b64(values)), tmp)
            api_env = (runtime / "api.env").read_text()
            self.assertIn("ENABLE_EMAIL_RECOVERY='true'", api_env)
            self.assertIn("RESEND_API_KEY='" + values["RESEND_API_KEY"] + "'", api_env)
            self.assertIn("PASSWORD_RESET_URL='https://staging.chronicles.shadowops.dpdns.org/'", api_env)
            self.assertNotIn("RESEND_API_KEY", (runtime / "tunnel.env").read_text())

    def test_bundle_contract_is_strict(self):
        bad = [dict(SECRETS, EXTRA="x"), {k: v for k, v in SECRETS.items() if k != "INVITE_CODE"},
               dict(SECRETS, JWT_SECRET="has'quote"), dict(SECRETS, INVITE_CODE="")]
        for values in bad:
            with self.subTest(values=sorted(values)), tempfile.TemporaryDirectory() as tmp, \
                    self.assertRaises(api.ReleaseError):
                run_deploy(Runner(vault_out=bundle_b64(values)), tmp)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(api.ReleaseError):
            run_deploy(Runner(vault_out="not base64!"), tmp)

    def test_compose_policy_rejects_unsafe_or_unadmitted_config(self):
        mutations = [
            lambda c: c["services"]["chronicles-api"].update(image="ghcr.io/evilsysadmin/chronicles-api:latest"),
            lambda c: c["services"]["chronicles-api"].update(ports=[{"host_ip": "0.0.0.0", "published": "18081", "target": 8080}]),
            lambda c: c["services"]["chronicles-api"].update(privileged=True),
            lambda c: c["services"]["chronicles-api"].update(volumes=[{"source": "/", "target": "/host"}]),
            lambda c: c["services"]["chronicles-tunnel"].update(image="cloudflare/cloudflared:latest"),
            lambda c: c["services"]["chronicles-tunnel"].update(ports=[{"host_ip": "127.0.0.1", "published": "9999", "target": 1}]),
            lambda c: c["services"]["chronicles-tunnel"].update(network_mode="host"),
            lambda c: c["services"].update(extra=hardened("busybox")),
            lambda c: c.update(name="chess-studio-staging"),
            lambda c: c["services"]["chronicles-api"].update(env_file=[{"path": "/tmp/evil.env"}]),
        ]
        for mutate in mutations:
            config = policy()
            mutate(config)
            with self.subTest(mutate=mutate), tempfile.TemporaryDirectory() as tmp, \
                    self.assertRaises(api.ReleaseError):
                run_deploy(Runner(config=config), tmp)

    def test_inlined_environment_form_is_accepted_only_with_expected_keys(self):
        config = policy()
        for name, keys in (("chronicles-api", api.API_ENV_KEYS), ("chronicles-tunnel", api.TUNNEL_ENV_KEYS)):
            service = config["services"][name]
            service.pop("env_file")
            service["environment"] = {key: "x" for key in keys}
        with tempfile.TemporaryDirectory() as tmp:
            run_deploy(Runner(config=config), tmp)
        config["services"]["chronicles-tunnel"]["environment"]["MONGO_URL"] = "leak"
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(api.ReleaseError):
            run_deploy(Runner(config=config), tmp)

    def test_host_phase_timing_is_bounded_and_never_contains_secrets(self):
        self.assertEqual(
            api.host_phase_timing((0, 2, 5, 9, 14, 30, 34, 70, 75, 76)),
            "CHRONICLES_API_OCI_HOST_PHASE_SECONDS guard=2 vault=3 runtime=4 "
            "compose=5 pull=16 recheck=4 up=36 smoke=5 receipt=1",
        )
        self.assertEqual(
            api.host_phase_timing((10, 9, 8, 7, 6, 5, 4, 3, 2, 1)),
            "CHRONICLES_API_OCI_HOST_PHASE_SECONDS guard=0 vault=0 runtime=0 "
            "compose=0 pull=0 recheck=0 up=0 smoke=0 receipt=0",
        )
        self.assertNotIn(DIGEST, api.host_phase_timing(tuple(range(10))))
        self.assertNotIn(VAULT, api.host_phase_timing(tuple(range(10))))
        with self.assertRaises(ValueError):
            api.host_phase_timing((0, 1))

    def test_success_emits_one_fixed_timing_line_before_existing_marker(self):
        runner = Runner()
        fake_clock = iter((0, 2, 5, 9, 14, 30, 34, 70, 75, 76))
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(output):
            result = api.deploy(DIGEST, VAULT, runner=runner, guard=lambda _r: None,
                                smoke=lambda: None, state=pathlib.Path(tmp, "state"),
                                runtime=pathlib.Path(tmp, "runtime"), require_root=False,
                                clock=lambda: next(fake_clock))
            # Mirror main()'s final marker print, relied on by OCI admission.
            print(result)
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[-1], api.STAGING.marker + " digest=" + DIGEST)
        self.assertEqual(lines[0], api.host_phase_timing(
            (0, 2, 5, 9, 14, 30, 34, 70, 75, 76)))
        self.assertNotIn(SECRETS["MONGO_URL"], output.getvalue())
        self.assertNotIn(VAULT, output.getvalue())

    def test_failure_emits_no_success_timing_or_receipt(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(output):
            with self.assertRaises(api.ReleaseError):
                run_deploy(Runner(fail_at="up"), tmp)
        self.assertEqual(output.getvalue(), "")

    def test_failed_docker_step_does_not_record_a_verified_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(api.ReleaseError):
                run_deploy(Runner(fail_at="up"), tmp)
            self.assertFalse(pathlib.Path(tmp, "state", "last-verified-api.json").exists())


class ProvisionAndReleaseContracts(unittest.TestCase):
    def test_inputs_are_validated_without_echoing_values(self):
        env = {"CHRONICLES_STAGING_MONGO_URL": "mongodb+srv://u:p@h/",
               "CHRONICLES_STAGING_JWT_SECRET": "s" * 64, "CHRONICLES_STAGING_INVITE_CODE": "INV"}
        self.assertEqual(set(provision.read_inputs(env)), {"MONGO_URL", "JWT_SECRET", "INVITE_CODE"})
        for key, value in (("CHRONICLES_STAGING_MONGO_URL", "postgres://x"),
                           ("CHRONICLES_STAGING_JWT_SECRET", "short"),
                           ("CHRONICLES_STAGING_INVITE_CODE", "")):
            with self.subTest(key=key), self.assertRaises(provision.ProvisionError) as caught:
                provision.read_inputs(dict(env, **{key: value}))
            self.assertNotIn("p@h", str(caught.exception))

    def test_tls_policy_refuses_network_before_tunnel_or_dns_mutation(self):
        from unittest.mock import Mock, patch
        transport = Mock(side_effect=AssertionError("network must not be used"))
        cf = provision.Cloudflare({"CLOUDFLARE_API_TOKEN": "fixture",
                                   "CLOUDFLARE_ACCOUNT_ID": "fixture"}, opener=transport)
        bad = "api.nested.shadowops.dpdns.org"
        with self.assertRaises(provision.ProvisionError):
            cf.call("PUT", "/accounts/a/cfd_tunnel/t/configurations",
                    {"config": {"ingress": [{"hostname": bad, "service": "http://example:80"},
                                             {"service": "http_status:404"}]}})
        with self.assertRaises(provision.ProvisionError):
            cf.call("POST", "/zones/z/dns_records",
                    {"type": "CNAME", "name": bad, "content": "t.cfargotunnel.com"})
        with patch.object(provision, "HOSTNAME", bad):
            with self.assertRaises(provision.ProvisionError):
                provision.provision({}, None, cf)
            with self.assertRaises(provision.ProvisionError):
                provision.ensure_dns(cf, "fixture")
        transport.assert_not_called()

    def test_tls_policy_allows_each_existing_infra_owned_tunnel_plan(self):
        import identity_staging_provision as identity
        import cka_account_provision as account
        import cka_lab_tunnel_provision as lab
        for owner in (provision, identity, account, lab):
            with self.subTest(owner=owner.__name__):
                provision.validate_tunnel_plan(owner.desired_ingress())
        for environment in provision.ENVIRONMENTS.values():
            provision.validate_tunnel_dns(environment["hostname"])

    def test_tunnel_is_never_chess_studio_and_dns_is_never_overwritten(self):
        self.assertNotIn(provision.TUNNEL_NAME, provision.FORBIDDEN_TUNNELS)

        class FakeCF:
            account = "acc"

            def __init__(self, records):
                self.records, self.posts = records, []

            def call(self, method, path, payload=None):
                if path.startswith("/zones?"):
                    return [{"id": "zone"}]
                if "/dns_records?" in path:
                    return self.records
                self.posts.append((method, path, payload))
                return {}

        tunnel = "12345678-1234-1234-1234-123456789abc"
        foreign = FakeCF([{"type": "CNAME", "content": "other.cfargotunnel.com", "proxied": True}])
        with self.assertRaises(provision.ProvisionError):
            provision.ensure_dns(foreign, tunnel)
        self.assertEqual(foreign.posts, [])
        same = FakeCF([{"type": "CNAME", "content": tunnel + ".cfargotunnel.com", "proxied": True}])
        self.assertEqual(provision.ensure_dns(same, tunnel), "unchanged")
        fresh = FakeCF([])
        self.assertEqual(provision.ensure_dns(fresh, tunnel), "created")
        self.assertEqual(fresh.posts[-1][2]["content"], tunnel + ".cfargotunnel.com")
        self.assertEqual(provision.HOSTNAME.count("."), 3)  # one level: Universal SSL

    def test_legacy_record_is_retired_only_when_it_is_ours(self):
        tunnel = "12345678-1234-1234-1234-123456789abc"

        class FakeCF:
            account = "acc"

            def __init__(self, legacy):
                self.legacy, self.calls = legacy, []

            def call(self, method, path, payload=None):
                self.calls.append((method, path))
                if "/dns_records?" in path:
                    return self.legacy if "api-staging.chronicles" in path else []
                return {}

        ours = FakeCF([{"id": "r1", "type": "CNAME", "content": tunnel + ".cfargotunnel.com"}])
        provision.retire_legacy(ours, "zone", tunnel + ".cfargotunnel.com")
        self.assertIn(("DELETE", "/zones/zone/dns_records/r1"), ours.calls)
        foreign = FakeCF([{"id": "r2", "type": "CNAME", "content": "other.cfargotunnel.com"}])
        provision.retire_legacy(foreign, "zone", tunnel + ".cfargotunnel.com")
        self.assertFalse(any(m == "DELETE" for m, _ in foreign.calls))

    def test_oci_phase_timing_is_bounded_and_contains_only_fixed_labels(self):
        self.assertEqual(
            release.phase_timing(100.0, 106.9, 111.2, 347.4),
            "CHRONICLES_API_OCI_PHASE_SECONDS preflight=6 dispatch=4 execution=236",
        )
        self.assertEqual(
            release.phase_timing(10.0, 9.0, 8.0, 7.0),
            "CHRONICLES_API_OCI_PHASE_SECONDS preflight=0 dispatch=0 execution=0",
        )
        self.assertNotIn(DIGEST, release.phase_timing(0.0, 1.0, 2.0, 3.0))
        self.assertNotIn(VAULT, release.phase_timing(0.0, 1.0, 2.0, 3.0))

    def test_release_command_carries_no_secret(self):
        command = release.command_for(DIGEST, VAULT)
        self.assertIn("/usr/local/sbin/shadowops-chronicles-api deploy " + DIGEST + " " + VAULT, command)
        for word in ("MONGO", "JWT", "TOKEN", "docker"):
            self.assertNotIn(word, command)
        with self.assertRaises(Exception):
            release.command_for(DIGEST, "ocid1.vault.x && curl evil")


if __name__ == "__main__":
    unittest.main()


def prod_policy(digest=DIGEST):
    prod = api.TARGETS["production"]
    config = policy(digest)
    config["name"] = prod.project
    config["services"]["chronicles-api"]["env_file"] = [{"path": str(prod.api_env), "required": True}]
    config["services"]["chronicles-api"]["ports"] = [{"host_ip": "127.0.0.1", "published": "18091", "target": 8080, "protocol": "tcp"}]
    config["services"]["chronicles-tunnel"]["env_file"] = [{"path": str(prod.tunnel_env), "required": True}]
    return config


class ChroniclesApiProductionTests(unittest.TestCase):
    def run_prod(self, config, tmp, bundle_reader=None):
        state, runtime = pathlib.Path(tmp, "state"), pathlib.Path(tmp, "runtime")
        kwargs = {"bundle_reader": bundle_reader} if bundle_reader else {}
        return api.deploy(DIGEST, VAULT, "production", runner=Runner(config=config), guard=lambda _r: None,
                          smoke=lambda: None, state=state, runtime=runtime, require_root=False, **kwargs), runtime

    def test_production_has_its_own_project_port_db_origin_secret_and_marker(self):
        seen = {}

        def reader(vault, runner, target):
            seen["secret"] = target.secret
            return dict(SECRETS)

        with tempfile.TemporaryDirectory() as tmp:
            marker, runtime = self.run_prod(prod_policy(), tmp, reader)
            env = (runtime / "api.env").read_text()
        self.assertEqual(marker, "CHRONICLES_API_OCI_PRODUCTION_SMOKE_OK digest=" + DIGEST)
        self.assertEqual(seen["secret"], "chronicles-production-runtime-env")
        self.assertIn("MONGO_DB_NAME='chronicles_production'", env)
        self.assertIn("ENVIRONMENT='production'", env)
        self.assertIn("CORS_ORIGINS='https://chronicles.shadowops.dpdns.org'", env)
        static = "".join(line for line in env.splitlines(True) if not line.startswith("MONGO_URL="))
        self.assertNotIn("staging", static)

    def test_production_refuses_the_staging_compose(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(api.ReleaseError):
            self.run_prod(policy(), tmp)

    def test_environment_is_validated_and_defaults_to_staging(self):
        with self.assertRaises(api.ReleaseError):
            api.validate_request("deploy", DIGEST, VAULT, "prod; rm -rf /")
        self.assertEqual(api.TARGETS["staging"].compose, api.COMPOSE)
        self.assertEqual(api.TARGETS["staging"].static_env, api.STATIC_API_ENV)


class ReleaseEnvironmentContracts(unittest.TestCase):
    def test_staging_keeps_two_arguments_production_adds_environment(self):
        self.assertIn("args=(/usr/local/sbin/shadowops-chronicles-api deploy " + DIGEST + " " + VAULT + ")", release.command_for(DIGEST, VAULT))
        self.assertIn("deploy " + DIGEST + " " + VAULT + " production 2>&1", release.command_for(DIGEST, VAULT, "production"))
        with self.assertRaises(Exception):
            release.command_for(DIGEST, VAULT, "prod; reboot")
        self.assertEqual(release.marker_for("production"), "CHRONICLES_API_OCI_PRODUCTION_SMOKE_OK digest=")
