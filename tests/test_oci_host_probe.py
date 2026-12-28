"""No OCI calls on PRs; fake a single fixed host read-only command."""
import hashlib
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace as NS

root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "scripts"))
sys.path.insert(0, str(root / "tests"))
import oci_control_plane as cp
import oci_host_probe as hp
from test_oci_control_plane import FakeSDK, ENV


class Capture:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class HostSDK(FakeSDK):
    def __init__(self, *, lifecycle="SUCCEEDED", code=0, output=hp.HOST_READY+"\n", **kwargs):
        super().__init__(**kwargs)
        self.invocations = []
        self.lifecycle, self.code, self.output = lifecycle, code, output
        self.compute_instance_agent.models = NS(
            InstanceAgentCommandContent=Capture,
            InstanceAgentCommandSourceViaTextDetails=Capture,
            InstanceAgentCommandOutputViaTextDetails=Capture,
            CreateInstanceAgentCommandDetails=Capture,
            InstanceAgentCommandTarget=Capture,
        )
        self.compute_instance_agent.ComputeInstanceAgentClient = lambda config: self

    def create_instance_agent_command(self, **kwargs):
        self.invocations.append(("create", kwargs))
        return NS(data=NS(id="test-command"))

    def get_instance_agent_command_execution(self, **kwargs):
        self.invocations.append(("poll", kwargs))
        return NS(data=NS(lifecycle_state=self.lifecycle,
                          content=NS(exit_code=self.code, text=self.output)))


class TestFixedHostProbe(unittest.TestCase):
    def test_success_only_for_fixed_read_only_command(self):
        sdk = HostSDK()
        hp.execute(sdk, cp.config_from_env(sdk, ENV), pause=lambda _:None)
        self.assertEqual(len([x for x in sdk.invocations if x[0] == "create"]), 1)
        obj = sdk.invocations[0][1]["create_instance_agent_command_details"]
        self.assertEqual(obj.kwargs["target"].kwargs["instance_id"], "instance-test")
        source = obj.kwargs["content"].kwargs["source"].kwargs["text"]
        self.assertEqual(source, hp.HOST_COMMAND)
        self.assertNotIn("sudo", source)
        self.assertNotIn("docker compose up", source)

    def test_runtime_pilot_fixed_nonroot_payload_and_explicit_integer_zero(self):
        marker=f"SHADOWOPS_A1_RUNTIME_PILOT_OK revision={hp.PILOT_REVISION} tests=26 nonroot=true temp_cleanup=true"
        sdk=HostSDK(output=marker)
        captured=io.StringIO()
        with redirect_stdout(captured):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-pilot")
        self.assertIn("host_mutations=temporary-fixture-only",captured.getvalue())
        obj=sdk.invocations[0][1]["create_instance_agent_command_details"]
        self.assertEqual(obj.kwargs["content"].kwargs["source"].kwargs["text"],hp.PILOT_COMMAND)
        for code in (None,False,"0",1):
            bad=HostSDK(output=marker,code=code)
            with redirect_stdout(io.StringIO()),self.assertRaises(cp.InventoryError):
                hp.execute(bad,cp.config_from_env(bad,ENV),probe="runtime-pilot")

    def test_rootless_probe_uses_fixed_command_and_finite_block(self):
        from a1_runtime_rootless_command import ROOTLESS_COMMAND, ACK, ROOTLESS_BLOCKED
        sdk=HostSDK(output=ACK)
        output=io.StringIO()
        with redirect_stdout(output):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-rootless")
        self.assertEqual(output.getvalue().strip(),ACK)
        obj=sdk.invocations[0][1]["create_instance_agent_command_details"]
        self.assertEqual(obj.kwargs["content"].kwargs["source"].kwargs["text"],ROOTLESS_COMMAND)
        self.assertEqual(obj.kwargs["execution_time_out_in_seconds"],340)
        reason=ROOTLESS_BLOCKED+"user-manager-unavailable"
        sdk=HostSDK(output=reason,code=1,lifecycle="FAILED")
        output=io.StringIO()
        with redirect_stdout(output),self.assertRaises(cp.InventoryError):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-rootless")
        self.assertEqual(output.getvalue().strip(),reason)

    def test_dedicated_probe_uses_fixed_command_and_finite_block(self):
        from a1_runtime_rootless_command import DEDICATED_COMMAND, PODMAN_ACK as ACK, PODMAN_BLOCKED as ROOTLESS_BLOCKED
        sdk=HostSDK(output=ACK)
        output=io.StringIO()
        with redirect_stdout(output):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-dedicated")
        self.assertEqual(output.getvalue().strip(),ACK)
        obj=sdk.invocations[0][1]["create_instance_agent_command_details"]
        self.assertEqual(obj.kwargs["content"].kwargs["source"].kwargs["text"],DEDICATED_COMMAND)
        self.assertEqual(obj.kwargs["execution_time_out_in_seconds"],340)
        reason=ROOTLESS_BLOCKED+"podman-manager-unavailable"
        sdk=HostSDK(output=reason,code=1,lifecycle="FAILED")
        output=io.StringIO()
        with redirect_stdout(output),self.assertRaises(cp.InventoryError):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-dedicated")
        self.assertEqual(output.getvalue().strip(),reason)

    def test_runtime_control_fixed_command_and_finite_block(self):
        import json
        import a1_runtime_shadow as shadow
        from a1_runtime_control_command import CONTROL_COMMAND, PREFIX, BLOCKED, expected_policy
        spec=shadow.desired(root)
        row={"schema":1,"project":spec["project"],"environment":"staging",
             "source_sha":spec["source_sha"],"digest":spec["image_digest"],
             "contract_digest":shadow.contract_digest(root),"runtime_projection":"matched","ready":True,
             "publisher":"legacy-registered-backend","provenance":"not-verified","custody":"not-verified",
             "authenticated_gameplay":"not-verified","mutation_authorized":False,"writes":0,
             "policy_digest":expected_policy(root),"policy_sha":"a"*40,"first_release_infra_sha":"b"*40}
        marker=PREFIX+json.dumps(row,sort_keys=True,separators=(",",":"))
        sdk=HostSDK(output=marker)
        out=io.StringIO()
        with redirect_stdout(out):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-control")
        self.assertEqual(out.getvalue().strip(),marker)
        obj=sdk.invocations[0][1]["create_instance_agent_command_details"]
        self.assertEqual(obj.kwargs["content"].kwargs["source"].kwargs["text"],CONTROL_COMMAND)
        for output,code,state,printed in [(BLOCKED,1,"FAILED",BLOCKED),
                                         (marker+"\nsecret",0,"SUCCEEDED",""),
                                         (marker,False,"SUCCEEDED","")]:
            sdk=HostSDK(output=output,code=code,lifecycle=state)
            out=io.StringIO()
            with redirect_stdout(out),self.assertRaises(cp.InventoryError):
                hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-control")
            self.assertEqual(out.getvalue().strip(),printed)

    def test_runtime_observe_fixed_oci_command_and_attested_exit(self):
        marker = "SHADOWOPS_A1_STAGING_RUNTIME_OBSERVED service=tactics-api source_sha=" + "a"*40 + " ready=true"
        cap = "SHADOWOPS_A1_ROOTLESS_METADATA operator=nonroot docker=yes rootlesskit=no podman=no uidmap=no userns=yes docker_socket=absent podman_socket=absent"
        marker += "\n" + cap
        hp.assert_command_safe(hp.RUNTIME_OBSERVE_COMMAND)
        for bad in (hp.RUNTIME_OBSERVE_COMMAND.replace("18083", "18081"), hp.RUNTIME_OBSERVE_COMMAND + "\necho any"):
            with self.assertRaises(cp.InventoryError): hp.assert_command_safe(bad)
        sdk=HostSDK(output=marker)
        captured=io.StringIO()
        with redirect_stdout(captured):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-observe")
        self.assertIn("image_attestation=not-verified authenticated_gameplay=not-verified host_mutations=none",captured.getvalue())
        self.assertIn("candidate=not-observed runtime_use=not-verified host_mutations=none",captured.getvalue())
        obj=sdk.invocations[0][1]["create_instance_agent_command_details"]
        self.assertEqual(obj.kwargs["content"].kwargs["source"].kwargs["text"],hp.RUNTIME_OBSERVE_COMMAND)
        for changes in ({"output": marker+"\nUNTRUSTED"},{"code":None},{"code":False},{"output":marker.replace("tactics-api","other-api")},{"output":marker.splitlines()[0]},{"output":marker.replace("operator=nonroot","operator=root")},{"output":marker.replace("docker_socket=absent","docker_socket=/run/docker.sock")}):
            with self.subTest(changes=changes):
                bad=HostSDK(output=changes.get("output",marker),code=changes.get("code",0))
                out=io.StringIO()
                with redirect_stdout(out),self.assertRaises(cp.InventoryError):
                    hp.execute(bad,cp.config_from_env(bad,ENV),probe="runtime-observe")
                self.assertEqual(out.getvalue(),"")

    def test_runtime_observe_real_loopback_fixture_and_fails_closed_on_drift(self):
        import json
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_GET(self):
                server=self.server
                if self.path=="/api/ready":
                    raw=b'{"ok":true}' if server.mode!="numeric" else b'{"ok":1}'
                elif self.path=="/api/release":
                    server.count+=1
                    sha=("b" if server.mode=="drift" and server.count>1 else "a")*40
                    raw=json.dumps({"service":"tactics-api","environment":"staging","source_sha":sha}).encode()
                    if server.mode=="extra":raw=b'{"secret":"DO_NOT_PRINT"}'
                    if server.mode=="duplicate":raw=b'{"service":"tactics-api","service":"tactics-api","environment":"staging","source_sha":"'+b'a'*40+b'"}'
                    if server.mode=="redirect":
                        self.send_response(302);self.send_header("Location","/api/ready");self.end_headers();return
                else:
                    self.send_error(404);return
                self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        with HTTPServer(("127.0.0.1",0),Handler) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                command=hp.RUNTIME_OBSERVE_COMMAND.replace("18083",str(server.server_address[1]))
                for mode in ("ok","drift","numeric","extra","duplicate","redirect"):
                    server.count=0;server.mode=mode
                    p=subprocess.run(["sh","-c",command],capture_output=True,text=True,timeout=10)
                    if mode=="ok":
                        self.assertEqual(p.returncode,0,p.stderr)
                        self.assertIn("source_sha="+"a"*40,p.stdout)
                        self.assertEqual(server.count,2)
                        self.assertIn("operator=nonroot",p.stdout)
                        self.assertIn("runtime_use=not-verified",hp.observed_runtime_with_capability(p.stdout))
                    else:
                        self.assertNotEqual(p.returncode,0,mode)
                        self.assertEqual(p.stdout,"")
                        self.assertNotIn("DO_NOT_PRINT",p.stderr)
            finally:
                server.shutdown();thread.join(timeout=5)

    def test_rootless_metadata_is_never_runtime_authorization(self):
        marker = "SHADOWOPS_A1_STAGING_RUNTIME_OBSERVED service=tactics-api source_sha=" + "a"*40 + " ready=true\n"
        cap = "SHADOWOPS_A1_ROOTLESS_METADATA operator=nonroot docker=yes rootlesskit=yes podman=no uidmap=yes userns=yes docker_socket=absent podman_socket=absent"
        for text, expected in ((cap,"tools-only"),(cap.replace("docker_socket=absent","docker_socket=present"),"owned-socket-observed"),(cap.replace("docker_socket=absent","docker_socket=unsafe"),"unverified"),(cap.replace("userns=yes","userns=no"),"not-observed")):
            result = hp.observed_runtime_with_capability(marker+text)
            self.assertIn("candidate="+expected+" runtime_use=not-verified host_mutations=none",result)
        self.assertNotIn("docker.sock",hp.RUNTIME_OBSERVE_COMMAND.replace("'docker.sock'",""))
        self.assertNotIn("socket.connect",hp.RUNTIME_OBSERVE_COMMAND)
        self.assertNotIn("subprocess",hp.RUNTIME_OBSERVE_COMMAND)
        self.assertNotIn("sudo ",hp.RUNTIME_OBSERVE_COMMAND)
        self.assertLessEqual(len(hp.RUNTIME_OBSERVE_COMMAND.encode()),4096)

    def test_refuse_failed_or_missing_result(self):
        for change in ({"lifecycle": "FAILED"}, {"code": 1},
                       {"output": "untrusted output\\n"},
                       {"plugin": "STOPPED"}, {"shape": "VM.Standard.E4.Flex"}):
            with self.subTest(change=change):
                sdk = HostSDK(**change)
                with self.assertRaises(cp.InventoryError):
                    hp.execute(sdk, cp.config_from_env(sdk, ENV), pause=lambda _:None)
                if change.get("plugin") or change.get("shape"):
                    self.assertFalse(sdk.invocations)


    def test_wrapper_command_is_fixed_read_only_and_hashes_only_our_wrapper(self):
        hp.assert_command_safe(hp.WRAPPER_COMMAND)
        self.assertIn("helper=/usr/local/sbin/shadowops-chronicles-api", hp.WRAPPER_COMMAND)
        self.assertIn("sha256sum --", hp.WRAPPER_COMMAND)
        for forbidden in ("sudo", "docker ", "chmod ", "chown ", "install ",
                          "git ", "curl ", "rm ", "ssh ", "OCI_PRIVATE_KEY"):
            self.assertNotIn(forbidden, hp.WRAPPER_COMMAND)
        for unsafe in (hp.WRAPPER_COMMAND + "\necho extra",
                       hp.WRAPPER_COMMAND.replace("chronicles-api", "chess-studio"),
                       hp.WRAPPER_COMMAND.replace("sha256sum", "cat")):
            with self.assertRaises(cp.InventoryError):
                hp.assert_command_safe(unsafe)

    def test_wrapper_fixed_command_reports_safe_hash_missing_and_unsafe(self):
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root)
            wrapper = path / "wrapper"
            wrapper.write_text("synthetic trusted content")
            wrapper.chmod(0o755)
            command = hp.WRAPPER_COMMAND.replace(
                "helper=/usr/local/sbin/shadowops-chronicles-api",
                "helper=" + str(wrapper))
            stat = path / "stat"
            stat.write_text('#!/bin/sh\n'
                            'if [ "$2" = "%u" ]; then echo 0; else /usr/bin/stat "$@"; fi\n')
            stat.chmod(0o755)
            env = dict(os.environ, PATH=str(path) + os.pathsep + os.environ["PATH"])
            def observe():
                return subprocess.run(["sh", "-c", command], capture_output=True,
                                      text=True, env=env, check=False)
            good = observe()
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(good.stdout.strip(),
                             "CHRONICLES_API_WRAPPER_SHA256 " +
                             hashlib.sha256(wrapper.read_bytes()).hexdigest())
            wrapper.chmod(0o777)
            self.assertEqual(observe().stdout.strip(), "CHRONICLES_API_WRAPPER_UNSAFE")
            wrapper.unlink()
            self.assertEqual(observe().stdout.strip(), "CHRONICLES_API_WRAPPER_MISSING")
            wrapper.symlink_to(path / "absent")
            self.assertEqual(observe().stdout.strip(), "CHRONICLES_API_WRAPPER_UNSAFE")

    def test_wrapper_result_is_strict_and_does_not_echo_host_output(self):
        digest = "a" * 64
        self.assertEqual(hp.wrapper_verdict("CHRONICLES_API_WRAPPER_SHA256 " + digest + "\n",
                                            digest), "CHRONICLES_API_WRAPPER_CURRENT")
        self.assertEqual(hp.wrapper_verdict("CHRONICLES_API_WRAPPER_SHA256 " + "b" * 64 + "\n",
                                            digest), "CHRONICLES_API_WRAPPER_OUTDATED")
        for status in ("MISSING", "UNSAFE"):
            self.assertEqual(hp.wrapper_verdict("CHRONICLES_API_WRAPPER_" + status + "\n",
                                                digest), "CHRONICLES_API_WRAPPER_" + status)
        for bad in ("", "HOST_READY", "secret\nCHRONICLES_API_WRAPPER_SHA256 " + digest,
                    "CHRONICLES_API_WRAPPER_SHA256 " + digest + "\nextra",
                    "CHRONICLES_API_WRAPPER_SHA256 " + digest + " secret",
                    "CHRONICLES_API_WRAPPER_SHA256 " + "f" * 65):
            with self.subTest(text=bad[:50]), self.assertRaises(cp.InventoryError):
                hp.wrapper_verdict(bad, digest)
        for invalid in ("", "B" * 64, "0" * 63, "0" * 64 + "x"):
            with self.assertRaises(cp.InventoryError):
                hp.wrapper_verdict("CHRONICLES_API_WRAPPER_MISSING", invalid)

    def test_wrapper_uses_one_trusted_host_gate_and_no_raw_stdout(self):
        digest = "a" * 64
        sdk = HostSDK(output="CHRONICLES_API_WRAPPER_SHA256 " + digest + "\n")
        output = io.StringIO()
        with redirect_stdout(output):
            hp.execute(sdk, cp.config_from_env(sdk, ENV),
                       probe="wrapper", expected_digest=digest)
        self.assertEqual(output.getvalue().strip(), "CHRONICLES_API_WRAPPER_CURRENT")
        self.assertEqual([name for name, _ in sdk.observed],
                         ["validate", "list", "list", "plugin"])
        self.assertEqual(len(sdk.invocations), 2)
        command = sdk.invocations[0][1]["create_instance_agent_command_details"].kwargs
        self.assertEqual(command["content"].kwargs["source"].kwargs["text"], hp.WRAPPER_COMMAND)
        self.assertEqual(command["target"].kwargs["instance_id"], "instance-test")
        for change in ({"output": "CHRONICLES_API_WRAPPER_SHA256 " + "b" * 64},
                       {"output": "CHRONICLES_API_WRAPPER_MISSING"},
                       {"output": "CHRONICLES_API_WRAPPER_UNSAFE"},
                       {"output": "SECRET\nCHRONICLES_API_WRAPPER_SHA256 " + digest},
                       {"lifecycle": "FAILED"}, {"plugin": "STOPPED"}):
            with self.subTest(change=change):
                bad = HostSDK(**change)
                captured = io.StringIO()
                with redirect_stdout(captured), self.assertRaises(cp.InventoryError):
                    hp.execute(bad, cp.config_from_env(bad, ENV),
                               probe="wrapper", expected_digest=digest)
                self.assertNotIn("SECRET", captured.getvalue())
                if change.get("plugin"):
                    self.assertEqual(bad.invocations, [])

    def test_wrapper_needs_explicit_integer_zero_exit_code_for_current(self):
        digest = "a" * 64
        remote = "CHRONICLES_API_WRAPPER_SHA256 " + digest + "\n"
        for code in (None, False, True, "0", 0.0, 1, -1):
            with self.subTest(exit_code=repr(code)):
                sdk = HostSDK(code=code, output=remote)
                result = io.StringIO()
                with redirect_stdout(result), self.assertRaises(cp.InventoryError):
                    hp.execute(sdk, cp.config_from_env(sdk, ENV),
                               probe="wrapper", expected_digest=digest)
                self.assertEqual(result.getvalue(), "",
                                 "No CURRENT status without an attested zero exit code")
                self.assertEqual(len(sdk.invocations), 2)
        # OCI explicitly confirms exit_code=0: retain the passing path.
        sdk = HostSDK(code=0, output=remote)
        out = io.StringIO()
        with redirect_stdout(out):
            hp.execute(sdk, cp.config_from_env(sdk, ENV),
                       probe="wrapper", expected_digest=digest)
        self.assertEqual(out.getvalue().strip(), "CHRONICLES_API_WRAPPER_CURRENT")

    def test_legacy_host_readiness_keeps_missing_exit_code_compatibility(self):
        # This change must not make the preexisting host-readiness probe fail
        # against OCI results whose exit_code is absent.
        sdk = HostSDK(code=None, output=hp.HOST_READY + "\n")
        out = io.StringIO()
        with redirect_stdout(out):
            hp.execute(sdk, cp.config_from_env(sdk, ENV), probe="host")
        self.assertEqual(out.getvalue().strip(), hp.HOST_READY)

    def test_invalid_wrapper_arguments_are_rejected_before_oci_calls(self):
        for probe, digest in (("wrapper", ""), ("wrapper", "Z" * 64),
                              ("host", "a" * 64), ("random", "")):
            sdk = HostSDK()
            with self.subTest(probe=probe), self.assertRaises(cp.InventoryError):
                hp.execute(sdk, cp.config_from_env(sdk, ENV),
                           probe=probe, expected_digest=digest)
            self.assertEqual(sdk.invocations, [])

    def test_capacity_shell_outputs_only_validated_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            path=pathlib.Path(temp)
            fake=path/"uname"
            fake.write_text("#!/bin/sh\necho aarch64\n")
            fake.chmod(0o755)
            result=subprocess.run(["sh","-c",hp.CAPACITY_COMMAND],text=True,capture_output=True,
                                  env=dict(os.environ,PATH=str(path)+os.pathsep+os.environ["PATH"]))
            self.assertEqual(result.returncode,0)
            self.assertIn("production_admission=not-verified",hp.capacity_verdict(result.stdout))
            self.assertNotIn(str(path),result.stdout)

    def test_capacity_strict_and_fixed_single_observation(self):
        raw = ("SHADOWOPS_A1_CAPACITY_OBSERVED memory_total_mib=5930 "
               "memory_available_mib=4000 cpus=4 root_free_mib=23000 docker_free_mib=unknown")
        sdk = HostSDK(output=raw)
        out = io.StringIO()
        with redirect_stdout(out):
            hp.execute(sdk, cp.config_from_env(sdk, ENV), probe="capacity")
        self.assertIn("memory=above-review-floor storage=unverified production_admission=not-verified host_mutations=none", out.getvalue())
        cmd=sdk.invocations[0][1]["create_instance_agent_command_details"].kwargs
        self.assertEqual(cmd["content"].kwargs["source"].kwargs["text"],hp.CAPACITY_COMMAND)
        self.assertEqual(cmd["target"].kwargs["instance_id"],"instance-test")
        self.assertEqual(len(sdk.invocations),2)
        for forbidden in ("sudo", "docker inspect", "docker ps", "systemctl", "curl ", "ssh ", "secret"):
            self.assertNotIn(forbidden,hp.CAPACITY_COMMAND)
        hp.assert_command_safe(hp.CAPACITY_COMMAND)
        with self.assertRaises(cp.InventoryError):
            hp.assert_command_safe(hp.CAPACITY_COMMAND+"\n echo arbitrary")
        for bad in (raw+"\nINJECTED", raw.replace("4000","7000"),
                    raw.replace("cpus=4","cpus=0"), raw.replace("unknown","oops"),
                    raw.replace("4000","-1"), ""):
            with self.subTest(bad=bad[:40]), self.assertRaises(cp.InventoryError):
                hp.capacity_verdict(bad)
        self.assertIn("memory=below-review-floor storage=below-review-floor",hp.capacity_verdict(raw.replace("4000","500").replace("unknown","100")))
        self.assertIn("storage=above-review-floor",hp.capacity_verdict(raw.replace("unknown","20000")))
        for code in (None,False,"0",0.0,1):
            with self.subTest(code=code), self.assertRaises(cp.InventoryError):
                hp.execute(HostSDK(output=raw,code=code), cp.config_from_env(sdk,ENV), probe="capacity")

    def test_reject_arbitrary_remote_command(self):
        for value in ("sudo docker ps", hp.HOST_COMMAND + "\\nsudo id",
                      "docker compose up --detach", "", "echo token"):
            with self.subTest(value=value):
                with self.assertRaises(cp.InventoryError):
                    hp.assert_command_safe(value)


if __name__ == "__main__":
    unittest.main()
