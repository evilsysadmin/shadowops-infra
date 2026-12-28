"""Fixed shared-gate host transport, local mirror with the actual six tests."""
import hashlib
import io
import os
from pathlib import Path
import sys
import unittest
from contextlib import redirect_stdout

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import a1_shared_gate_pilot_command as gate
import oci_control_plane as cp
import oci_host_probe as hp
import test_a1_runtime_pilot_command as mirror
from test_oci_host_probe import HostSDK, ENV

class SharedGatePilotTests(unittest.TestCase):
    def test_exact_published_files_and_closed_command(self):
        self.assertEqual(len(gate.SHARED_GATE_FILES),2)
        for path,size,digest in gate.SHARED_GATE_FILES:
            raw=(ROOT/path).read_bytes()
            self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(size,digest))
        self.assertLessEqual(len(gate.SHARED_GATE_COMMAND.encode()),4096)
        hp.assert_command_safe(gate.SHARED_GATE_COMMAND)
        for bad in (gate.SHARED_GATE_COMMAND+'\necho extra',gate.SHARED_GATE_COMMAND.replace(gate.SHARED_GATE_REVISION,'a'*40)):
            with self.assertRaises(cp.InventoryError):hp.assert_command_safe(bad)

    @unittest.skipIf(os.geteuid()==0,'actual pilot refuses root')
    def test_actual_six_tests_in_private_mirror_and_corrupt_source_fails(self):
        files={'/'+path:(ROOT/path).read_bytes() for path,_,_ in gate.SHARED_GATE_FILES}
        mirror.FixedPilotTests('test_pilot_result_refuses_untrusted_lines_and_wrong_revision').exercise_mirror(
            gate.SHARED_GATE_COMMAND,files,expected_tests=6)

    def test_exact_result_and_oci_attested_exit(self):
        marker=f'{gate.MARKER} revision={gate.SHARED_GATE_REVISION} tests=6 nonroot=true temp_cleanup=true'
        self.assertIn('runtime_admission=not-verified',hp.shared_gate_verdict(marker))
        sdk=HostSDK(output=marker)
        out=io.StringIO()
        with redirect_stdout(out):hp.execute(sdk,cp.config_from_env(sdk,ENV),probe='shared-gate-pilot')
        self.assertIn('host_mutations=temporary-fixture-only',out.getvalue())
        obj=sdk.invocations[0][1]['create_instance_agent_command_details']
        self.assertEqual(obj.kwargs['content'].kwargs['source'].kwargs['text'],gate.SHARED_GATE_COMMAND)
        for code,output in [(False,marker),(None,marker),(0,marker+'\nextra'),(0,marker.replace('tests=6','tests=5'))]:
            bad=HostSDK(output=output,code=code);out=io.StringIO()
            with redirect_stdout(out),self.assertRaises(cp.InventoryError):hp.execute(bad,cp.config_from_env(bad,ENV),probe='shared-gate-pilot')
            self.assertEqual(out.getvalue(),'')

if __name__=='__main__':unittest.main()
