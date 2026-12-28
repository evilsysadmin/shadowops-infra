"""Metadata-only OCI census; fixture paths, no actual host reads or OCI calls."""
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import a1_fleet_census as p
import oci_control_plane as cp
import oci_host_probe as hp
from test_oci_host_probe import HostSDK, ENV


def fixture():
    return {'schema':1,'operator':'nonroot','wrappers':dict.fromkeys(p.WRAPPERS,'root-file'),
        'locks':dict.fromkeys(p.LOCKS,'root-file'),'relations':dict.fromkeys(p.PAIRS,'distinct'),
        'units':dict.fromkeys(p.UNITS,'active')}


class CensusTest(unittest.TestCase):
    def test_exact_finite_receipt_never_grants_admission(self):
        row=fixture()
        verdict=p.classify(json.dumps(row))
        self.assertIn('runtime_admission=not-verified',verdict)
        self.assertIn('host_mutations=none',verdict)
        self.assertNotIn('/var/lib',verdict)
        for field,value in [('operator','root'),('schema',True),('locks',{}),('units',dict.fromkeys(p.UNITS,'secret'))]:
            with self.subTest(field=field),self.assertRaises(ValueError):
                p.classify(json.dumps({**row,field:value}))
        for raw in ('{"schema":1,"schema":1}', json.dumps(row)+'\nsecret', 'a'*4097):
            with self.assertRaises(ValueError):p.classify(raw)
        impossible=fixture()
        impossible['relations']['chess-vs-chronicles']='same'
        impossible['relations']['chess-vs-registered']='same'
        with self.assertRaises(ValueError):p.classify(json.dumps(impossible))
        row['locks']['chess']='unknown'
        with self.assertRaises(ValueError):p.classify(json.dumps(row))
        for key in p.PAIRS:
            if key.startswith('chess-'):row['relations'][key]='unknown'
        self.assertIn('"chess":"unknown"',p.classify(json.dumps(row)))

    def test_fixed_host_script_only_stats_allowlisted_paths_and_unit_state(self):
        def info(mode,ino=1,uid=0,nlink=1):return SimpleNamespace(st_mode=mode,st_uid=uid,st_nlink=nlink,st_dev=1,st_ino=ino)
        paths=set(p.WRAPPERS.values())|set(p.LOCKS.values())
        parents={str(x) for path in paths for x in Path(path).parents}
        allowed=paths|parents
        def lstat(path):
            path=str(path)
            self.assertIn(path,allowed)
            if path==p.LOCKS['identity']:raise PermissionError()
            if path==p.WRAPPERS['chess']:return info(stat.S_IFLNK|0o777)
            if path==p.LOCKS['registered']:return info(stat.S_IFREG|0o600,ino=42)
            if path==p.LOCKS['chronicles']:return info(stat.S_IFREG|0o600,ino=42)
            if path in paths:return info(stat.S_IFREG|0o755,ino=10)
            return info(stat.S_IFDIR|0o755)
        def run(args,**kw):
            self.assertEqual(args[:5],['/usr/bin/systemctl','show','--no-pager','--property=LoadState','--property=ActiveState'])
            self.assertIn(args[-1],p.UNITS.values())
            self.assertEqual(kw,{'capture_output':True,'timeout':5})
            if args[-1]==p.UNITS['identity-backup']:return SimpleNamespace(stdout=b'LoadState=not-found\nActiveState=inactive\n',returncode=1)
            return SimpleNamespace(stdout=b'LoadState=loaded\nActiveState=active\n',returncode=0)
        out=io.StringIO()
        with patch('os.geteuid',return_value=1001),patch('os.lstat',side_effect=lstat),patch('subprocess.run',side_effect=run),redirect_stdout(out):
            exec(compile(p.HOST_BODY,'census-body','exec'),{'WRAPPERS':p.WRAPPERS,'LOCKS':p.LOCKS,'UNITS':p.UNITS})
        row=json.loads(out.getvalue())
        self.assertEqual(row['wrappers']['chess'],'unsafe')
        self.assertEqual(row['locks']['identity'],'unknown')
        self.assertEqual(row['relations']['chronicles-vs-registered'],'same')
        self.assertEqual(row['relations']['chess-vs-identity'],'unknown')
        self.assertEqual(row['units']['identity-backup'],'absent')
        p.classify(out.getvalue())
        with patch('os.geteuid',return_value=0),self.assertRaises(SystemExit):
            exec(compile(p.HOST_BODY,'census-body','exec'),{})

    def test_oci_uses_only_fixed_probe_and_attested_zero(self):
        marker=json.dumps(fixture())
        sdk=HostSDK(output=marker)
        out=io.StringIO()
        with redirect_stdout(out):hp.execute(sdk,cp.config_from_env(sdk,ENV),probe='fleet-census')
        self.assertIn('SHADOWOPS_A1_FLEET_CENSUS',out.getvalue())
        obj=sdk.invocations[0][1]['create_instance_agent_command_details']
        self.assertEqual(obj.kwargs['content'].kwargs['source'].kwargs['text'],p.COMMAND)
        self.assertLessEqual(len(p.COMMAND.encode()),4096)
        with self.assertRaises(cp.InventoryError):hp.assert_command_safe(p.COMMAND+'\necho unsafe')
        for code,output in [(False,marker),(None,marker),(0,marker+'\nraw private data')]:
            bad=HostSDK(output=output,code=code)
            out=io.StringIO()
            with redirect_stdout(out),self.assertRaises(cp.InventoryError):hp.execute(bad,cp.config_from_env(bad,ENV),probe='fleet-census')
            self.assertEqual(out.getvalue(),'')

if __name__=='__main__':unittest.main()
