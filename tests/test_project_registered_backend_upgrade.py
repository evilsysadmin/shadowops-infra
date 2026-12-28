"""Whole-policy host upgrade on temporary files, with real atomic exchange."""
import importlib.util
from pathlib import Path
import stat
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('registered_upgrade',ROOT/'host/upgrade-registered-backend.py')
u=importlib.util.module_from_spec(spec);spec.loader.exec_module(u)

def policy(source,tag):
    return (source,{name:(tag+name).encode() for name in u.r.MODULES},(tag+' wrapper').encode(),(tag+' sudoers').encode())
OLD,NEW=policy('a'*40,'old '),policy('b'*40,'new ')

class UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.work=tempfile.TemporaryDirectory();self.addCleanup(self.work.cleanup);root=Path(self.work.name)
        self.paths=(root/'library',root/'wrapper',root/'sudoers')
        temporary,candidate=u.stage(self.paths[0],OLD[0],OLD[1],OLD[2]);candidate.rename(self.paths[0]);temporary.rmdir()
        u.replace_file(self.paths[1],OLD[2],0o755);u.replace_file(self.paths[2],OLD[3],0o440)
    def check(self,path,mode=None,*,directory=False):
        info=path.lstat();u.require((stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode) and (mode is None or stat.S_IMODE(info.st_mode)==mode),'unsafe-path')
    def run_upgrade(self,**kw):
        return u.upgrade(self.paths,OLD,NEW,**{'check':self.check,'sudoers_ok':lambda data:True,**kw})
    def state(self):
        value,files=u.r.read_library(self.paths[0],check=self.check)
        return value['source_sha'],files,self.paths[1].read_bytes(),self.paths[2].read_bytes()
    def leftovers(self):return sorted(p.name for p in self.paths[0].parent.iterdir())
    def test_replaces_every_part_and_repeats_without_changes(self):
        self.assertEqual(self.run_upgrade(),'installed');self.assertEqual(self.state(),NEW)
        self.assertEqual(self.run_upgrade(),'already-installed');self.assertEqual(self.leftovers(),['library','sudoers','wrapper'])
    def test_unknown_installed_bytes_are_never_replaced(self):
        for path in (self.paths[1],self.paths[2],self.paths[0]/'project_onboarding.py'):
            before=path.read_bytes();mode=stat.S_IMODE(path.stat().st_mode);u.replace_file(path,b'edited by hand',mode)
            with self.assertRaisesRegex(u.r.Blocked,'installed-predecessor-unverified'):self.run_upgrade()
            self.assertEqual(path.read_bytes(),b'edited by hand');u.replace_file(path,before,mode)
        self.assertEqual(self.state(),OLD)
    def test_invalid_sudoers_stops_before_any_change(self):
        with self.assertRaisesRegex(u.r.Blocked,'sudoers-unverified'):self.run_upgrade(sudoers_ok=lambda data:False)
        self.assertEqual(self.state(),OLD)
    def test_late_failure_restores_all_three_parts(self):
        real=u.replace_file
        def failing(path,data,mode):
            if path==self.paths[2] and data==NEW[3]:raise OSError('disk')
            return real(path,data,mode)
        u.replace_file=failing
        try:
            with self.assertRaisesRegex(u.r.Blocked,'upgrade-blocked-rollback-verified'):self.run_upgrade()
        finally:u.replace_file=real
        self.assertEqual(self.state(),OLD);self.assertEqual(self.leftovers(),['library','sudoers','wrapper'])
    def test_unsupported_exchange_changes_nothing(self):
        def broken(a,b):raise u.r.Blocked('atomic-exchange-unavailable')
        with self.assertRaisesRegex(u.r.Blocked,'rollback-verified'):self.run_upgrade(swap=broken)
        self.assertEqual(self.state(),OLD)

if __name__=='__main__':unittest.main()
