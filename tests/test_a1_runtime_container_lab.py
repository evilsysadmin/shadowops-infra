"""Offline argument/ownership boundaries; the separate CI job runs real Docker."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import a1_runtime_container_lab as lab

A='sha256:'+'a'*64
B='sha256:'+'b'*64
CID='c'*64


class Fake(lab.Lab):
    def __init__(self):
        self.key='test-disposable-identifier'
        self.container='shadowops-a1-lab-'+self.key
        self.volume=self.container+'-data'
        self.images={'a':A,'b':B}
        self.owned_volume=True
        self.state=None
        self.owner=self.key
        self.calls=[]

    def current(self):return self.state
    def volume_owner(self):return self.owner
    def docker(self,*args,**kw):
        self.calls.append(args)
        if args[0]=='run':self.state=(CID,args[-1],True)
        if args[0]=='rm':self.state=None
        if args[:2]==('volume','rm'):self.owner=None
        if args[0]=='exec':return 'PILOT_CONTAINER_HEALTH '+'a'*40
        return ''


class ContainerLabBoundaries(unittest.TestCase):
    def test_refuse_non_hosted_runner(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(RuntimeError):lab.Lab()

    def test_fixed_isolated_container_invocation(self):
        f=Fake();f.start('a');args=f.calls[0]
        self.assertIn('--network=none',args)
        self.assertIn('--read-only',args)
        self.assertIn('--cap-drop=ALL',args)
        self.assertIn('--security-opt=no-new-privileges',args)
        self.assertIn('--user=65532:65532',args)
        self.assertIn('type=volume,source='+f.volume+',target=/data',args)
        self.assertEqual(args[-1],A)
        for forbidden in ('--privileged','--network=host','--publish','-p','--env','--volume','--pid=host'):
            self.assertNotIn(forbidden,args)
        self.assertEqual(f.calls[1],('exec',CID,'/usr/local/bin/python3','-I','-B','/app/container_probe.py','health'))

    def test_refuse_unapproved_target_and_volume_conflict(self):
        f=Fake()
        for invalid in ('other','latest','--privileged'):
            with self.assertRaises(RuntimeError):f.start(invalid)
        f.owner='other'
        with self.assertRaises(RuntimeError):f.start('a')
        self.assertEqual(f.calls,[])

    def test_refuse_existing_and_wrong_image_probe(self):
        f=Fake();f.state=(CID,B,True)
        with self.assertRaises(RuntimeError):f.start('a')
        with self.assertRaises(RuntimeError):f.probe('health','a')
        with self.assertRaises(RuntimeError):f.probe(' arbitrary','b')
        self.assertEqual(f.calls,[])

    def test_owned_volume_and_container_cleanup_only(self):
        f=Fake();f.state=(CID,A,True)
        f.cleanup()
        self.assertEqual(f.calls,[('stop','--time=3',CID),('rm',CID),('volume','rm',f.volume)])
        f=Fake();f.owner='other'
        with self.assertRaises(RuntimeError):f.cleanup()
        self.assertEqual(f.calls,[])

if __name__=='__main__':unittest.main()
