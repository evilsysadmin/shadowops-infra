#!/usr/bin/env python3
"""Bounded real Docker lifecycle proof: CI-hosted disposable fixtures ONLY.

No OCI, production, Vault, registry credentials, host mounts or published ports.
No external CLI parameters, arbitrary Docker args, image tags or project names.
The local image IDs are not signed registry manifest attestations. Deliberately
not an A1-installed executor, and never an admission for real game services.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

import a1_runtime_reconcile as model
from a1_runtime_rehearsal import Rehearsal

ROOT=Path(__file__).resolve().parents[1]
CONTEXT=ROOT/'tests/fixtures/a1-runtime'
IID=re.compile(r'sha256:[0-9a-f]{64}\Z')
CID=re.compile(r'[0-9a-f]{64}\Z')
LABEL='io.shadowops.runtime-lab'
DOCKER='/usr/bin/docker'


def require(condition,reason):
    if not condition:raise RuntimeError(reason)


class Lab:
    def __init__(self):
        require(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted','only-github-hosted-ci-lab')
        self.key=secrets.token_hex(10)
        self.container='shadowops-a1-lab-'+self.key
        self.volume=self.container+'-data'
        self.images={}
        self.owned_volume=False

    def docker(self,*args,allow_missing=False,timeout=30):
        result=subprocess.run([DOCKER,'--host','unix:///var/run/docker.sock',*args],capture_output=True,text=True,timeout=timeout,
                              env={'PATH':'/usr/bin:/bin','HOME':os.environ.get('RUNNER_TEMP','/tmp'),'LANG':'C.UTF-8'})
        if allow_missing and result.returncode!=0:
            require('no such' in result.stderr.lower() or 'not found' in result.stderr.lower(),'ambiguous-docker-inspection')
            return None
        require(result.returncode==0 and (args[0]=='build' or len(result.stdout)<=4096),'docker-operation-blocked')
        return result.stdout.strip()

    def build(self,variant):
        require(variant in ('a','b') and variant not in self.images,'invalid-image-variant')
        with tempfile.TemporaryDirectory() as tmp:
            iid=Path(tmp)/'iid'
            self.docker('build','--iidfile',str(iid),'--build-arg','PILOT_VARIANT='+variant,str(CONTEXT),timeout=300)
            image=iid.read_text().strip()
        require(IID.fullmatch(image),'invalid-image-id')
        actual=self.docker('image','inspect','--format','{{.Id}}|{{index .Config.Labels "io.shadowops.runtime-fixture"}}|{{index .Config.Labels "io.shadowops.runtime-fixture.variant"}}|{{.Config.User}}',image)
        require(actual==image+'|true|'+variant+'|65532:65532','unapproved-fixture-image')
        self.images[variant]=image
        return image

    def volume_owner(self):
        return self.docker('volume','inspect','--format','{{index .Labels "'+LABEL+'"}}',self.volume,allow_missing=True)

    def create_volume(self):
        require(self.volume_owner() is None,'volume-name-conflict')
        self.docker('volume','create','--label',LABEL+'='+self.key,self.volume)
        require(self.volume_owner()==self.key,'volume-ownership-unverified')
        self.owned_volume=True

    def current(self):
        result=self.docker('container','inspect','--format','{{.Id}}|{{index .Config.Labels "'+LABEL+'"}}|{{.Image}}|{{.State.Running}}',self.container,allow_missing=True)
        if result is None:return None
        cid,key,image,running=result.split('|')
        require(CID.fullmatch(cid) and key==self.key and image in self.images.values() and running in ('true','false'),'unowned-or-unapproved-container')
        return cid,image,running=='true'

    def start(self,variant):
        require(variant in self.images and self.current() is None and self.owned_volume and self.volume_owner()==self.key,'start-admission-blocked')
        image=self.images[variant]
        # No registry pulls, external network/host ports, host bind mounts,
        # secrets, privileged flags or arbitrary container commands.
        self.docker('run','--detach','--pull=never','--name',self.container,'--label',LABEL+'='+self.key,
                    '--network=none','--read-only','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=16m',
                    '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=32','--memory=128m','--cpus=0.25',
                    '--user=65532:65532','--mount','type=volume,source='+self.volume+',target=/data',image)
        state=self.current()
        require(state is not None and state[1]==image and state[2],'start-observation-mismatch')
        for _ in range(20):
            try:
                self.probe('health',variant)
                return
            except RuntimeError:time.sleep(.25)
        raise RuntimeError('fixture-readiness-unverified')

    def probe(self,verb,variant):
        require(verb in ('health','write-a','check-a','fail-journey','write-after-rollback','check-after-rollback'),'unknown-fixed-probe')
        state=self.current()
        require(state is not None and state[1]==self.images[variant] and state[2],'probe-identity-mismatch')
        result=self.docker('exec',state[0],'/usr/local/bin/python3','-I','-B','/app/container_probe.py',verb)
        expected='PILOT_CONTAINER_HEALTH '+variant*40 if verb=='health' else 'PILOT_CONTAINER_JOURNEY '+verb
        require(result==expected,'fixture-probe-unverified')

    def stop(self):
        state=self.current()
        if state is None:return
        if state[2]:self.docker('stop','--time=3',state[0])
        self.docker('rm',state[0])
        require(self.current() is None,'remove-unverified')

    def cleanup(self):
        self.stop()
        if self.owned_volume:
            require(self.volume_owner()==self.key,'volume-cleanup-ownership-unverified')
            self.docker('volume','rm',self.volume)
            require(self.volume_owner() is None,'volume-cleanup-unverified')


def release(variant,image):
    return {'generation':1 if variant=='a' else 2,'source_sha':variant*40,'image_digest':image,'contract_digest':'sha256:'+'f'*64}

def receipt(release,result='pass'):return {'release':release,'result':result}

def run(lab=None):
    lab=Lab() if lab is None else lab
    journal_store=None
    try:
        a,b=release('a',lab.build('a')),release('b',lab.build('b'))
        require(a['image_digest']!=b['image_digest'],'same-image')
        print('A1_CONTAINER_LAB_IMAGES_VERIFIED',flush=True)
        journal_store=Rehearsal.create(a)
        desired={'schema':1,'mode':'simulation','environment':'staging','project':model.PILOT,'candidate':b,'expected_previous':a}
        evidence={'admission':receipt(b),'predecessor':receipt(a),'backup':receipt(a),'host_budget':receipt(b),'journey':None,'rollback_image':receipt(a),'rollback_journey':None}
        # These are disposable CI fixture evidence, not signed registry, backup
        # or shared-host admission. Real observations below bind image ID + HTTP.
        def plan(variant,expected):
            state=lab.current();rel=a if variant=='a' else b
            require(state is not None and state[1]==rel['image_digest'] and state[2],'observed-image-mismatch')
            lab.probe('health',variant)
            p=model.plan(desired,{'release':rel,'health':'pass'},journal_store.read('journal.json',optional=True),evidence)
            require(p['action']==expected and p['mutation_authorized'] is False,'unexpected-planner-action')
            return p
        lab.create_volume();lab.start('a');lab.probe('write-a','a');lab.probe('check-a','a')
        print('A1_CONTAINER_LAB_PREDECESSOR_JOURNEY_OK',flush=True)
        with journal_store.locked():
            p=plan('a','prepare-journal')
            j={'transaction':p['transaction'],'candidate':b,'previous':a,'phase':'prepared'}
            journal_store.write('journal.json',j);plan('a','prepare-apply')
            j['phase']='applying';journal_store.write('journal.json',j)
            lab.stop();lab.start('b');lab.probe('fail-journey','b')
            print('A1_CONTAINER_LAB_CANDIDATE_HEALTHY_JOURNEY_FAILED',flush=True)
            evidence['journey']=receipt(b,'fail');plan('b','prepare-rollback')
            j['phase']='rolling-back';journal_store.write('journal.json',j)
            lab.stop();lab.start('a');lab.probe('check-a','a')
            evidence['rollback_journey']=receipt(a);plan('a','record-rollback')
            j['phase']='rolled-back';journal_store.write('journal.json',j);plan('a','hold')
            lab.probe('write-after-rollback','a');lab.probe('check-after-rollback','a')
    finally:
        lab.cleanup()
        if journal_store:
            import shutil
            shutil.rmtree(journal_store.path)
    print('A1_CONTAINER_LAB_OK immutable_local_images=2 rollback=verified fixture_checkpoint=preserved fixture_isolation=verified network=none cleanup=verified staging_admission=false')


if __name__=='__main__':
    try: run()
    except Exception:
        print('A1_CONTAINER_LAB_BLOCKED',file=sys.stderr)
        raise SystemExit(1) from None
