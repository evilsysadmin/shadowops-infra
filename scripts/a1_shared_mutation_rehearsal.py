#!/usr/bin/env python3
"""Disposable cross-publisher admission rehearsal; never a host controller.

A shared kernel lock serializes independent publishers. Durable active intent
survives a process death and blocks a different publisher until exact recovery.
No live path, service, network, credentials, Docker or production is admitted.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile

PREFIX='shadowops-a1-shared-gate-'
LANES=('chess-fixture','registered-fixture')
PHASES=('prepared','applying')
TERMINAL=('committed','rolled-back')
MAX_BYTES=4096

class Blocked(ValueError):pass
class Busy(RuntimeError):pass

def require(ok,reason):
    if not ok:raise Blocked(reason)

def integer(v):return type(v) is int and 0<v<=2**53-1

def unique(pairs):
    value={}
    for key,item in pairs:
        require(key not in value,'duplicate-journal-key')
        value[key]=item
    return value

def trusted(info,mode,directory=False):
    require(info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==mode
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1),
            'untrusted-private-fixture')

class Gate:
    def __init__(self,path):
        self.path=Path(path).absolute()
        require(self.path.parent==Path(tempfile.gettempdir()).resolve() and self.path.name.startswith(PREFIX)
                and self.path.resolve()==self.path,'only-disposable-private-fixture')
        trusted(self.path.lstat(),0o700,True)
        self.directory=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            trusted(os.fstat(self.directory),0o700,True)
            self.load()
        except Exception:
            os.close(self.directory);raise

    @classmethod
    def create(cls):
        path=Path(tempfile.mkdtemp(prefix=PREFIX)).resolve()
        # Only a newly-created private fixture can be initialized. Missing or
        # malformed journals in an existing directory are never regenerated.
        fd=os.open(path/'journal.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(json.dumps({'schema':1,'active':None,'terminal':dict.fromkeys(LANES)},sort_keys=True).encode()+b'\n')
            f.flush();os.fsync(f.fileno())
        d=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
        return cls(path)

    def close(self):os.close(self.directory)

    def load(self):
        fd=os.open('journal.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.directory)
        with os.fdopen(fd,'rb') as f:
            trusted(os.fstat(f.fileno()),0o600);raw=f.read(MAX_BYTES+1)
        require(len(raw)<=MAX_BYTES,'journal-size')
        value=json.loads(raw,object_pairs_hook=unique)
        require(isinstance(value,dict) and set(value)=={'schema','active','terminal'} and type(value['schema']) is int and value['schema']==1,
                'invalid-journal')
        terminal=value['terminal'];require(isinstance(terminal,dict) and set(terminal)==set(LANES),'invalid-terminal-map')
        for last in terminal.values():
            require(last is None or isinstance(last,dict) and set(last)=={'generation','result'} and integer(last['generation']) and last['result'] in TERMINAL,
                    'invalid-terminal-receipt')
        a=value['active']
        if a is not None:
            require(isinstance(a,dict) and set(a)=={'lane','generation','phase'} and a['lane'] in LANES and integer(a['generation']) and a['phase'] in PHASES,'invalid-active-intent')
            last=terminal[a['lane']];require(last is None or a['generation']>last['generation'],'stale-active-intent')
        return value

    def _save(self,value):
        # Unique temporary file and atomic directory-relative rename. A kill
        # before replacement leaves the previously fsynced intent authoritative.
        raw=json.dumps(value,sort_keys=True,separators=(',',':')).encode()+b'\n'
        require(len(raw)<=MAX_BYTES,'journal-size')
        fd,name=tempfile.mkstemp(prefix='.pending-',dir=self.path)
        name=Path(name).name
        try:
            with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(name,'journal.json',src_dir_fd=self.directory,dst_dir_fd=self.directory)
            os.fsync(self.directory)
        finally:
            try:os.unlink(name,dir_fd=self.directory)
            except FileNotFoundError:pass

    @contextmanager
    def held(self):
        fd=os.open('global.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.directory)
        try:
            trusted(os.fstat(fd),0o600)
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise Busy('shared-gate-busy') from None
            lease=Lease(self)
            try:yield lease
            finally:lease.valid=False
        finally:os.close(fd)

class Lease:
    def __init__(self,gate):self.gate=gate;self.valid=True;self.prepared=None;self.applied=None
    def validate(self,lane,generation):
        require(self.valid,"lease-not-held")
        require(lane in LANES and integer(generation),"only-fixed-fixture-lane")
    def begin(self,lane,generation):
        self.validate(lane,generation);data=self.gate.load();active=data['active'];last=data['terminal'][lane]
        if active is not None:return 'recover-first'
        if last is not None and generation<=last['generation']:return 'terminal-or-stale'
        data['active']={'lane':lane,'generation':generation,'phase':'prepared'}
        self.gate._save(data);self.prepared=(lane,generation);return 'prepared'
    def applying(self,lane,generation):
        self.validate(lane,generation);data=self.gate.load()
        require(self.prepared==(lane,generation) and data['active']=={'lane':lane,'generation':generation,'phase':'prepared'},'wrong-or-recovered-intent-no-replay')
        data['active']['phase']='applying';self.gate._save(data);self.applied=(lane,generation)
    def _terminal(self,lane,generation,receipt,*,recovery):
        self.validate(lane,generation);data=self.gate.load();active=data['active']
        require(active is not None and active['lane']==lane and active['generation']==generation,'wrong-or-unknown-intent')
        require(recovery or self.applied==(lane,generation) and active['phase']=='applying','wrong-or-recovered-intent-no-replay')
        require(isinstance(receipt,dict) and set(receipt)=={'lane','generation','outcome','observation','fixture_verified'}
                and receipt['lane']==lane and type(receipt['generation']) is int and receipt['generation']==generation
                and receipt['outcome'] in TERMINAL and receipt['fixture_verified'] is True
                and receipt['observation']==('exact-candidate' if receipt['outcome']=='committed' else 'exact-predecessor'),
                'exact-fixture-terminal-receipt-required')
        # A recovered prepared intent was never allowed to mutate. Only
        # observation of the exact predecessor may clear it, not replay.
        require(active['phase']=='applying' or receipt['outcome']=='rolled-back','prepared-intent-cannot-commit')
        data['terminal'][lane]={'generation':generation,'result':receipt['outcome']};data['active']=None
        self.gate._save(data);self.prepared=None;self.applied=None
    def finish(self,lane,generation,receipt):self._terminal(lane,generation,receipt,recovery=False)
    def recover(self,lane,generation,receipt):self._terminal(lane,generation,receipt,recovery=True)
