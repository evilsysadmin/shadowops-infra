#!/usr/bin/env python3
"""Disposable two-file install transaction; no host paths, hooks or real imports.

Models the same durable intent/known-predecessor recovery used by the A1
runtime rehearsal, but a package can leave mixed file generations. Recovery
must prove every file belongs to that transaction before rolling back.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

import a1_runtime_reconcile as model
from a1_runtime_rehearsal import trusted_file, Busy

PREFIX = "shadowops-component-rehearsal-"
MARKER = b'{"mode":"component-install-simulation","schema":1}\n'
NAMES = ("wrapper.fixture", "policy.fixture")
PAIRS = {
    "a": {NAMES[0]: b"synthetic wrapper generation A\n", NAMES[1]: b"synthetic policy A\n"},
    "b": {NAMES[0]: b"synthetic wrapper generation B\n", NAMES[1]: b"synthetic policy B\n"},
    "c": {NAMES[0]: b"synthetic wrapper generation C\n", NAMES[1]: b"synthetic policy C\n"},
}
PHASES = {"prepared", "applying", "rolling-back", "committed", "rolled-back"}


def require(ok, reason):
    if not ok:
        raise model.Invalid(reason)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def fingerprints(generation):
    require(generation in PAIRS, "unknown-fixture-generation")
    return {name: digest(raw) for name, raw in PAIRS[generation].items()}


def journal(previous, candidate, phase):
    require(previous in PAIRS and candidate in PAIRS and previous < candidate
            and phase in PHASES, "invalid-fixture-transaction")
    lineage = {"previous": previous, "candidate": candidate,
               "previous_files": fingerprints(previous), "candidate_files": fingerprints(candidate)}
    return {**lineage, "transaction": digest(json.dumps(lineage, sort_keys=True).encode()), "phase": phase}


class Fixture:
    def __init__(self, path):
        path = Path(path).absolute()
        require(path.parent == Path(tempfile.gettempdir()).resolve() and
                path.name.startswith(PREFIX) and path.resolve() == path,
                "only-private-component-fixture")
        meta = path.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid() and stat.S_IMODE(meta.st_mode) == 0o700,
                "unsafe-fixture-directory")
        self.path = path
        require(self.read("marker") == MARKER, "not-component-fixture")

    @classmethod
    def create(cls):
        path = Path(tempfile.mkdtemp(prefix=PREFIX)).resolve()
        value = cls.__new__(cls)
        value.path = path
        value.write("marker", MARKER)
        for name, raw in PAIRS["a"].items():
            value.write(name, raw)
        return cls(path)

    def read(self, name, optional=False):
        require(name in (*NAMES, "marker", "journal"), "unknown-fixture-file")
        try:
            fd = os.open(self.path / name, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            if optional:
                return None
            raise model.Invalid("missing-fixture-file") from None
        with os.fdopen(fd, "rb") as stream:
            trusted_file(os.fstat(stream.fileno()))
            raw = stream.read(model.MAX_DOCUMENT+1)
        require(len(raw)<=model.MAX_DOCUMENT, "fixture-file-too-large")
        return raw

    def write(self, name, value, fault=lambda stage: None):
        require(name in (*NAMES,"marker","journal") and isinstance(value, bytes) and len(value)<=model.MAX_DOCUMENT,
                "unknown-fixture-file")
        target = self.path / name
        try:
            trusted_file(target.lstat())
        except FileNotFoundError:
            pass
        fd, tmp = tempfile.mkstemp(prefix=".pending-component-", dir=self.path)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            fault("before-replace:" + name)
            os.replace(tmp, target)
            fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            fault("after-replace:" + name)
        finally:
            try: os.unlink(tmp)
            except FileNotFoundError: pass

    @contextmanager
    def locked(self):
        fd = os.open(self.path/"lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            trusted_file(os.fstat(fd))
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError: raise Busy("component-fixture-lock-held") from None
            yield
        finally:
            os.close(fd)

    def read_journal(self):
        raw = self.read("journal", optional=True)
        if raw is None:
            return None
        try:
            row = json.loads(raw, object_pairs_hook=model.unique_pairs)
            require(row == journal(row["previous"],row["candidate"],row["phase"]), "invalid-component-journal")
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
            raise model.Invalid("invalid-component-journal") from None
        return row

    def record(self, previous, candidate, phase, fault):
        value = journal(previous,candidate,phase)
        self.write("journal", json.dumps(value,sort_keys=True,separators=(",",":")).encode()+b"\n",fault)
        fault("durable-phase:"+phase)
        return value

    def observed(self):
        return {name:digest(self.read(name)) for name in NAMES}

    def apply(self, candidate, *, validation=True, fault=lambda stage: None):
        """Apply an explicit newer synthetic generation; never replay a failed one."""
        require(candidate in PAIRS,"unknown-fixture-generation")
        with self.locked():
            row, observed = self.read_journal(), self.observed()
            if row:
                if row["phase"] not in ("committed","rolled-back"):
                    return "recovery-required"
                previous = row["candidate"] if row["phase"]=="committed" else row["previous"]
                require(observed==fingerprints(previous),"terminal-component-drift")
                if candidate==previous:
                    return "noop"
                if candidate<=row["candidate"]:
                    return "failed-or-stale-generation"
            else:
                previous="a"
                require(observed==fingerprints(previous),"unknown-component-predecessor")
                if candidate==previous:
                    return "noop"
            self.record(previous,candidate,"prepared",fault)
            self.record(previous,candidate,"applying",fault)
            for name in NAMES:
                require(digest(self.read(name))==fingerprints(previous)[name],"unexpected-file-drift")
                self.write(name,PAIRS[candidate][name],fault)
            require(self.observed()==fingerprints(candidate),"candidate-not-current")
            if validation is not True:
                return self.rollback(previous,candidate,fault)
            self.record(previous,candidate,"committed",fault)
            return "committed"

    def rollback(self, previous, candidate, fault):
        observed=self.observed()
        require(all(observed[name] in (fingerprints(previous)[name],fingerprints(candidate)[name])
                    for name in NAMES),"unknown-component-drift")
        self.record(previous,candidate,"rolling-back",fault)
        for name in NAMES:
            current=digest(self.read(name))
            require(current in (fingerprints(previous)[name],fingerprints(candidate)[name]),"unknown-component-drift")
            if current!=fingerprints(previous)[name]:
                self.write(name,PAIRS[previous][name],fault)
        require(self.observed()==fingerprints(previous),"rollback-not-current")
        self.record(previous,candidate,"rolled-back",fault)
        return "rolled-back"

    def recover(self, *, fault=lambda stage: None):
        with self.locked():
            row=self.read_journal()
            if row is None:
                require(self.observed()==fingerprints("a"),"unknown-component-predecessor")
                return "noop"
            previous,candidate,phase=row["previous"],row["candidate"],row["phase"]
            if phase in ("committed","rolled-back"):
                require(self.observed()==fingerprints(candidate if phase=="committed" else previous),
                        "terminal-component-drift")
                return "noop"
            if phase=="prepared":
                require(self.observed()==fingerprints(previous),"candidate-visible-before-applying")
            # No health/validation receipt is durable until commit. Even if
            # all new files exist, prefer verified predecessor, never replay.
            return self.rollback(previous,candidate,fault)
