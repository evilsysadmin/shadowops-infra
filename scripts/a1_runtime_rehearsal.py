#!/usr/bin/env python3
"""Local disposable journal rehearsal. No live service or host adapter.

The runtime and save are fixtures in a private temporary directory. Only the
unit tests inject process death. This is intentionally not an installed daemon,
root operator, service runner or authorization mechanism.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile

import a1_runtime_reconcile as model

PREFIX = "shadowops-a1-rehearsal-"
MARKER = {"mode": "simulation", "project": model.PILOT}
NAMES = frozenset({"marker.json", "journal.json", "runtime.json", "save.json"})


class Busy(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise model.Invalid(reason)


def trusted_file(info):
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
            "untrusted-fixture-file")


class Rehearsal:
    def __init__(self, path):
        path = Path(path).absolute()
        require(path.parent == Path(tempfile.gettempdir()).resolve()
                and path.name.startswith(PREFIX) and path.resolve() == path,
                "only-private-temporary-fixture")
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o700, "untrusted-fixture-directory")
        self.path = path
        require(self.read("marker.json") == MARKER, "not-rehearsal-fixture")

    @classmethod
    def create(cls, previous):
        model.release(previous)
        path = Path(tempfile.mkdtemp(prefix=PREFIX)).resolve()
        # The path is created exclusively by mkdtemp in the same private
        # temporary root accepted by __init__. Never initialize caller paths.
        fixture = cls.__new__(cls)
        fixture.path = path
        fixture.write("marker.json", MARKER)
        fixture.write("runtime.json", {"observed": {"release": previous, "health": "pass"}, "fixture_mutations": 0})
        fixture.write("save.json", {"synthetic_record": "unchanged-local-fixture", "sequence": 7})
        return cls(path)

    def read(self, name, optional=False):
        require(name in NAMES, "unknown-fixture-file")
        try:
            fd = os.open(self.path / name, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            if optional:
                return None
            raise model.Invalid("missing-fixture-file") from None
        with os.fdopen(fd, "rb") as f:
            trusted_file(os.fstat(f.fileno()))
            raw = f.read(model.MAX_DOCUMENT + 1)
        require(len(raw) <= model.MAX_DOCUMENT, "fixture-file-too-large")
        try:
            return json.loads(raw, object_pairs_hook=model.unique_pairs)
        except (ValueError, UnicodeError, RecursionError):
            raise model.Invalid("invalid-fixture-json") from None

    def write(self, name, value, fault=lambda stage: None):
        require(name in NAMES, "unknown-fixture-file")
        target = self.path / name
        try:
            trusted_file(target.lstat())
        except FileNotFoundError:
            pass
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        require(len(raw) <= model.MAX_DOCUMENT, "fixture-file-too-large")
        fd, tmp = tempfile.mkstemp(prefix=".pending-", dir=self.path)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            fault("synced-before-replace:" + name)
            os.replace(tmp, target)
            directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass

    @contextmanager
    def locked(self):
        fd = os.open(self.path / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            trusted_file(os.fstat(fd))
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Busy("fixture-lock-held") from None
            yield
        finally:
            os.close(fd)

    def observe(self):
        value = self.read("runtime.json")
        model.exact(value, {"observed", "fixture_mutations"})
        require(type(value["fixture_mutations"]) is int and value["fixture_mutations"] >= 0,
                "invalid-fixture-counter")
        return value

    def next(self, desired, evidence, *, fault=lambda stage: None):
        """One fixed local fixture transition while holding the fixture lock."""
        with self.locked():
            runtime = self.observe()
            journal = self.read("journal.json", optional=True)
            plan = model.plan(desired, runtime["observed"], journal, evidence)
            action = plan["action"]
            if action == "prepare-journal":
                journal = {"transaction": plan["transaction"], "candidate": desired["candidate"],
                           "previous": desired["expected_previous"], "phase": "prepared"}
                self.write("journal.json", journal, fault)
            elif action in ("prepare-apply", "prepare-rollback"):
                phase, pair = (("applying", "candidate") if action == "prepare-apply"
                               else ("rolling-back", "previous"))
                self.write("journal.json", {**journal, "phase": phase}, fault)
                fault("durable-intent:" + phase)
                self.write("runtime.json", {"observed": {"release": journal[pair], "health": "pass"},
                                            "fixture_mutations": runtime["fixture_mutations"] + 1}, fault)
                fault("durable-fixture:" + phase)
            elif action in ("record-commit", "record-rollback"):
                self.write("journal.json", {**journal, "phase": "committed" if action == "record-commit" else "rolled-back"}, fault)
            return plan
