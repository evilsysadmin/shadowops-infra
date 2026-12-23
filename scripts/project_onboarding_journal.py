"""Private workstation journal for interrupted staging onboarding requests."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
from contextlib import contextmanager


class JournalError(ValueError):
    pass


def state_directory():
    return Path.home() / ".shadowops-onboarding"


def _project(project):
    if (not isinstance(project, str) or len(project) > 128
            or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", project)):
        raise JournalError("Invalid onboarding journal target")


def _private_file(fd):
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
            or stat.S_IMODE(st.st_mode) & 0o077 or st.st_nlink != 1):
        raise JournalError("Unsafe onboarding journal file")


class Session:
    def __init__(self, directory, project):
        self.directory = directory
        self.project = project
        self.name = project + ".json"

    def read(self):
        try:
            fd = os.open(self.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.directory)
        except FileNotFoundError:
            return None
        try:
            _private_file(fd)
            raw = os.read(fd, 4097)
        finally:
            os.close(fd)
        if len(raw) > 4096:
            raise JournalError("Invalid onboarding journal")
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeError):
            raise JournalError("Invalid onboarding journal") from None
        if (not isinstance(data, dict) or data.get("project") != self.project
                or not isinstance(data.get("request_id"), str)
                or not re.fullmatch(r"[a-f0-9]{32}", data["request_id"])):
            raise JournalError("Invalid onboarding journal")
        source_ok = (isinstance(data.get("source_sha"), str)
                     and re.fullmatch(r"[a-f0-9]{40}", data["source_sha"]) is not None)
        legacy = (set(data) == {"version", "project", "phase", "source_sha", "request_id"}
                  and type(data["version"]) is int and data["version"] == 1 and self.project == "pawn-action"
                  and source_ok
                  and data["phase"] in ("bootstrap-unknown", "custody-unknown", "identity-unknown", "release-unknown"))
        registered = (set(data) == {"version", "project", "phase", "source_sha", "request_id", "infra_sha"}
                      and type(data["version"]) is int and data["version"] == 2 and self.project != "pawn-action"
                      and source_ok
                      and data["phase"] in ("pages-unknown", "pages-ready", "holding-unknown", "holding-ready")
                      and isinstance(data["infra_sha"], str)
                      and re.fullmatch(r"[a-f0-9]{40}", data["infra_sha"]))
        tactical = (set(data) == {"version", "project", "phase", "request_id", "infra_sha"}
                    and type(data["version"]) is int and data["version"] == 4
                    and self.project == "tactical-shadowops" and data["phase"] == "reconcile-unknown"
                    and isinstance(data["infra_sha"], str)
                    and re.fullmatch(r"[a-f0-9]{40}", data["infra_sha"]))
        football = (set(data) == {"version", "project", "phase", "request_id", "infra_sha"}
                    and type(data["version"]) is int and data["version"] == 5
                    and self.project == "football-of-matthias" and data["phase"] == "reconcile-unknown"
                    and isinstance(data["infra_sha"], str)
                    and re.fullmatch(r"[a-f0-9]{40}", data["infra_sha"]))
        domain = (set(data) == {"version", "project", "phase", "source_sha", "request_id", "infra_sha",
                                "holding_sha", "holding_request_id"}
                  and type(data["version"]) is int and data["version"] == 3 and self.project != "pawn-action"
                  and source_ok
                  and data["phase"] in ("domain-unknown", "domain-ready")
                  and isinstance(data["infra_sha"], str) and re.fullmatch(r"[a-f0-9]{40}", data["infra_sha"])
                  and isinstance(data["holding_sha"], str) and re.fullmatch(r"[a-f0-9]{40}", data["holding_sha"])
                  and isinstance(data["holding_request_id"], str) and re.fullmatch(r"[a-f0-9]{32}", data["holding_request_id"]))
        if not (legacy or registered or domain or tactical or football):
            raise JournalError("Invalid onboarding journal")
        return data

    def write(self, data):
        raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
        name = ".tmp-" + secrets.token_hex(16)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=self.directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.name, src_dir_fd=self.directory, dst_dir_fd=self.directory)
            os.fsync(self.directory)
        except BaseException:
            try:
                os.unlink(name, dir_fd=self.directory)
            except FileNotFoundError:
                pass
            raise

    def clear(self):
        os.unlink(self.name, dir_fd=self.directory)
        os.fsync(self.directory)


def observe(project):
    """Read an existing journal without creating directories, locks or files.

    Writes replace the journal atomically, so this is a point-in-time
    observation and does not authorize another operation.
    """
    _project(project)
    try:
        directory = os.open(state_directory(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(directory)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise JournalError("Unsafe onboarding journal directory")
        return Session(directory, project).read()
    finally:
        os.close(directory)


@contextmanager
def session(project):
    _project(project)
    path = state_directory()
    path.mkdir(mode=0o700, exist_ok=True)
    # Persist the directory entry before any external operation can start.
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(directory)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise JournalError("Unsafe onboarding journal directory")
        fd = os.open(project + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600,
                     dir_fd=directory)
        try:
            _private_file(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise JournalError("Onboarding already running") from None
            yield Session(directory, project)
        finally:
            os.close(fd)
    finally:
        os.close(directory)
