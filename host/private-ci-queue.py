#!/usr/bin/env python3
"""Local durable capacity ledger. No dispatch, provisioning or credentials."""
import argparse
import contextlib
import json
import os
import pathlib
import re
import secrets
import sqlite3
import stat
import sys
import time

RECIPES = {
    "gapforge-canary-v1": ("nullforgeops/gapforge", "gapforge-ci-canary", False),
    "shadowops-canary-v1": ("evilsysadmin/shadowops-ci", "shadowops-ci-canary", False),
    "chess-frontend-v1": ("evilsysadmin/shadowops-ci", "shadowops-ci-canary", True),
}
MAX_QUEUED = 64
MAX_RECORDS = 2048
LEASE_SECONDS = 3600
ACTIVE = ("leased", "cleanup-required")


def validate_intent(recipe, sha):
    if recipe not in RECIPES:
        raise ValueError("Unknown recipe")
    if RECIPES[recipe][2]:
        if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise ValueError("Full reviewed source SHA required")
    elif sha is not None:
        raise ValueError("Canary does not accept a source SHA")


class Queue:
    def __init__(self, path, clock=time.time):
        self.path = pathlib.Path(path).absolute()
        self.clock = clock

    @contextlib.contextmanager
    def transaction(self):
        # The ledger is operator-owned and must not be writable by job guests.
        parent = self.path.parent
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077):
            raise ValueError("Use an existing private operator-owned directory (0700)")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise ValueError("Unsafe ledger file")
        finally:
            os.close(fd)
        con = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        con.row_factory = sqlite3.Row
        try:
            con.execute("BEGIN IMMEDIATE")
            version = con.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                if con.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchone():
                    raise ValueError("Refusing unknown database schema")
                con.execute("""
                    CREATE TABLE jobs(
                        id INTEGER PRIMARY KEY,
                        recipe TEXT NOT NULL, sha TEXT NOT NULL,
                        state TEXT NOT NULL CHECK(state IN
                            ('queued','leased','cleanup-required','finished','cancelled')),
                        created INTEGER NOT NULL,
                        lease TEXT, deadline INTEGER,
                        outcome TEXT CHECK(outcome IN ('success','failure','unknown')),
                        CHECK((state IN ('leased','cleanup-required','finished')
                               AND lease IS NOT NULL AND deadline IS NOT NULL)
                              OR (state IN ('queued','cancelled')
                               AND lease IS NULL AND deadline IS NULL)),
                        CHECK((state IN ('cleanup-required','finished') AND outcome IS NOT NULL)
                              OR (state NOT IN ('cleanup-required','finished') AND outcome IS NULL))
                    )
                """)
                con.execute("CREATE UNIQUE INDEX one_slot ON jobs((1)) WHERE state IN ('leased','cleanup-required')")
                con.execute("CREATE UNIQUE INDEX one_intent ON jobs(recipe,sha) WHERE state IN ('queued','leased','cleanup-required')")
                con.execute("PRAGMA user_version=1")
            elif version != 1:
                raise ValueError("Unsupported ledger schema")
            yield con
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()

    def now(self):
        return int(self.clock())

    @staticmethod
    def row(con, job_id):
        row = con.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            raise ValueError("Unknown job")
        result = dict(row)
        destination, label, _ = RECIPES[result["recipe"]]
        result.update(executor=destination, runner_label=label)
        result["sha"] = result["sha"] or None
        return result

    def expire(self, con, now):
        # Timeout means uncertain guest state, NOT available capacity.
        con.execute("""
            UPDATE jobs SET state='cleanup-required',outcome='unknown'
            WHERE state='leased' AND deadline<=?
        """, (now,))

    def enqueue(self, recipe, sha=None):
        validate_intent(recipe, sha)
        with self.transaction() as con:
            self.expire(con, self.now())
            row = con.execute("""
                SELECT id FROM jobs WHERE recipe=? AND sha=?
                AND state IN ('queued','leased','cleanup-required')
            """, (recipe, sha or "")).fetchone()
            if row:
                return self.row(con, row["id"])
            if con.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] >= MAX_RECORDS:
                raise ValueError("Ledger full; explicit reviewed archival required")
            if con.execute("SELECT COUNT(*) FROM jobs WHERE state='queued'").fetchone()[0] >= MAX_QUEUED:
                raise ValueError("Queue full")
            job_id = con.execute(
                "INSERT INTO jobs(recipe,sha,state,created) VALUES(?,?,'queued',?)",
                (recipe, sha or "", self.now())).lastrowid
            return self.row(con, job_id)

    def claim(self):
        with self.transaction() as con:
            now = self.now()
            self.expire(con, now)
            if con.execute("SELECT id FROM jobs WHERE state IN ('leased','cleanup-required')").fetchone():
                return None
            row = con.execute("SELECT id FROM jobs WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
            if row is None:
                return None
            job_id = row["id"]
            con.execute("UPDATE jobs SET state='leased',lease=?,deadline=? WHERE id=?",
                        (secrets.token_hex(16), now + LEASE_SECONDS, job_id))
            return self.row(con, job_id)

    def report(self, job_id, lease, outcome):
        if outcome not in ("success", "failure", "unknown"):
            raise ValueError("Invalid reported outcome")
        with self.transaction() as con:
            row = self.row(con, job_id)
            if row["state"] != "leased" or row["lease"] != lease:
                raise ValueError("Stale lease or wrong state")
            if self.now() >= row["deadline"]:
                outcome = "unknown"
            con.execute("UPDATE jobs SET state='cleanup-required',outcome=? WHERE id=?",
                        (outcome, job_id))
            return self.row(con, job_id)

    def release(self, job_id, lease, *, guest_destroyed=False):
        if guest_destroyed is not True:
            raise ValueError("Explicit external cleanup confirmation required")
        with self.transaction() as con:
            self.expire(con, self.now())
            row = self.row(con, job_id)
            if row["state"] != "cleanup-required" or row["lease"] != lease:
                raise ValueError("Stale lease or wrong state")
            con.execute("UPDATE jobs SET state='finished' WHERE id=?", (job_id,))
            return self.row(con, job_id)

    def cancel(self, job_id):
        with self.transaction() as con:
            row = self.row(con, job_id)
            if row["state"] != "queued":
                raise ValueError("Only queued jobs may be cancelled")
            con.execute("UPDATE jobs SET state='cancelled' WHERE id=?", (job_id,))
            return self.row(con, job_id)

    def status(self):
        with self.transaction() as con:
            self.expire(con, self.now())
            counts = {row["state"]: row["n"] for row in con.execute(
                "SELECT state, COUNT(*) AS n FROM jobs GROUP BY state")}
            active = con.execute("SELECT id FROM jobs WHERE state IN ('leased','cleanup-required')").fetchone()
            pending = [self.row(con, row["id"]) for row in con.execute(
                "SELECT id FROM jobs WHERE state='queued' ORDER BY id")]
            return {"version": 1, "capacity": 1, "counts": counts,
                    "active": self.row(con, active["id"]) if active else None,
                    "queued": pending}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="Ledger in existing private directory")
    sub = parser.add_subparsers(dest="action", required=True)
    enqueue = sub.add_parser("enqueue")
    enqueue.add_argument("recipe", choices=RECIPES)
    enqueue.add_argument("--sha")
    sub.add_parser("claim")
    sub.add_parser("status")
    report = sub.add_parser("report")
    report.add_argument("id", type=int)
    report.add_argument("lease")
    report.add_argument("outcome", choices=("success", "failure", "unknown"))
    release = sub.add_parser("release")
    release.add_argument("id", type=int)
    release.add_argument("lease")
    release.add_argument("--guest-destroyed", action="store_true")
    cancel = sub.add_parser("cancel")
    cancel.add_argument("id", type=int)
    args = parser.parse_args()
    queue = Queue(args.db)
    try:
        if args.action == "enqueue":
            result = queue.enqueue(args.recipe, args.sha)
        elif args.action == "report":
            result = queue.report(args.id, args.lease, args.outcome)
        elif args.action == "release":
            result = queue.release(args.id, args.lease, guest_destroyed=args.guest_destroyed)
        elif args.action == "cancel":
            result = queue.cancel(args.id)
        else:
            result = getattr(queue, args.action)()
        print(json.dumps(result, indent=2))
    except (ValueError, KeyError, OSError, sqlite3.Error) as exc:
        # No credentials or raw sqlite/path diagnostics in operator output.
        print(str(exc) if isinstance(exc, ValueError) else "Ledger operation refused", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
