#!/usr/bin/env python3
"""Disposable localhost-only HTTP/SQLite fixture, never a production service."""
import hashlib
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sqlite3
import sys

# Test harness supplies a private tempfile path and synthetic release label.
DATABASE = Path(sys.argv[1])
RELEASE = json.loads(sys.argv[2])
FAIL_JOURNEY = sys.argv[3] == "fail-journey"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # do not log synthetic session credentials or request contents

    def reply(self, status, value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def subject(self, db):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            value = cookie.get("fixture_session")
            if value is None or len(value.value) > 128:
                return None
            hashed = hashlib.sha256(value.value.encode()).hexdigest()
            row = db.execute("SELECT subject FROM sessions WHERE token_hash=?", (hashed,)).fetchone()
            return row[0] if row else None
        except (CookieError, UnicodeError):
            return None

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, {"release": RELEASE, "health": "pass"})
        if self.path != "/save":
            return self.reply(404, {})
        with sqlite3.connect(DATABASE) as db:
            subject = self.subject(db)
            if subject is None:
                return self.reply(401, {})
            if FAIL_JOURNEY:
                return self.reply(503, {})
            row = db.execute("SELECT version, payload FROM saves WHERE subject=?", (subject,)).fetchone()
            self.reply(200, {"subject": subject, "version": row[0], "payload": row[1]} if row else {"subject": subject, "version": 0, "payload": ""})

    def do_POST(self):
        if self.path != "/save":
            return self.reply(404, {})
        with sqlite3.connect(DATABASE) as db:
            subject = self.subject(db)
            if subject is None:
                return self.reply(401, {})
            if FAIL_JOURNEY:
                return self.reply(503, {})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 512:
                    return self.reply(400, {})
                value = json.loads(self.rfile.read(size))
                if set(value) != {"version", "payload"} or type(value["version"]) is not int or not isinstance(value["payload"], str) or len(value["payload"]) > 128:
                    return self.reply(400, {})
            except (TypeError, ValueError):
                return self.reply(400, {})
            current = db.execute("SELECT version FROM saves WHERE subject=?", (subject,)).fetchone()
            previous = current[0] if current else 0
            if value["version"] != previous + 1:
                return self.reply(409, {})
            db.execute("INSERT INTO saves(subject,version,payload) VALUES(?,?,?) ON CONFLICT(subject) DO UPDATE SET version=excluded.version,payload=excluded.payload",
                       (subject, value["version"], value["payload"]))
            db.commit()
            self.reply(200, {"version": value["version"]})


with HTTPServer(("127.0.0.1", 0), Handler) as server:
    print(server.server_address[1], flush=True)
    server.serve_forever()
