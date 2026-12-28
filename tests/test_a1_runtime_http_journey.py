"""Real local HTTP/SQLite continuity with synthetic session and release IDs."""
import hashlib
import json
from pathlib import Path
import secrets
import select
import shutil
import sqlite3
import subprocess
import sys
import unittest
import urllib.error
import urllib.request

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import a1_runtime_reconcile as model
from a1_runtime_rehearsal import Rehearsal
APP = Path(__file__).parent / "fixtures/a1-runtime/application.py"


def receipt(release, result="pass"):
    return {"release": release, "result": result}


class LocalHttpJourney(unittest.TestCase):
    def setUp(self):
        self.s = json.loads((APP.parent / "prepare.json").read_text())
        self.d, self.e = self.s["desired"], self.s["evidence"]
        self.a, self.b = self.d["expected_previous"], self.d["candidate"]
        self.store = Rehearsal.create(self.a)
        self.addCleanup(shutil.rmtree, self.store.path)
        self.db = self.store.path / "fixture.sqlite"
        self.token = secrets.token_urlsafe(24)
        self.other = secrets.token_urlsafe(24)
        with sqlite3.connect(self.db) as db:
            db.executescript("CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, subject TEXT NOT NULL); CREATE TABLE saves(subject TEXT PRIMARY KEY,version INTEGER NOT NULL,payload TEXT NOT NULL);")
            for token, subject in ((self.token,"pilot"),(self.other,"other")):
                db.execute("INSERT INTO sessions VALUES(?,?)", (hashlib.sha256(token.encode()).hexdigest(), subject))
        self.proc = None
        self.addCleanup(self.stop)
        self.port = None
        self.starts = 0
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.communicate(timeout=5)
            self.proc = None

    def start(self, release, fail=False):
        self.stop()
        self.proc = subprocess.Popen([sys.executable,"-B",str(APP),str(self.db),json.dumps(release),"fail-journey" if fail else "ok"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertTrue(select.select([self.proc.stdout],[],[],5)[0])
        self.port = int(self.proc.stdout.readline().strip())
        self.starts += 1

    def request(self, path, token=None, save=None):
        headers = {} if token is None else {"Cookie":"fixture_session="+token}
        raw = None if save is None else json.dumps(save).encode()
        if raw is not None: headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=raw, headers=headers)
        try:
            with self.opener.open(req, timeout=3) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.loads(error.read())

    def observed(self):
        status, data = self.request("/health")
        self.assertEqual(status, 200)
        model.release(data["release"])
        return data

    def plan(self, action):
        # The planner sees an actual HTTP observation with a synthetic release
        # identity. A receipt is populated only after real fixture assertions.
        j = self.store.read("journal.json", optional=True)
        result = model.plan(self.d,self.observed(),j,self.e)
        self.assertEqual(result["action"], action, result)
        self.assertFalse(result["mutation_authorized"])
        return result

    def prepare(self):
        self.start(self.a)
        self.assertEqual(self.request("/save")[0],401)
        self.assertEqual(self.request("/save",self.token,{"version":1,"payload":"checkpoint-a"}),(200,{"version":1}))
        self.assertEqual(self.request("/save",self.other)[1],{"subject":"other","version":0,"payload":""})
        with self.store.locked():
            p = self.plan("prepare-journal")
            self.j = {"transaction":p["transaction"],"candidate":self.b,"previous":self.a,"phase":"prepared"}
            self.store.write("journal.json",self.j)
            self.plan("prepare-apply")
            self.j["phase"]="applying"
            self.store.write("journal.json",self.j)

    def journey(self, release, version, payload):
        self.assertEqual(self.observed()["release"],release)
        self.assertEqual(self.request("/save")[0],401)
        self.assertEqual(self.request("/save",self.token),(200,{"subject":"pilot","version":version,"payload":payload}))
        self.assertEqual(self.request("/save",self.other),(200,{"subject":"other","version":0,"payload":""}))
        return receipt(release)

    def test_exact_release_restart_and_same_session_and_saved_state_noop(self):
        self.prepare()
        self.start(self.b)
        self.plan("verify-candidate")
        self.e["journey"] = self.journey(self.b,1,"checkpoint-a")
        with self.store.locked():
            self.plan("record-commit")
            self.j["phase"]="committed"
            self.store.write("journal.json",self.j)
            self.plan("noop")
        self.assertEqual(self.starts,2)
        self.assertEqual(self.request("/save",self.token,{"version":2,"payload":"checkpoint-b"})[0],200)
        self.start(self.b)  # real process restart, existing session + record
        self.journey(self.b,2,"checkpoint-b")

    def test_green_health_but_failed_authenticated_journey_then_real_rollback(self):
        self.prepare()
        self.start(self.b,fail=True)
        self.assertEqual(self.observed()["health"],"pass")
        self.assertEqual(self.request("/save",self.token)[0],503)
        self.e["journey"]=receipt(self.b,"fail")
        with self.store.locked():
            self.plan("prepare-rollback")
            self.j["phase"]="rolling-back"
            self.store.write("journal.json",self.j)
        self.start(self.a)
        self.plan("observe-hold")  # healthy is not yet a rollback receipt
        self.e["rollback_journey"] = self.journey(self.a,1,"checkpoint-a")
        with self.store.locked():
            self.plan("record-rollback")
            self.j["phase"]="rolled-back"
            self.store.write("journal.json",self.j)
            self.plan("hold")
        self.assertEqual(self.starts,3)
        self.assertEqual(self.request("/save",self.token,{"version":2,"payload":"after-rollback"})[0],200)
        self.journey(self.a,2,"after-rollback")


if __name__ == "__main__":
    unittest.main()
