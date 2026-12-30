from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import Mock, MagicMock, patch

import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from bson import Binary, Int64
from pymongo.errors import OperationFailure
import a1_registered_backup as backup
import a1_component_package as pkg
import a1_release_gate as gate

NOW=datetime(2026,12,29,tzinfo=timezone.utc)
KEY=os.urandom(32)
DIGEST="sha256:"+"d"*64

def release(gen,letter):
    return {"generation":gen,"source_sha":letter*40,"image_digest":"sha256:"+letter*64,
            "contract_digest":DIGEST}

class BackupTest(unittest.TestCase):
    def setUp(self):
        self.tx=gate.transaction("registered-tactics",release(2,"b"),release(1,"a"))
        self.rows=[{"_id":"a","version":Int64(2),"when":NOW.replace(tzinfo=None),
                    "checkpoint":Binary(b"synthetic-checkpoint",128)},{"_id":"b","state":{"active":True}}]
        self.encoded=backup.exact_rows(self.rows)
        self.retained=NOW+timedelta(days=8)

    def test_authenticated_canonical_bson_and_fixed_scope(self):
        cipher=backup.seal(self.tx,self.encoded,KEY,NOW,self.retained)
        self.assertNotIn(b"synthetic-checkpoint",cipher)
        self.assertNotEqual(cipher,backup.seal(self.tx,self.encoded,KEY,NOW,self.retained))
        row=backup.open_archive(self.tx,cipher,KEY)
        self.assertEqual(backup.decoded_rows(row["rows"]),self.rows)
        self.assertIsInstance(backup.decoded_rows(row["rows"])[0]["version"],Int64)
        for tx in (self.tx,gate.transaction("registered-tactical",release(2,"b"),release(1,"a")),
                   gate.transaction("registered-tactics",release(3,"c"),release(1,"a"))):
            if tx!=self.tx:
                with self.assertRaises(pkg.Blocked):backup.open_archive(tx,cipher,KEY)
        for blob,key in ((cipher,os.urandom(32)),(cipher[:-1]+bytes([cipher[-1]^1]),KEY),
                         (cipher[:-2],KEY)):
            with self.assertRaises(pkg.Blocked):backup.open_archive(self.tx,blob,key)

    def test_private_immutable_archive_and_exact_restore(self):
        with tempfile.TemporaryDirectory() as d:
            store=backup.Custody(Path(d),KEY,os.geteuid())
            row,cipher_hash=store.archive(self.tx,self.encoded,NOW,self.retained)
            self.assertEqual(row["rows"],self.encoded)
            self.assertNotEqual(cipher_hash,backup.logical_digest(self.encoded))
            result=store.verify_restore(self.tx,self.rows,now=NOW)
            self.assertEqual(result["logical_sha256"],backup.logical_digest(self.encoded))
            self.assertEqual(result["ciphertext_sha256"],cipher_hash)
            for rows,instant in ((self.rows[:-1],NOW),(self.rows,NOW+timedelta(days=2)),
                                 (self.rows,NOW-timedelta(seconds=1))):
                with self.assertRaises(pkg.Blocked):store.verify_restore(self.tx,rows,now=instant)
            with self.assertRaises(pkg.Blocked):store.archive(self.tx,self.encoded,NOW,self.retained)
            path=next(Path(d).iterdir())
            self.assertEqual(path.stat().st_mode & 0o777,0o400)
            path.chmod(0o644)
            with self.assertRaises(pkg.Blocked):store.read(self.tx)

    def test_limit_no_duplicate_no_partial(self):
        for rows in ([self.rows[1],self.rows[0]],[self.rows[0],self.rows[0]],[{"_id":5}]):
            with self.assertRaises(pkg.Blocked):backup.exact_rows(rows)
        with self.assertRaises(pkg.Blocked):backup.seal(self.tx,self.encoded,KEY,NOW,NOW+timedelta(days=6))
        with self.assertRaises(pkg.Blocked):backup.exact_rows([{"_id":"a","data":"x"*(backup.MAX_BYTES+1)}])

    def test_requires_read_role_scoped_denial_and_snapshot(self):
        client=MagicMock()
        _,db,col=backup.target(self.tx)
        client.admin.command.return_value={"authInfo":{"authenticatedUsers":[{"user":"fixture","db":"admin"}],
                                                         "authenticatedUserRoles":[{"role":"read","db":db}],
                                                         "authenticatedUserPrivileges":[{"resource":{"db":db,"collection":""},"actions":["find","listCollections"]}]}}
        client[backup.FOREIGN_DB]["probe"].find_one.side_effect=OperationFailure("fixture denied",code=13)
        cursor=client[db][col].find.return_value.sort.return_value.batch_size.return_value
        cursor.__iter__.return_value=iter(self.rows)
        self.assertEqual(backup.capture(client,self.tx),self.encoded)
        client.start_session.assert_called_once_with(snapshot=True)
        cursor.close.assert_called_once()
        client.admin.command.return_value["authInfo"]["authenticatedUserRoles"][0]["role"]="readWrite"
        with self.assertRaises(pkg.Blocked):backup.capture(client,self.tx)
        client.admin.command.return_value["authInfo"]["authenticatedUserRoles"][0]["role"]="read"
        client[backup.FOREIGN_DB]["probe"].find_one.side_effect=None
        with self.assertRaises(pkg.Blocked):backup.capture(client,self.tx)

    def test_atlas_scope_denial_exact_and_fail_closed(self):
        client=MagicMock()
        foreign=client[backup.FOREIGN_DB]["probe"].find_one
        msg=f'(Unauthorized) not authorized on {backup.FOREIGN_DB} to execute command {{ find: "probe", filter: {{}} }}'
        detail={"code":8000,"codeName":"AtlasError","errmsg":msg}
        foreign.side_effect=OperationFailure(msg,code=8000,details=detail)
        backup.denied(client,backup.FOREIGN_DB,"probe")
        foreign.assert_called_once_with({},projection={"_id":1})
        ns=f"user is not allowed to do action [find] on [{backup.FOREIGN_DB}.probe]"
        foreign.side_effect=OperationFailure(ns,code=8000,details={**detail,"errmsg":ns})
        backup.denied(client,backup.FOREIGN_DB,"probe")
        for altered in (
            {**detail,"errmsg":ns.replace("[find]","[find, insert]")},
            {**detail,"errmsg":ns.replace(".probe]",".different]")},
            {**detail,"errmsg":ns+" unexpected extra"},

            {**detail,"errmsg":"(Unauthorized) generic failure"},
            {**detail,"errmsg":msg.replace(backup.FOREIGN_DB,"some-other-db")},
            {**detail,"errmsg":msg.replace('"probe"','"other"')},
            {**detail,"errmsg":msg.replace('find:', 'insert:')},
            {**detail,"errmsg":msg.replace('(Unauthorized)', '(NamespaceNotFound)')},
            {**detail,"codeName":"Other"},
            {**detail,"code":26},
            {**detail,"errmsg":None},
        ):
            foreign.side_effect=OperationFailure("fixture",code=8000,details=altered)
            with self.assertRaisesRegex(pkg.Blocked,"^backup-scope-denial-unverified$"):
                backup.denied(client,backup.FOREIGN_DB,"probe")
        foreign.side_effect=OperationFailure("fixture",code=26)
        with self.assertRaisesRegex(backup.ScopeDenialBlocked,"^backup-scope-denial-unverified$") as caught:
            backup.denied(client,backup.FOREIGN_DB,"probe")
        self.assertEqual(caught.exception.phase,"mongo-denial-26-missing-missing")
        foreign.side_effect=OperationFailure("private fixture unknown provider payload",code=123456,
            details={"code":123456,"codeName":"private-fixture","errmsg":"private-fixture"})
        with self.assertRaises(backup.ScopeDenialBlocked) as caught:
            backup.denied(client,backup.FOREIGN_DB,"probe")
        self.assertEqual(caught.exception.phase,"mongo-denial-other-other-other")
        self.assertNotIn("private",str(caught.exception))
        foreign.side_effect=None
        foreign.return_value=None
        with self.assertRaisesRegex(pkg.Blocked,"^backup-principal-too-broad$"):
            backup.denied(client,backup.FOREIGN_DB,"probe")

    def test_foreign_probe_is_valid_atlas_free_namespace_and_not_a_target(self):
        # Atlas Free rejects db names >38 bytes before checking role scope.
        self.assertLessEqual(len(backup.FOREIGN_DB.encode("utf-8")),38)
        self.assertLessEqual(len((backup.FOREIGN_DB+".probe").encode("utf-8")),95)
        self.assertNotIn(backup.FOREIGN_DB,{target[1] for target in backup.TARGETS.values()})
        self.assertNotEqual(backup.FOREIGN_DB,backup.RESTORE_DB)
        _,db,_=backup.target(self.tx)
        client=MagicMock()
        client.admin.command.return_value={"authInfo":{"authenticatedUsers":[{"user":"fixture","db":"admin"}],
            "authenticatedUserRoles":[{"role":"read","db":db}],
            "authenticatedUserPrivileges":[{"resource":{"db":db,"collection":""},"actions":["find"]}]}}
        for invalid in ("x"*39,db):
            with patch.object(backup,"FOREIGN_DB",invalid),patch.object(backup,"denied") as denied:
                with self.assertRaisesRegex(pkg.Blocked,"^backup-foreign-probe-namespace-unverified$"):
                    backup.exact_reader(client,db)
                denied.assert_not_called()

    def test_exact_effective_privileges_required_before_foreign_probe(self):
        client=MagicMock()
        _,db,_=backup.target(self.tx)
        auth={"authenticatedUsers":[{"user":"fixture","db":"admin"}],
              "authenticatedUserRoles":[{"role":"read","db":db}]}
        grant={"resource":{"db":db,"collection":""},"actions":["find","dbHash","listIndexes"]}
        foreign=client[backup.FOREIGN_DB]["probe"].find_one
        foreign.side_effect=OperationFailure("denied",code=13)
        client.admin.command.return_value={"authInfo":auth}
        for privileges in (None,[],[{"resource":{"db":db,"collection":""},"actions":["listCollections"]}],
                           [{**grant,"resource":{"db":"","collection":""}}],
                           [{**grant,"resource":{"db":db,"collection":"","anyResource":True}}],
                           [{**grant,"resource":{"db":db,"collection":"","cluster":True}}],
                           [{**grant,"actions":["find","insert"]}],
                           [grant,{"resource":{"db":"other","collection":""},"actions":["find"]}]):
            auth["authenticatedUserPrivileges"]=privileges
            with self.assertRaisesRegex(pkg.Blocked,"^backup-effective-privileges-(unverified|broad)$"):
                backup.exact_reader(client,db)
            foreign.assert_not_called()
        auth["authenticatedUserPrivileges"]=[grant,{"resource":{"db":db,"collection":"system.js"},"actions":["find"]}]
        backup.exact_reader(client,db)
        self.assertEqual(client.admin.command.call_args.args,("connectionStatus",))
        self.assertEqual(client.admin.command.call_args.kwargs,{"showPrivileges":True})
        foreign.assert_called_once()

if __name__=="__main__":unittest.main()
