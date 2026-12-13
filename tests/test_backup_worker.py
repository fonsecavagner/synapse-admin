import base64, hashlib, json, os, sqlite3, tempfile, unittest
from datetime import datetime, timezone
from pathlib import Path
from cryptography.fernet import Fernet
import backup_worker as bw

APP_KEY = Fernet.generate_key()

def fixture_db(path):
    with sqlite3.connect(path) as c:
        for table in sorted(bw.REQUIRED_TABLES): c.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY)")
        c.execute("CREATE TABLE integration_settings(setting_key TEXT PRIMARY KEY, value_encrypted BLOB, updated_at TEXT, updated_by TEXT)")

def config(dest):
    return {"enabled":True,"schedule":"weekly","weekday":0,"month_day":1,"time":"03:15","destination":str(dest),"max_copies":5,"retention_years":5,"storage_limit_mb":10}

class BackupWorkerTests(unittest.TestCase):
    def test_encrypts_manual_compatible_payload_and_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"temp.sqlite"; fixture_db(db)
            conf=config(Path(tmp)/"out"); password=bw.derive_backup_password(APP_KEY)
            path=bw.create_backup(db,conf,password,datetime(2026,1,2,3,4,5))
            raw=path.read_bytes(); self.assertTrue(raw.startswith(bw.MAGIC))
            salt=raw[len(bw.MAGIC):len(bw.MAGIC)+16]
            key=base64.urlsafe_b64encode(hashlib.pbkdf2_hmac("sha256",password.encode(),salt,600000,dklen=32))
            data=Fernet(key).decrypt(raw[len(bw.MAGIC)+16:])
            mem=sqlite3.connect(":memory:"); mem.deserialize(data)
            tables={r[0] for r in mem.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue(bw.REQUIRED_TABLES.issubset(tables)); mem.close()
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
    def test_password_is_stable_separate_and_domain_separated(self):
        derived=bw.derive_backup_password(APP_KEY)
        self.assertEqual(derived,bw.derive_backup_password(APP_KEY))
        self.assertNotEqual(derived,bw.derive_backup_password(APP_KEY,b"dedicated"))
        self.assertNotIn("backup_password",config("/tmp"))
    def test_encrypted_config_setting(self):
        payload=config("/tmp/backups"); ciphertext=Fernet(APP_KEY).encrypt(json.dumps(payload).encode())
        self.assertEqual(bw.decrypt_json_setting(ciphertext,APP_KEY),payload)
        with self.assertRaises(bw.WorkerError): bw.decrypt_json_setting(ciphertext,b"bad")
    def test_state_contains_only_timestamp_and_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"state.sqlite"; fixture_db(db)
            bw.save_state(db,APP_KEY.decode(),{"last_run":"2026-01-02T03:04:05"})
            state=bw.load_state(db,APP_KEY.decode())
            self.assertEqual(state,{"last_run":"2026-01-02T03:04:05","status":"success"})
            self.assertNotIn("password",str(state).lower())
    def test_config_shape_bounds_and_schedule(self):
        c=config("/tmp/backups"); bw.validate_config(c)
        self.assertEqual(bw.next_run(c,datetime(2026,1,5,3,15)),datetime(2026,1,12,3,15))
        c["schedule"]="monthly"; c["month_day"]=28
        self.assertEqual(bw.next_run(c,datetime(2026,2,28,4)),datetime(2026,3,28,3,15))
        for key,val in (("weekday",7),("month_day",29),("max_copies",101),("retention_years",6),("destination","relative")):
            bad=dict(c); bad[key]=val
            with self.assertRaises(ValueError): bw.validate_config(bad)
    def test_lock_exclusive_and_releases(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock=bw.FileLock(Path(tmp)/"worker.lock")
            with lock:
                with self.assertRaises(bw.WorkerError):
                    with bw.FileLock(Path(tmp)/"worker.lock"): pass
            with bw.FileLock(Path(tmp)/"worker.lock"): pass
    def test_cleanup_retention_count_quota_only_auto_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); now=2_000_000_000
            names=["synapse_auto_backup_old.enc","synapse_auto_backup_a.enc","synapse_auto_backup_b.enc","user_backup.enc"]
            for i,name in enumerate(names):
                p=root/name; p.write_bytes(b"x"*100); stamp=now-10*365*86400 if i==0 else now-i
                os.utime(p,(stamp,)*2)
            count=bw.cleanup_backups(root,1,1,0.00005,now)
            self.assertEqual(count,0)
            self.assertTrue((root/"user_backup.enc").exists())
    def test_due_and_disabled(self):
        c=config("/tmp"); c["weekday"]=0
        self.assertTrue(bw.due_now(c,datetime(2026,1,5,3,16),datetime(2025,12,29,3,15)))
        c["enabled"]=False; self.assertFalse(bw.due_now(c,datetime(2026,1,5,3,16)))

    def test_default_auto_backup_config_matches_approved_defaults(self):
        self.assertEqual(bw.DEFAULT_AUTO_BACKUP_CONFIG["schedule"], "weekly")
        self.assertEqual(bw.DEFAULT_AUTO_BACKUP_CONFIG["weekday"], 6)
        self.assertEqual(bw.DEFAULT_AUTO_BACKUP_CONFIG["month_day"], 1)
        self.assertEqual(bw.DEFAULT_AUTO_BACKUP_CONFIG["time"], "02:00")
        self.assertEqual(bw.DEFAULT_AUTO_BACKUP_CONFIG["retention_years"], 5)

    def test_purge_expired_audit_logs_only_removes_older_than_five_years_and_audits(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "audit_retention.sqlite"
            with sqlite3.connect(db) as c:
                c.execute("""CREATE TABLE audit_logs(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER, username TEXT, action TEXT,
                    entity_type TEXT, entity_id TEXT, details TEXT, created_at TEXT
                )""")
                c.executemany(
                    "INSERT INTO audit_logs(username,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?)",
                    [
                        ("admin", "OLD_LOGIN_1", "user", "1", "{}", "2020-01-10T08:00:00+00:00"),
                        ("admin", "OLD_LOGIN_2", "user", "1", "{}", "2021-06-14T23:59:59+00:00"),
                        ("admin", "KEEP_BOUNDARY", "user", "1", "{}", "2021-06-15T00:00:00+00:00"),
                        ("admin", "RECENT_ACTION", "client", "2", "{}", "2025-11-01T12:00:00+00:00"),
                    ],
                )
            ref = datetime(2026, 6, 15, 0, 0, 0, tzinfo=timezone.utc)
            purged = bw.purge_expired_audit_logs(db, now=ref, actor="backup-worker")
            self.assertEqual(purged, 2)
            with sqlite3.connect(db) as c:
                actions = [r[0] for r in c.execute("SELECT action FROM audit_logs ORDER BY id").fetchall()]
                self.assertEqual(actions, ["KEEP_BOUNDARY", "RECENT_ACTION", "AUDIT_RETENTION_PURGE"])
                details = json.loads(c.execute("SELECT details FROM audit_logs WHERE action='AUDIT_RETENTION_PURGE'").fetchone()[0])
                self.assertEqual(details["purged_count"], 2)
                self.assertEqual(details["retention_years"], 5)
            # Segunda execução no mesmo instante não deve remover nada nem duplicar registro
            self.assertEqual(bw.purge_expired_audit_logs(db, now=ref, actor="backup-worker"), 0)

    def test_storage_quota_alert_notifies_admins_without_deleting_business_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "quota.sqlite"
            folder = Path(tmp) / "backups"
            folder.mkdir()
            external_file = folder / "arquivo_manual.enc"
            external_file.write_bytes(b"Z" * (950 * 1024))  # ~0.93 MB > 90% de 1 MB
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, role TEXT, active INTEGER)")
                c.execute("INSERT INTO users VALUES(1,'adm','admin',1),(2,'op','operator',1)")
                c.execute("CREATE TABLE clients(id INTEGER PRIMARY KEY, name TEXT)")
                c.execute("INSERT INTO clients VALUES(1,'Cliente Preservado')")
                c.execute("""CREATE TABLE user_notifications(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, dedupe_key TEXT,
                    title TEXT, body TEXT, target_page TEXT, created_at TEXT, last_reminded_on TEXT,
                    UNIQUE(user_id, dedupe_key)
                )""")
                c.execute("""CREATE TABLE audit_logs(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, action TEXT,
                    entity_type TEXT, entity_id TEXT, details TEXT, created_at TEXT
                )""")
            alerted = bw.record_storage_quota_alert(db, folder, storage_limit_mb=1, now=datetime(2026, 6, 15, tzinfo=timezone.utc))
            self.assertTrue(alerted)
            self.assertTrue(external_file.exists())
            with sqlite3.connect(db) as c:
                self.assertEqual(c.execute("SELECT COUNT(*) FROM clients").fetchone()[0], 1)
                notifs = c.execute("SELECT user_id,title,target_page FROM user_notifications").fetchall()
                self.assertEqual(len(notifs), 1)
                self.assertEqual(notifs[0][0], 1)
                self.assertIn("90%", notifs[0][1])
                self.assertEqual(notifs[0][2], "Backup e restauração")
                audit = c.execute("SELECT action,details FROM audit_logs WHERE action='BACKUP_STORAGE_QUOTA_ALERT'").fetchone()
                self.assertIsNotNone(audit)
                self.assertGreater(json.loads(audit[1])["percent"], 90.0)

if __name__ == "__main__": unittest.main()
