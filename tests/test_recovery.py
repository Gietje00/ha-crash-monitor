"""Corrupt only disposable databases; exercise the real startup path and SQLite engine."""
from contextlib import closing
import gzip
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ha_crash_monitor"))
import advanced
import monitor
import recovery


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "monitor.sqlite3"
        self.now = int(time.time())
        self.settings = {"min_free_mib": 0, "max_storage_mib": 256, "interval_seconds": 15}
        self.start = self.now - 1200

    def open(self, **kw):
        app = monitor.Monitor(self.root, {**self.settings, **kw})
        self.addCleanup(app.store.close)
        app.startup()
        return app

    def fixture(self):
        app = self.open()
        with app.store.connect() as db:
            for i in range(120):
                ts = self.start + 10*i
                payload = json.dumps(dict(ts=ts, boot_id="a"*32, test="x"*1100))
                db.execute("INSERT INTO samples(ts,payload) VALUES(?,?)", (ts, payload))
            db.execute("INSERT INTO hourly VALUES (1,1,'{}')")
            db.execute("INSERT INTO archive VALUES (1,1,?)", (gzip.compress(b'[{"ts":1}]'),))
            db.execute("INSERT INTO flight(ts,boot,payload) VALUES(1,'old',?)", (gzip.compress(b'[{"ts":1}]'),))
        app.store.event(self.start+100, "oom", "previous", "unique")
        app.store.save_smart([{"ts":self.now, "device":"sda"}])
        app.book.save("a"*32, "kernel", "line", "journal", False, self.now)
        app.store.set("clean_stop", True)
        return app

    def damage(self, middle=False):
        # Walk the rightmost child pointers of the table b-tree. No dbstat extension needed.
        with closing(sqlite3.connect(self.path)) as db:
            page = db.execute("SELECT rootpage FROM sqlite_master WHERE name='samples'").fetchone()[0]
            size = db.execute("PRAGMA page_size").fetchone()[0]
        with self.path.open("r+b") as f:
            while True:
                f.seek((page - 1) * size)
                header = f.read(size)
                if header[0] == 13:
                    break
                self.assertEqual(header[0], 5)
                offset = 8
                if middle:
                    start = 12 + 2*(int.from_bytes(header[3:5], "big")//2)
                    offset = int.from_bytes(header[start:start+2], "big")
                page = int.from_bytes(header[offset:offset+4], "big")
            f.seek((page-1)*size)
            f.write(b"\x00")
        return self.path.read_bytes()

    def test_exact_latest_failure_then_writes_restart_and_zip(self):
        before = self.fixture()
        secret = before.store.get("smart_local_key")
        original = self.damage()
        with closing(sqlite3.connect(self.path)) as db, self.assertRaises(sqlite3.DatabaseError) as err:
            db.execute("SELECT payload FROM samples ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual(recovery.code(err.exception), sqlite3.SQLITE_CORRUPT)
        app = self.open()
        status = app.health()["database"]
        self.assertEqual(status["state"], "recovered")
        self.assertEqual(app.interval, 15)
        self.assertNotEqual(app.store.path, str(self.path))
        self.assertEqual(app.store.get("smart_local_key"), secret)
        copied = status["recovery"]["copied"]
        self.assertGreater(copied["samples"], 100)
        self.assertLess(copied["samples"], 120)
        for key in ("events", "log_tail", "smart_history", "flight", "archive", "hourly"):
            self.assertEqual(copied[key], 1)
        self.assertIn("samples", status["recovery"]["unreadable"])
        app.sample_once()
        last = app.store.latest()
        self.assertGreaterEqual(last["ts"], self.now)
        self.assertEqual(app.health()["write_state"], "ok")
        with app.store.connect() as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        app = self.open()
        self.assertEqual(app.store.latest()["ts"], last["ts"])
        self.assertEqual(app.health()["database"]["recovery"], status["recovery"])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(len(list(self.root.glob("*.herstel-*"))), 1)
        with zipfile.ZipFile(io.BytesIO(app.reports.build(last["ts"])[1])) as z:
            self.assertEqual(json.loads(z.read("database.json"))["recovery"], status["recovery"])
            self.assertIn("databaseherstel", z.read("SAMENVATTING.txt").decode())
            for name in z.namelist():
                self.assertNotIn(secret.encode(), z.read(name))
                self.assertNotIn("sqlite3", name)

    def test_middle_page_damage_read_both_sides_and_reject_bad_json(self):
        app = self.fixture()
        with app.store.connect() as db:
            db.execute("UPDATE samples SET payload='invalid' WHERE id=2")
        self.damage(middle=True)
        new = self.open()
        hist = new.store.history(0, self.now)
        self.assertEqual((hist[0]["ts"], hist[-1]["ts"]), (self.start, self.start+1190))
        self.assertGreater(len(hist), 100)
        self.assertNotIn(self.start+10, [s["ts"] for s in hist])
        self.assertGreater(new.store.health["recovery"]["skipped"], 0)

    def test_unreadable_header_kept_and_new_write_possible(self):
        self.path.write_bytes(b"not a database"*80)
        app = self.open()
        self.assertEqual(app.store.health["recovery"]["reason"], "SQLITE_NOTADB")
        self.assertIsNone(app.store.latest())
        app.sample_once()
        self.assertIsNotNone(app.store.latest())
        self.assertEqual(self.path.read_bytes(), b"not a database"*80)

    def test_broken_last_payload_does_not_hide_earlier_samples(self):
        app = self.fixture()
        with app.store.connect() as db:
            db.execute("UPDATE samples SET payload='{' WHERE id=120")
        restored = self.open()
        self.assertEqual(restored.store.latest()["ts"], self.start+1180)
        self.assertEqual(restored.store.health["recovery"]["skipped"], 1)

    def test_damaged_session_metadata_during_construction(self):
        app = self.fixture()
        with app.store.connect() as db:
            db.execute("INSERT OR REPLACE INTO meta VALUES('log_sessions','[{}]')")
        restored = self.open()
        self.assertEqual(restored.store.health["recovery"]["reason"], "invalid_record")
        self.assertEqual(restored.store.health["recovery"]["copied"]["samples"], 120)

    def test_timeout_on_integrity_check_does_not_replace_database(self):
        self.fixture()
        with patch.object(recovery, "check", return_value=False):
            app = self.open()
        self.assertEqual(app.store.health["check"], "incomplete")
        self.assertEqual(app.store.path, str(self.path))
        app.store.check_database()
        self.assertEqual(app.store.health["check"], "ok")
        self.assertFalse(list(self.root.glob("*.herstel-*")))

    def test_copy_valid_committed_wal_with_damaged_main(self):
        self.fixture()
        # Emulate an uncheckpointed WAL by capturing only committed files with the writer idle.
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("INSERT INTO meta VALUES('marker','true')")
            db.commit()
            files = {f.name: f.read_bytes() for f in self.root.glob("monitor.sqlite3*")}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in files.items():
                (root/name).write_bytes(content)
            self.root, self.path = root, root/"monitor.sqlite3"
            with closing(sqlite3.connect(self.path.as_uri()+"?mode=ro", uri=True)) as db:
                page = db.execute("SELECT rootpage FROM sqlite_master WHERE name='samples'").fetchone()[0]
                size = db.execute("PRAGMA page_size").fetchone()[0]
            with self.path.open("r+b") as f:
                f.seek((page-1)*size)
                f.write(b"\x00")
            raw = self.path.read_bytes()
            new = self.open()
            self.assertTrue(new.store.get("marker"))
            self.assertEqual(new.store.health["state"], "recovered")
            self.assertEqual(raw, self.path.read_bytes())
            self.assertEqual((root/"monitor.sqlite3-wal").read_bytes(), files["monitor.sqlite3-wal"])
            self.assertTrue((root/"monitor.sqlite3-shm").exists())

    def test_no_disk_reserve_means_no_confirmation_no_overwrite(self):
        self.fixture()
        original = self.damage()
        app = self.open(min_free_mib=10**9, heartbeat_url="https://example.test/beat")
        self.assertEqual(app.status()["database"]["state"], "paused")
        app.sample_once()
        self.assertIsNone(app.health()["committed_at"])
        with patch.object(advanced, "send") as send:
            app.external.tick(app.live_sample, {}, time.monotonic(), app.watch.snapshot())
            send.assert_not_called()
        self.assertTrue(app.reports.build(self.now)[1])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse(list(self.root.glob("*.herstel-*")))
        self.assertEqual(self.open().store.health["state"], "recovered")

    def test_io_busy_and_full_are_not_corruption(self):
        self.fixture()
        raw = self.path.read_bytes()
        for code in (sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_READONLY):
            failure = sqlite3.OperationalError("storage failure")
            failure.sqlite_errorcode = code
            with patch.object(recovery, "check", side_effect=failure):
                app = self.open()
                self.assertEqual(app.store.health["state"], "paused")
                self.assertFalse(app.store.writable())
            self.assertFalse(list(self.root.glob("*.herstel-*")))
            self.assertEqual(self.path.read_bytes(), raw)

    def test_interrupted_activation_never_selects_partial_successor(self):
        self.fixture()
        raw = self.damage()
        with patch.object(recovery.os, "rename", side_effect=OSError):
            self.assertEqual(self.open().store.health["state"], "paused")
        (self.root/".monitor-herstel-interrupted").mkdir()
        self.assertFalse(list(self.root.glob("*.herstel-*")))
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(self.open().store.health["state"], "recovered")

    def test_concurrent_checks_allow_only_one_successor(self):
        app = self.fixture()
        original = self.damage()
        workers = [threading.Thread(target=app.store.check_database) for _ in range(3)]
        for t in workers:
            t.start()
        for t in workers:
            t.join(5)
            self.assertFalse(t.is_alive())
        app.sample_once()
        self.assertEqual(app.store.health["state"], "recovered")
        self.assertEqual(len(list(self.root.glob("*.herstel-*"))), 1)
        self.assertEqual(self.path.read_bytes(), original)

    def test_failure_after_init_or_during_write(self):
        app = self.fixture()
        self.damage()
        app.startup()
        self.assertEqual(app.store.health["state"], "recovered")
        app.sample_once()
        self.assertEqual(app.watch.snapshot()["write_state"], "ok")

    def test_write_failure_not_falsely_acknowledged(self):
        app = self.fixture()
        self.damage()
        with self.assertRaises(sqlite3.DatabaseError):
            app.sample_once()
        self.assertEqual(app.watch.snapshot()["write_state"], "write_error")
        self.assertEqual(app.store.health["state"], "recovered")
        app.sample_once()
        self.assertEqual(app.watch.snapshot()["write_state"], "ok")

    def test_exhausted_budget_still_allows_new_samples(self):
        self.fixture()
        self.damage()
        with patch.object(recovery, "SALVAGE_SECONDS", 0):
            app = self.open()
        self.assertEqual(app.store.health["recovery"]["limit"], "time")
        app.sample_once()
        self.assertEqual(app.health()["write_state"], "ok")
