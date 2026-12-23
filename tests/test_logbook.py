import gzip
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ha_crash_monitor"))
import logbook as logs
import monitor


IDS = [f"{i+1:032x}" for i in range(8)]


class LogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = monitor.Store(Path(tmp.name) / "monitor.sqlite3", reserve_mib=0)
        self.book = logs.LogBook(self.store, threading.Event())
        self.book.current = IDS[0]
        self.book.order = IDS[:2]

    def test_strict_ids(self):
        self.assertEqual(logs.boot_id("12345678-9abc-4def-babc-123456789abc"), "123456789abc4defbabc123456789abc")
        for value in (None, "0123456", "../host/logs", "g"*32, "-1"):
            with self.assertRaises(ValueError):
                logs.source_path(value, "core")
        with self.assertRaises(ValueError):
            logs.source_path(IDS[0], "admin")

    def test_six_sessions_by_id_despite_json_order(self):
        response = {"boots": {str(-i): IDS[i] for i in reversed(range(8))}}
        with patch.object(logs.diag, "supervisor_json", return_value=response):
            self.book.refresh_order()
        self.assertEqual(self.book.order, IDS[:6])
        with patch.object(logs.diag, "supervisor_get", return_value=b"log") as get:
            self.book.collect(True)
            self.assertEqual(get.call_count, 24)
            paths = [call.args[0] for call in get.call_args_list]
            for key in IDS[:6]:
                for source in logs.SOURCES:
                    self.assertIn(logs.source_path(key, source) + "?lines=1500&verbose&no_colors", paths)
            self.book.collect(True)
            self.assertEqual(get.call_count, 28)
        self.assertEqual(self.book.read(IDS[5], "host"), "log")

    def test_offline_journal_fallback(self):
        older = f" -1 {IDS[1]} Mon\n 0 {IDS[0]} Tue\n"
        with patch.object(logs.diag, "supervisor_json", side_effect=RuntimeError()), \
             patch.object(logs.diag, "supervisor_get", side_effect=RuntimeError()), \
             patch.object(logs, "journal_dirs", return_value=["/run/log/journal"]), \
             patch.object(logs, "journal_read", side_effect=[older, "old kernel message"]) as read:
            self.assertEqual(logs.discover(IDS[0], [IDS[2]]), IDS[:3])
            self.assertEqual(logs.retrieve(IDS[1], "kernel", 10), ("old kernel message", "journal", False))
            args = read.call_args.args[1]
            self.assertIn("--boot=" + IDS[1], args)
            self.assertIn("_TRANSPORT=kernel", args)

    def test_rotation_keeps_five_previous_across_restart(self):
        self.store.set("log_sessions", IDS[1:7])
        for key in IDS[1:7]:
            self.book.save(key, "host", "hello", "journal", False, 100)
        with patch.object(logs.diag, "read", return_value=IDS[0]):
            fresh = logs.LogBook(self.store, threading.Event())
        self.assertEqual(fresh.order, IDS[:6])
        with patch.object(logs.diag, "supervisor_json", return_value={"boots": {"0": IDS[0]}}), \
             patch.object(logs, "journal_boots", return_value={}):
            self.assertTrue(fresh.refresh_order())
        self.assertEqual(fresh.order, IDS[:6])
        self.assertEqual(fresh.read(IDS[5], "host"), "hello")
        self.assertIsNone(fresh.read(IDS[6], "host"))
        self.assertEqual(self.store.get("log_sessions"), IDS[:6])

    def test_partial_sources_and_retry(self):
        def fetch(key, name, count):
            if name == "supervisor":
                raise RuntimeError("unexpected sensitive error")
            if name == "core":
                return "", "Supervisor", False
            return "log", "journal", False
        with patch.object(logs, "retrieve", side_effect=fetch):
            self.book.collect(True)
        sessions = self.book.snapshot()["sessions"]
        self.assertEqual(sessions[0]["sources"]["core"]["state"], "leeg")
        self.assertEqual(sessions[0]["sources"]["supervisor"]["state"], "onbereikbaar")
        self.assertEqual(sessions[1]["sources"]["kernel"]["state"], "beschikbaar")
        self.assertEqual(sessions[5]["sources"]["host"]["state"], "ontbreekt")
        with patch.object(logs, "retrieve", return_value=("retry", "Supervisor", False)):
            self.book.collect(True)
        self.assertEqual(self.book.read(IDS[1], "core"), "retry")

    def test_oversized_api_response(self):
        with patch.object(logs.diag, "supervisor_get", side_effect=[ValueError(), b"tail"]) as get:
            self.assertEqual(logs.retrieve(IDS[0], "host", 1500), ("tail", "Supervisor", True))
            self.assertIn("lines=100&", get.call_args.args[0])

    def test_denied_uses_cached_data(self):
        self.book.save(IDS[0], "host", "kept", "journal", False, 42)
        with patch.object(logs.diag, "supervisor_get", side_effect=HTTPError("test", 403, "denied", {}, None)), \
             patch.object(logs, "journal_dirs", return_value=[]):
            self.book.collect()
        info = self.book.snapshot()["sessions"][0]["sources"]["host"]
        self.assertEqual(info["state"], "geen toegang")
        self.assertEqual(info["saved"], 42)
        self.assertEqual(self.book.read(IDS[0], "host"), "kept")

    def test_budget_and_free_space(self):
        self.store.reserve_mib = 10**9
        self.assertEqual(self.book.save(IDS[0], "core", "sample", "journal", False, 1), "opslagreserve")
        self.store.reserve_mib = 0
        self.store.max_mib = 32
        self.assertEqual(self.book.save(IDS[0], "core", "sample", "journal", False, 1), "opslaglimiet")
        self.assertIsNone(self.book.read(IDS[0], "core"))

    def test_sensitive_data_never_written(self):
        text = """
Authorization: Bearer LEAK_1
Cookie: session=LEAK_2
{"password":"LEAK_3"}
Access_token: LEAK_4
rtsp://user:LEAK_5@camera.local/stream
https://example.test/LEAK_6
wachtwoord: LEAK_7
api_key=LEAK_8
foo@LEAK_9.com
SN SerialNumber: LEAK_10
192.168.77.6 aa:bb:cc:dd:ee:ff
Buffer I/O error on device sdb
"""
        self.book.save(IDS[0], "core", text, "journal", False, 33)
        with self.store.connect() as db:
            data = gzip.decompress(db.execute("SELECT payload FROM log_tail").fetchone()[0]).decode()
        for value in ("LEAK", "192.168.", "aa:bb:cc"):
            self.assertNotIn(value, data)
        self.assertIn("Buffer I/O error on device sdb", data)

    def test_bounded_and_no_duplicate_tails(self):
        self.assertEqual(logs.merge_tail("a\nb\nc", "b\nc\nd"), ("a\nb\nc\nd", False))
        self.assertEqual(logs.merge_tail("a\nb", "b\nb"), ("a\nb\nb", False))
        with patch.object(logs, "TAIL_BYTES", 100), patch.object(logs, "TAIL_LINES", 40):
            kept, clipped = logs.merge_tail("", "\n".join(f"row {i}" for i in range(1000)))
            self.assertLessEqual(len(kept.encode()), 100)
            self.assertTrue(clipped)
            self.assertTrue(kept.endswith("row 999"))
        for ts in (11, 12):
            self.book.save(IDS[0], "core", "same", "journal", False, ts)
        self.assertEqual(self.book.snapshot()["sessions"][0]["sources"]["core"]["saved"], 11)

    def test_no_collection_on_shutdown(self):
        self.book.stop.set()
        with patch.object(logs, "retrieve") as fetch:
            self.book.collect(True)
            fetch.assert_not_called()
