from datetime import datetime
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ha_crash_monitor"))
import analysis
import monitor
import reporting


START = 1767000000
A, B, C = ("a"*32, "b"*32, "c"*32)


class ExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.m = monitor.Monitor(self.folder, {"min_free_mib": 0, "external_event_url": "https://example.test/SECRET_PATH"})
        self.m.book.order = [C, B, A]
        self.store = self.m.store

    def add(self, seconds, session=A, uptime=100, **kwargs):
        self.store.sample(dict(ts=START+seconds, uptime_s=uptime, boot_id=session, **kwargs))

    def analyze(self, seconds=1000):
        return self.m.reports.analyze(START + seconds, fresh=True)

    def test_correct_gaps_and_estimated_restarts_vs_sample_time(self):
        for i in range(3):
            self.add(i*10, A, 500+i*10, cpu_pct=8.5, ram_pct=64)
            self.add(200+i*10, B, 55+i*10, cpu_pct=9, ram_pct=57)
        self.add(800, C, 45, cpu_pct=98, ram_pct=96)
        result = self.analyze()
        self.assertEqual(result["count_24h"], 2)
        second, first = result["incidents"]
        self.assertEqual((second["gap_s"], first["gap_s"]), (580,180))
        self.assertEqual((second["boot_ts"], first["boot_ts"]), (START+755,START+145))
        self.assertEqual(second["metrics"]["cpu_pct"]["max"], 9)
        self.assertEqual(first["metrics"]["cpu_pct"]["max"], 8.5)
        self.assertEqual(second["cause"], "Onbekend")
        self.assertEqual(second["signals"], [])
        self.assertTrue(result["patterns"])

    def test_monitor_gap_is_not_a_host_reboot(self):
        self.add(0)
        self.add(500, uptime=600)
        item = self.analyze()["incidents"][0]
        self.assertEqual(item["type"], "monitor")
        self.assertIsNone(item["boot_ts"])
        self.assertFalse(item["observations"])

    def test_safe_with_old_samples_and_clock_drift(self):
        self.store.sample({"ts": START})
        self.store.sample({"ts": START+20})
        self.store.sample({"ts": START+120})
        result = self.analyze()
        self.assertEqual(result["count_24h"], 1)
        self.assertEqual(result["incidents"][0]["type"], "unknown")
        self.assertEqual(result["active_since"], START + 120)
        self.assertFalse(result["patterns"])

    def test_flags_oom_kernel_and_repeated_pressure(self):
        for i, key in enumerate([A, B]):
            for j in range(3):
                self.add(i*300+j*10, key, 100+j*10, oom_kill=j, ram_pct=95,
                         cpu_pct=99, temperature_c=90, iowait_pct=35, ffmpeg_rss_mib=560)
        self.add(700, C, 20)
        self.store.event(START+26, "usb_reset", "USB reset", "a")
        self.store.event(START+280, "kernel_warning", "later", "b")
        result = self.analyze()
        second, first = result["incidents"]
        self.assertEqual(set(first["signals"]), {"oom","storage","memory","io","cpu","heat","ffmpeg"})
        self.assertNotIn("storage", second["signals"])
        self.assertTrue(any("2 van 2" in line for line in result["patterns"]))

    def test_kernel_evidence_bounded_by_session_and_time(self):
        self.add(0)
        self.add(10)
        self.add(300, B, 60)
        def stamp(delta):
            return datetime.fromtimestamp(START+delta, analysis.ZONE).isoformat()
        prior = (stamp(12) + " kernel: Buffer I/O error\n" +
                 stamp(-20) + " kernel: kernel panic\n" +
                 stamp(241) + " kernel: OOM-kill\n" + "kernel: soft lockup")
        self.m.book.save(A, "kernel", prior, "journal", False, START+320)
        self.m.book.save(B, "kernel", stamp(15) + " kernel: kernel panic", "journal", False, START+320)
        item = self.analyze()["incidents"][0]
        self.assertEqual(item["signals"], ["storage"])
        self.assertEqual(item["kernel_log_counts"], {"disk_error": 1})

    def test_sensible_limits_and_timezone(self):
        for t in range(25):
            self.add(t*200)
        result = self.analyze(5000)
        self.assertEqual(result["total"], 24)
        self.assertEqual(len(result["incidents"]), 12)
        self.assertEqual(self.analyze(100000)["count_24h"], 0)
        self.assertTrue(analysis.local(START).endswith("+01:00"))
        self.assertTrue(analysis.local(1752000000).endswith("+02:00"))

    def test_one_zip_and_privacy_for_old_data(self):
        self.add(0, ram_pct=60, top=[{"password": "LEAK", "label": "FFmpeg"}],
                 resources={"items":[{"name":"old", "access_token":"LEAK"}]})
        self.add(300, B, 50)
        self.store.event(START+300, "host_reboot", "Bearer LEAK", "event1", START)
        self.m.book.save(C, "host", "boot up\nsecret=LEAK", "journal", False, START+301)
        self.m.book.save(A, "supervisor", "prior session", "Supervisor", False, START+301)
        name, raw = self.m.reports.build(START+400)
        self.assertRegex(name,r"^HA-Crash-Diagnose-\d{4}-\d\d-\d\d-\d{4}\.zip$")
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertIsNone(z.testzip())
            self.assertTrue({"analyse.json","systeem.json","metingen-24h.csv","grafiek-24h.json",
                "manifest.json","SAMENVATTING.txt","gebeurtenissen.json","usb-opslag.json",
                "rapporten/crashrapport-1.json","logs/sessie-0/host.log","logs/sessie-2/supervisor.log"} <= set(z.namelist()))
            for path in z.namelist():
                body=z.read(path)
                self.assertNotIn(b"LEAK",body)
                self.assertNotIn(b"SECRET_PATH",body)
                if path.endswith(".json"):
                    json.loads(body)
            self.assertIn(b"FFmpeg",z.read("rapporten/crashrapport-1.json"))
            self.assertIn(b"FFmpeg",z.read("processen-netwerk.jsonl"))
            self.assertIn(b"prior session", z.read("logs/sessie-2/supervisor.log"))
            self.assertEqual(json.loads(z.read("manifest.json"))["omitted_reports"],[])
        self.assertIn(b"LEAK",self.store.report(1))  # Original database preserved.

    def test_empty_and_partially_corrupt_exports(self):
        _, raw=self.m.reports.build(START)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertIn(b"Nog geen opgeslagen", z.read("SAMENVATTING.txt"))
        self.add(0)
        self.store.event(START, "oom", "event", "id")
        self.m.book.save(A, "host", "ok", "journal", False, START)
        with self.store.connect() as db:
            db.execute("UPDATE events SET report=x'0102'")
            db.execute("UPDATE log_tail SET payload=x'0304'")
        _, raw=self.m.reports.build(START)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            manifest=json.loads(z.read("manifest.json"))
            self.assertEqual(manifest["omitted_reports"], [1])
            self.assertEqual(manifest["logs"]["sessions"][2]["sources"]["host"]["state"],"onleesbaar")

    def test_budget_does_not_remove_history(self):
        self.add(0)
        self.store.event(START, "host_reboot", "boot", "r")
        with patch.object(reporting, "REPORT_BUDGET", 0):
            _, raw=self.m.reports.build(START)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertEqual(json.loads(z.read("manifest.json"))["omitted_reports"],[1])
            self.assertIn(b"host_reboot", z.read("gebeurtenissen.json"))
        self.assertIsNotNone(self.store.report(1))

    def test_http_access_download_and_busy(self):
        server=monitor.Server(("127.0.0.1",0),monitor.Handler)
        server.monitor=self.m
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url=f"http://127.0.0.1:{server.server_port}/"
        for path in ("api/diagnosis", "api/export.zip"):
            with self.assertRaises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(url+path)
            self.assertEqual(err.exception.code,403)
        with patch.object(monitor, "INGRESS", "127.0.0.1"):
            with urllib.request.urlopen(url) as r:
                body=r.read()
                self.assertIn(b"Volledig diagnoserapport downloaden",body)
                self.assertIn(b"bundle.js", body)
            with urllib.request.urlopen(url+"bundle.js") as r:
                self.assertIn(b"api/export.zip",r.read())
            with urllib.request.urlopen(url+"api/diagnosis") as r:
                self.assertEqual(len(json.load(r)["logs"]["sessions"]),6)
            with self.m.reports.lock:
                with self.assertRaises(urllib.error.HTTPError) as err:
                    urllib.request.urlopen(url+"api/export.zip")
                self.assertEqual(err.exception.code,409)
            with urllib.request.urlopen(url+"api/export.zip") as r:
                self.assertEqual(r.headers["Content-Type"],"application/zip")
                self.assertEqual(r.headers["Cache-Control"],"no-store")
                self.assertIn("HA-Crash-Diagnose-",r.headers["Content-Disposition"])
                self.assertFalse(zipfile.ZipFile(io.BytesIO(r.read())).testzip())
            self.assertIsNotNone(self.m.reports.status()["last_export"])
