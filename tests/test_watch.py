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
from unittest.mock import patch, Mock
import urllib.request
import zipfile

APP = Path(__file__).resolve().parents[1]/"ha_crash_monitor"
sys.path.insert(0,str(APP))
import advanced
import monitor
import watch
import witness

BOOT = "a"*32


def point(ts, flags=()):
    return dict(ts=ts,flags=list(flags),disks=[dict(device="sdb",pending=1,stalled_s=11)],blocked_tasks=1)


class WatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.m = monitor.Monitor(self.root, {"heartbeat_url":"https://example.test/secret-test", "min_free_mib":0})
        self.store = self.m.store
        self.w = self.m.watch
        self.now = int(time.time())
        self.m.sampler.collect = Mock(side_effect=lambda: dict(
            ts=int(time.time()),boot_id=BOOT,ram_pct=50,host_pid_visible=True,process_age_s=0,ffmpeg_rss_mib=0))
        self.m.last_prune = self.now

    def tick(self):
        self.m.external.tick(self.m.live_sample,{},time.monotonic(),self.w.snapshot())

    def test_ten_minutes_of_failures_never_heartbeat_then_recover(self):
        with patch.object(advanced,"send",return_value="ok") as send:
            with patch.object(self.store,"sample",side_effect=sqlite3.OperationalError("disk I/O error")):
                for delta in range(0,600,10):
                    with patch("time.time",return_value=self.now+delta),patch("time.monotonic",return_value=800+delta):
                        with self.assertRaises(sqlite3.OperationalError):
                            self.m.sample_once()
                        self.tick()
                        self.assertEqual(self.m.external.status["heartbeat"],"write_error")
            send.assert_not_called()
            self.assertEqual(self.w.snapshot()["failed_writes"],60)
            self.assertIsNone(self.w.snapshot()["committed_at"])
            self.m.sample_once()
            self.tick()
            send.assert_called_once()
            self.assertEqual(self.m.external.status["heartbeat"],"ok")
            self.assertEqual(self.store.latest()["ts"],self.w.snapshot()["committed_sample_ts"])

    def test_commit_and_batch_roll_back_together(self):
        self.w.record(point(self.now),self.m.external)
        with self.store.connect() as db:
            db.execute("CREATE TRIGGER broken BEFORE INSERT ON flight BEGIN SELECT RAISE(FAIL,'disk'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.m.sample_once()
        self.assertIsNone(self.store.latest())
        self.assertEqual(self.w.snapshot()["pending"],1)
        self.assertEqual(self.w.snapshot()["write_state"],"write_error")
        with self.store.connect() as db:
            db.execute("DROP TRIGGER broken")
        self.m.sample_once()
        self.assertEqual(self.w.snapshot()["pending"],0)
        with self.store.connect() as db:
            self.assertEqual(len(list(watch.history(db,self.now,self.now))),1)

    def test_free_reserve_does_not_confirm_or_send(self):
        self.m.sample_once()
        first = self.w.snapshot()["committed_at"]
        with patch.object(self.store,"writable",return_value=False),patch.object(advanced,"send") as send:
            self.m.sample_once()
            self.tick()
            self.assertEqual(self.w.snapshot()["write_state"],"reserve")
            self.assertEqual(self.w.snapshot()["committed_at"],first)
            send.assert_not_called()

    def test_pending_late_worker_and_clock(self):
        self.w.arm(["sample","logs","fast"])
        start = time.monotonic()
        self.assertEqual(self.w.snapshot()["write_state"],"pending")
        self.assertEqual(self.w.snapshot(start+6)["workers"]["fast"]["state"],"late")
        self.assertEqual(self.w.snapshot(start+6)["workers"]["logs"]["state"],"pending")
        self.assertEqual(self.w.snapshot(start+26)["write_state"],"write_stall")
        self.w.start_write({"ts":self.now})
        self.assertEqual(self.w.snapshot(start+7)["write_state"],"write_stall")
        self.w.committed({"ts":self.now},0)
        self.assertEqual(self.w.snapshot()["write_state"],"ok")
        self.assertEqual(self.w.snapshot(start+30)["write_state"],"write_stall")

    def test_hanging_write_independent_watch_and_ingress(self):
        self.m.sample_once()
        started,release = threading.Event(),threading.Event()
        real = self.store.sample
        def hang(*args):
            started.set()
            release.wait(5)
            real(*args)
        server=monitor.Server(("127.0.0.1",0),monitor.Handler)
        server.monitor=self.m
        listener=threading.Thread(target=server.serve_forever,daemon=True)
        listener.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url=f"http://127.0.0.1:{server.server_port}/api/"
        with self.assertRaises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(url+"watch")
        self.assertEqual(err.exception.code,403)
        with patch.object(self.store,"sample",side_effect=hang):
            worker=threading.Thread(target=self.m.sample_once)
            worker.start()
            try:
                self.assertTrue(started.wait(1))
                self.w.write_start -= 7
                self.m.fast_once()
                with patch.object(monitor,"INGRESS","127.0.0.1"),patch.object(self.store,"connect",side_effect=AssertionError):
                    with urllib.request.urlopen(url+"watch",timeout=1) as r:
                        data=json.load(r)
                        self.assertEqual(data["write_state"],"write_stall")
                        self.assertIn("write_stall",data["latest"]["flags"])
                        self.assertNotIn("secret-test",str(data))
                    with urllib.request.urlopen(url+"witness.py",timeout=1) as r:
                        self.assertIn("HA-Buitenmonitor.py",r.headers["Content-Disposition"])
                        self.assertEqual(r.read(),(APP/"witness.py").read_bytes())
                    with patch.object(advanced,"send") as send:
                        self.tick()
                        send.assert_not_called()
            finally:
                release.set()
                worker.join(2)
        self.assertEqual(self.w.snapshot()["write_state"],"ok")

    def test_no_completion_while_disk_busy_counter_flat(self):
        p = watch.Probe(self.root)
        def run(t, count=10, inflight=1, generation=4):
            (self.root/"stat").write_text("cpu 10 0 0 30 0 0 0 0\nprocs_blocked 2\n")
            (self.root/"diskstats").write_text(
                f"8 16 sdb 100 0 0 0 {count} 0 0 0 {inflight} 100 100\n8 17 sdb1 100 0 0 0 2 0 0 0 2 1 1")
            return p.collect(t,t,{"sdb":generation})
        for i in range(10):
            self.assertFalse(run(i)["flags"])
        result = run(10)
        self.assertIn("blocked",result["flags"])
        self.assertIn("disk_stall",result["flags"])
        self.assertEqual(result["disks"],[{"device":"sdb","pending":1,"stalled_s":10}])
        self.assertEqual(run(11,11)["disks"][0]["stalled_s"],0)
        self.assertEqual(run(12,11,1,5)["disks"][0]["stalled_s"],0)
        self.assertEqual(run(13,11,0)["disks"][0]["pending"],0)
        self.assertEqual(run(70)["flags"],["fast_gap"])

    def test_missing_data_not_zero_and_actual_D_state(self):
        p=watch.Probe(self.root)
        data=p.collect(1,1)
        self.assertIsNone(data["blocked_tasks"])
        self.assertIsNone(data["io_full_pct"])
        self.assertFalse(data["disks"])
        (self.root/"1").mkdir()
        (self.root/"1/comm").write_text("systemd")
        path=self.root/"2";path.mkdir()
        (path/"wchan").write_text("io_schedule")
        sampler=monitor.Sampler(self.root,self.root,self.root)
        def run(t,start,status="D"):
            fields=[status]+["0"]*21
            fields[19]=str(start)
            (path/"stat").write_text("2 (task ) x) "+" ".join(fields))
            with patch("time.monotonic",return_value=t):
                return sampler.collect()["blocked_processes"]
        self.assertEqual(run(0,100)[0]["wait"],"io_schedule")
        self.assertEqual(run(11,100)[0]["observed_s"],11)
        self.assertEqual(run(22,101)[0]["observed_s"],0)
        self.assertEqual(run(33,101,"S"),[])
        (self.root/"1/comm").unlink()
        self.assertIsNone(run(44,100))

    def test_kernel_category_only_and_bounded_ring(self):
        self.m.external.endpoint="https://example.test/"
        self.w.kernel_message("usb 1: New USB device found",self.m.external)
        self.assertFalse(self.w.messages)
        self.w.kernel_message("xhci_hcd 0000:00 host controller not responding password=LEAK",self.m.external)
        self.assertEqual(self.w.messages[-1]["kind"],"usb_disconnect")
        self.assertNotIn("LEAK",str(self.w.snapshot()))
        self.assertNotIn("LEAK",str(self.m.external.queue))
        for t in range(watch.RING+3):
            self.w.record(point(self.now+t),self.m.external)
        self.assertEqual(self.w.snapshot()["dropped"],3)
        self.assertEqual(len(self.w.recent()),watch.RING)
        self.assertEqual(advanced.classify("usb 1-1: over-current condition"),"usb_power")
        self.assertEqual(advanced.classify("watchdog: hard lockup"),"kernel_warning")

    def test_previous_boot_isolated_in_zip_and_comparison(self):
        start=self.now-1500
        for ix in range(3):
            ts=start+ix*500
            boot=str(ix)*32
            s={"ts":ts,"boot_id":boot,"uptime_s":50,"blocked_processes":[
                dict(pid=4,start_ticks=9,name="test-app",observed_s=11,wait="io_schedule")]}
            row=point(ts,["disk_stall","worker_late"] if ix<2 else ["reserve"])
            row["late"]=["sample"]
            self.store.sample(s,gzip.compress(json.dumps([row]).encode()))
            if ix < 2:
                for second in (5,10):
                    self.m.witness.rows.append([ts+second,1,1,200,-1,-1]+[None]*10)
        _,buf=self.m.reports.build(self.now)
        with zipfile.ZipFile(io.BytesIO(buf)) as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(json.loads(z.read("manifest.json"))["fast_records"],3)
            self.assertEqual(len(z.read("buitenmonitor.csv").splitlines()),5)
            self.assertIn(b"Observer bereikbaar",z.read("SAMENVATTING.txt"))
            self.assertIn(b"test-app",z.read("SAMENVATTING.txt"))
            self.assertNotIn(b"secret-test",b"".join(z.read(k) for k in z.namelist()))
            result=json.loads(z.read("analyse.json"))
            for item in result["incidents"]:
                self.assertEqual(item["fast"]["count"],1)
                self.assertIn("disk_stall",item["signals"])
                self.assertIn("outside",item["signals"])
                self.assertNotIn("reserve",item["signals"])
                self.assertEqual(item["cause"],"Onbekend")
            self.assertTrue(any("test-app" in x and "2 van 2" in x for x in result["patterns"]))

    def test_rolling_retention_and_bad_batch(self):
        for t in [10,101,110,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135]:
            ts=self.now-12000+t*60
            self.store.sample({"ts":ts,"boot_id":BOOT},gzip.compress(json.dumps([point(ts)]).encode()))
        self.store.prune(self.now,7)
        with self.store.connect() as db:
            stamps=[r[0] for r in db.execute("SELECT ts FROM flight")]
            self.assertIn(self.now-12000+10*60,stamps)
            self.assertNotIn(self.now-12000+131*60,stamps)
            db.execute("INSERT INTO flight(ts,boot,payload) VALUES(?,?,?)",(self.now,BOOT,b"invalid"))
        with self.store.connect() as db:
            self.assertEqual(list(watch.history(db,self.now,self.now))[0]["issue"],"onleesbaar")

    def test_buffer_captured_after_same_boot_recovery(self):
        self.store.sample({"ts":self.now-200,"boot_id":BOOT})
        self.store.sample({"ts":self.now,"boot_id":BOOT},
                          gzip.compress(json.dumps([point(self.now-50,["write_error"])]).encode()))
        self.assertIn("write_error",self.m.reports.analyze(self.now)["incidents"][0]["signals"])

    def test_kernel_thread_wait_during_storage_stall(self):
        (self.root/"1").mkdir()
        (self.root/"1/comm").write_text("systemd")
        thread=self.root/"24/task/25"
        thread.mkdir(parents=True)
        stat=["D"]+["0"]*21
        stat[19]="9991"
        (thread/"stat").write_text("25 (worker ) task) "+" ".join(stat))
        (thread/"wchan").write_text("io_schedule")
        tasks=watch.Tasks(6)
        for t in range(0,11,2):
            rows,cut=tasks.scan(self.root,t)
        self.assertFalse(cut)
        self.assertEqual(rows[0]["pid"],25)
        self.assertEqual(rows[0]["observed_s"],10)
        self.w.thread_scan=dict(ts=self.now,items=rows,limited=False)
        self.w.record(point(self.now),self.m.external)
        self.m.sample_once()
        self.store.sample({"ts":self.now+300,"boot_id":"other","uptime_s":50})
        gap=self.m.reports.analyze(self.now+300)["incidents"][0]
        self.assertEqual(gap["blocked_processes"][0]["thread"],True)
        self.assertIn("blocked",gap["signals"])

    def test_oom_recorded_once_after_commit(self):
        self.m.last_oom=3
        self.m.sampler.collect.side_effect=None
        self.m.sampler.collect.return_value=dict(ts=self.now,host_pid_visible=True,ram_pct=50,
                                                 boot_id=BOOT,oom_kill=4,ffmpeg_rss_mib=0)
        self.m.sample_once()
        self.m.sample_once()
        self.assertEqual([x["kind"] for x in self.store.events()],["oom_counter"])
        self.assertIn("3 -> 4",self.store.events()[0]["detail"])
