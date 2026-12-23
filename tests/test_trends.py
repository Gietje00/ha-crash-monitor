"""SMART series, upgrades and outage comparisons without access to any real disk."""
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ha_crash_monitor"))
import monitor
import smart
import trends

NOW = 1777000000
ATA = dict(device="sda", model="Disk A", diskseq=7, transport="sata", size_bytes=32000000000)
USB = dict(device="sdb", model="Disk B", diskseq=9, transport="usb", size_bytes=128000000000)
BOOT = "a"*32
OTHER = "b"*32
WWN = "50abcd3212345678"


def reading(ts, a=39, b=38, item=ATA, **extra):
    attrs = {k: v for k, v in (("188", a), ("199", b)) if v is not None}
    row = smart.result("ok", ts=ts, measured_ts=ts, device=item["device"], method="UDisks2",
                       attributes=attrs, bad_sectors=0, temperature_c=28)
    return dict(row, **extra)


class Trends(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.options = dict(smart_device="auto", min_free_mib=0)
        self.mono = int(time.monotonic())
        stub = patch.object(smart, "bus", side_effect=smart.ReadError("no_bus"))
        self.bus = stub.start()
        self.addCleanup(stub.stop)
        self.start()

    def start(self, disk=ATA, boot=BOOT):
        self.m = monitor.Monitor(self.root, self.options)
        self.m.drive_ids.sys = self.root
        self.m.drive_ids.boot = boot
        self.m.storage_status = {"state":"ok", "devices":[disk]}
        self.store = self.m.store

    def tick(self, *rows):
        with patch.object(smart, "read_drive", side_effect=rows) as probe:
            self.m.smart_tick(self.mono)
            self.assertEqual(probe.call_count, len(rows))
        self.mono += smart.INTERVAL

    def series(self, now=NOW+6000, hours=24):
        return trends.history(self.store, now, hours)["drives"]

    def wwn(self, disk=ATA, value=WWN):
        path = self.root/"class"/"block"/disk["device"]/"device"
        path.mkdir(parents=True, exist_ok=True)
        (path/"wwid").write_text("naa."+value+"\n")

    def legacy(self, old, disk=ATA, boot=BOOT):
        self.store.save_smart([old])
        self.store.sample({"ts":old["ts"]+10, "boot_id":boot, "storage_health":{
            "devices":[disk], "smart":old}})

    def test_upgrade_keeps_verified_baseline_and_emits_only_one_new_alert(self):
        self.legacy(reading(NOW, measured_ts=NOW-500))
        self.store.set("preserved", True)
        with self.store.connect() as db:
            db.executescript("DROP TABLE smart_points; DROP TABLE smart_disks;")
        self.options["external_event_url"] = "https://example.invalid/"
        self.start()
        # The same UDisks sample was returned on restart.
        self.tick(reading(NOW+100, measured_ts=NOW-500))
        self.assertEqual(self.store.events(), [])
        self.assertTrue(self.store.get("preserved"))
        self.tick(reading(NOW+1000, 40, 40))
        self.tick(reading(NOW+1100, 40, 40, measured_ts=NOW+1000))
        self.assertEqual(len(self.m.external.queue), 1)
        self.assertEqual(self.m.external.queue[0]["kind"], "smart_increase")
        self.assertNotIn("sda", str(self.m.external.queue))
        self.start()
        self.tick(reading(NOW+1900, 40, 40))
        self.assertEqual(len(self.m.external.queue), 0)
        self.assertEqual(self.store.storage_events()["counts"], {"smart_increase":1})
        event, = self.store.events()
        self.assertIn("39 → 40 (+1)", event["detail"])
        self.assertIn("38 → 40 (+2)", event["detail"])
        report = json.loads(self.store.report(event["id"]))
        self.assertEqual(report["smart"]["delta"]["188"]["delta"], 1)
        disk, = self.series()
        self.assertEqual(disk["baseline"]["188"], dict(value=39, measured_ts=NOW-500))
        self.assertEqual(disk["baseline"]["199"]["value"], 38)
        self.assertEqual(disk["count"], 3)
        self.assertEqual(disk["delta"]["188"]["delta"], 0)
        self.assertEqual(len(self.store.smart_history(NOW, NOW+3000)), 5)

    def test_upgrade_needs_matching_boot_attachment_and_source_time(self):
        self.legacy(reading(NOW, 1, 1), boot=OTHER)
        self.legacy(reading(NOW+30, 2, 2), disk=dict(ATA,diskseq=99))
        self.store.save_smart([reading(NOW+60, 3, 3)])
        self.tick(reading(NOW+120))
        disk, = self.series()
        self.assertEqual(disk["count"], 1)
        self.assertEqual(disk["baseline"]["188"]["value"], 39)
        self.assertEqual(self.store.events(), [])

    def test_upgrade_retains_old_increase_without_replaying_alerts(self):
        self.legacy(reading(NOW))
        self.legacy(reading(NOW+900,40))
        self.tick(reading(NOW+1800,40))
        self.assertEqual(self.store.events(), [])
        disk, = self.series()
        self.assertEqual(disk["baseline"]["188"]["value"],39)
        self.assertEqual(disk["points"][1]["delta"]["188"]["delta"],1)

    def test_missing_partial_zero_stale_out_of_order_and_reset(self):
        self.tick(reading(NOW, 39, 0))
        self.tick(reading(NOW+900, None, None, state="partial"))
        disk, = self.series()
        self.assertNotIn("188", disk["points"][-1]["values"])
        self.assertEqual(disk["points"][-1]["values"]["bad_sectors"],0)
        self.assertEqual(disk["baseline"]["199"]["value"],0)
        self.tick(reading(NOW+940, 100, 1, state="stale"))
        self.tick(reading(NOW+970, 100, 1, measured_ts=NOW+850))
        self.tick(reading(NOW+1000, 100, 1, measured_ts=NOW+1200))
        self.tick(reading(NOW+1100, 100, 1, measured_ts=NOW))
        self.assertEqual(self.store.events(),[])
        self.tick(reading(NOW+1800, 1, 0))
        disk, = self.series()
        self.assertEqual(disk["count"],3)
        self.assertTrue(disk["delta"]["188"]["reset"])
        self.assertEqual(disk["baseline"]["188"]["value"],1)
        self.assertEqual(self.store.events(),[])
        self.tick(reading(NOW+2700, 2, 0))
        self.assertIn("1 → 2 (+1)", self.store.events()[0]["detail"])

    def test_missing_data_does_not_hide_higher_counter_next_time(self):
        self.tick(reading(NOW))
        self.tick(reading(NOW+900,None,None))
        self.tick(reading(NOW+1800,40))
        disk, = self.series()
        self.assertEqual(disk["delta"]["188"]["from_ts"],NOW)
        self.assertEqual(self.store.storage_events()["counts"],{"smart_increase":1})
        self.assertEqual(len(self.m.external.queue),0)

    def test_attachment_identity_cannot_follow_new_disk_or_new_boot(self):
        self.tick(reading(NOW))
        self.m.storage_status["devices"] = [dict(ATA,diskseq=88)]
        self.tick(reading(NOW+100,80))
        self.start(boot=OTHER)
        self.tick(reading(NOW+500,90))
        self.assertEqual(len(self.series()),3)
        self.assertEqual(self.store.events(),[])
        self.assertTrue(all(d["scope"]=="connection" for d in self.series()))

    def test_drive_removed_during_probe_cannot_get_another_disks_values(self):
        def remove(item, dev, now):
            self.m.storage_status = {"devices":[dict(ATA,diskseq=98)]}
            return reading(NOW)
        with patch.object(smart,"read_drive",side_effect=remove):
            self.m.smart_tick(self.mono)
        self.assertEqual(self.series(),[])
        self.assertEqual(self.m.storage_snapshot()["smart"]["state"],"pending")

    def test_usb_bridge_serial_is_not_a_disk_identifier(self):
        self.start(USB, OTHER)
        self.bus.side_effect = [smart.BASE+"/drives/bridge",""]
        self.tick(reading(NOW+900,item=USB))
        self.assertEqual(self.series()[0]["scope"],"connection")
        self.assertEqual(self.bus.call_count,2)
        self.assertNotEqual(self.bus.call_args.args[-1],"Serial")

    def test_two_disks_with_same_reported_wwn_stay_distinct(self):
        twin = dict(USB,size_bytes=ATA["size_bytes"])
        self.wwn()
        self.wwn(twin)
        self.m.storage_status["devices"] = [ATA, twin]
        self.tick(reading(NOW),reading(NOW,120,item=twin))
        self.assertEqual(len(self.series()),2)
        self.assertTrue(all(d["scope"] == "connection" for d in self.series()))
        self.assertEqual(self.store.events(),[])
        self.start(ATA, OTHER)
        self.tick(reading(NOW+1900, 130))
        self.assertTrue(all(d["scope"] == "connection" for d in self.series()))
        self.assertEqual(self.store.events(),[])

    def test_first_unavailable_read_does_not_lock_in_temporary_identity(self):
        self.tick(smart.result("denied",device="sda",ts=NOW))
        self.assertEqual(self.series(),[])
        self.bus.side_effect = [smart.BASE+"/drives/example","0x"+WWN]
        self.tick(reading(NOW+900))
        self.assertEqual(self.series()[0]["scope"],"disk")
        self.assertEqual(len(self.store.smart_history(NOW,NOW+900)),2)

    def test_failure_during_save_rolls_back_warning_and_baseline(self):
        self.options["external_event_url"] = "https://example.invalid/"
        self.start()
        self.tick(reading(NOW))
        with patch.object(trends,"prune",side_effect=RuntimeError("test transaction")):
            with self.assertRaises(RuntimeError):
                self.tick(reading(NOW+900,40))
        self.assertEqual(self.store.events(),[])
        self.assertFalse(self.m.external.queue)
        self.assertEqual(self.series()[0]["last"]["188"]["value"],39)
        self.mono += smart.INTERVAL
        self.tick(reading(NOW+1800,40))
        self.assertEqual(len(self.m.external.queue),1)

    def test_sata_local_key_stable_private_and_installation_specific(self):
        marker = "FAKE_SERIAL_FOR_TEST"
        path = smart.BASE+"/drives/"+marker
        self.bus.side_effect = [path,"",marker]
        self.tick(reading(NOW))
        disk, = self.series()
        self.assertEqual(disk["scope"],"disk")
        self.assertNotIn(marker,json.dumps(self.m.status()))
        self.start(boot=OTHER)
        self.bus.side_effect = [path,"",marker]
        self.tick(reading(NOW+900))
        self.assertEqual(self.series()[0]["drive_id"],disk["drive_id"])
        self.assertEqual(len(self.series()),1)
        with tempfile.TemporaryDirectory() as second:
            self.root = Path(second)
            self.start()
            self.bus.side_effect = [path,"",marker]
            self.tick(reading(NOW))
            self.assertNotEqual(self.series()[0]["drive_id"],disk["drive_id"])

    def test_reboot_rename_first_fresh_pair_and_complete_zip(self):
        self.wwn()
        self.tick(reading(NOW))
        self.store.sample({"ts":NOW+40,"boot_id":BOOT,"storage_health":smart.compact_health(self.m.storage_snapshot())})
        new = dict(ATA, device="sdc", diskseq=18)
        self.wwn(new)
        self.start(new, OTHER)
        self.store.sample({"ts":NOW+4500,"boot_id":OTHER,"uptime_s":50})
        pending, = self.m.reports.analyze(NOW+4501)["incidents"]
        self.assertIn("Geen vergelijkbare meting na", pending["smart_notes"][0])
        self.tick(reading(NOW+4530,40,item=new))
        self.tick(reading(NOW+5430,45,item=new))
        with patch.object(smart,"run",side_effect=AssertionError("no further hardware reads")):
            _,data = self.m.reports.build(NOW+5500)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertIsNone(archive.testzip())
            gap, = json.loads(archive.read("analyse.json"))["incidents"]
            self.assertNotIn("storage",gap["signals"])
            pair, = gap["smart_comparisons"]
            self.assertEqual(pair["before"]["device"],"sda")
            self.assertEqual(pair["after"]["device"],"sdc")
            self.assertEqual(pair["counters"]["188"]["delta"],1)
            self.assertEqual(pair["counters"]["199"]["delta"],0)
            text = archive.read("SAMENVATTING.txt").decode()
            self.assertIn("sda → sdc",text)
            self.assertIn("39 → 40 (+1)",text)
            self.assertIn("beginstand 39",text)
            manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual(manifest["smart_points"],3)
            self.assertEqual(manifest["smart_drives"],1)
            disk, = json.loads(archive.read("smart-trends.json"))["drives"]
            self.assertTrue(disk["points"][1]["break_before"])
            self.assertEqual(disk["baseline"]["199"]["value"],38)
            self.assertEqual(disk["drive_id"],pair["drive_id"])
            self.assertIn("smart.json",manifest["files"])
            self.assertIn("smart-metingen.csv",manifest["files"])
            table = archive.read("smart-metingen.csv").decode("utf-8-sig")
            rows = list(csv.DictReader(io.StringIO(table),delimiter=";"))
            self.assertEqual([row["Opdrachttime-outs"] for row in rows],["39","40","45"])
            self.assertEqual(rows[0]["Slechte sectoren"],"0")
            self.assertEqual(rows[0]["Slijtage"],"")
            secret = self.store.get("smart_local_key")
            for name in archive.namelist():
                body = archive.read(name)
                self.assertNotIn(WWN.encode(),body)
                self.assertNotIn(secret.encode(),body)

    def test_increase_before_gap_is_observation_new_boot_unidentified_is_unpaired(self):
        self.tick(reading(NOW))
        self.tick(reading(NOW+900,40))
        self.store.sample({"ts":NOW+900,"boot_id":BOOT})
        self.start(ATA,OTHER)
        self.store.sample({"ts":NOW+1500,"boot_id":OTHER,"uptime_s":30})
        self.tick(reading(NOW+1502,85))
        gap, = self.m.reports.analyze(NOW+1505)["incidents"]
        self.assertIn("storage",gap["signals"])
        self.assertEqual(len(gap["smart_comparisons"]),2)
        self.assertTrue(all(not row["counters"] for row in gap["smart_comparisons"]))
        self.assertEqual(self.store.storage_events()["counts"],{"smart_increase":1})

    def test_do_not_bridge_next_gap_or_use_cached_value_from_before_monitor_restart(self):
        self.tick(reading(NOW))
        self.store.sample({"ts":NOW+1,"boot_id":BOOT})
        self.store.sample({"ts":NOW+200,"boot_id":BOOT})
        self.tick(reading(NOW+220,100,measured_ts=NOW+1))
        self.store.sample({"ts":NOW+600,"boot_id":BOOT})
        self.tick(reading(NOW+610,101))
        latest, earlier = self.m.reports.analyze(NOW+620)["incidents"]
        self.assertFalse(any(row["after"] for row in earlier["smart_comparisons"]))
        self.assertFalse(any(row["before"] for row in latest["smart_comparisons"]))

    def test_active_trend_retains_baseline_beyond_point_retention(self):
        self.tick(reading(NOW))
        now = NOW+8*trends.DAY
        self.tick(reading(now,40))
        self.store.prune(now,7)
        disk, = self.series(now,168)
        self.assertEqual(len(disk["points"]),1)
        self.assertEqual(disk["baseline"]["188"]["value"],39)
        self.assertEqual(disk["delta"]["188"]["delta"],1)
        with patch.object(trends,"MAX_POINTS",2):
            self.tick(reading(now+900,40))
            self.tick(reading(now+1800,40))
        self.assertEqual(len(self.series(now+2000)[0]["points"]),2)

    def test_identifying_values_booleans_and_invalid_numbers_are_never_metrics(self):
        values = trends.metric_values(reading(NOW, True, -9, serial="secret", error_log_entries=2**64,
                                              temperature_c=float("nan"), power_on_hours=100))
        self.assertEqual(values,{"power_on_hours":100,"bad_sectors":0})

    def test_simultaneous_nvme_warnings_and_non_error_counters(self):
        nvme = dict(device="nvme0n1", diskseq=3,transport="nvme")
        self.start(nvme)
        self.tick(reading(NOW,None,None,nvme,temperature_c=30,percentage_used=0,media_errors=0,unsafe_shutdowns=1))
        self.tick(reading(NOW+900,None,None,nvme,temperature_c=31,percentage_used=1,media_errors=0,unsafe_shutdowns=1))
        self.assertFalse(self.store.events())
        self.tick(reading(NOW+1800,None,None,nvme,media_errors=1,unsafe_shutdowns=2))
        event, = self.store.events()
        self.assertIn("Mediafouten",event["detail"])
        self.assertIn("Onveilige stops",event["detail"])
        self.assertNotIn("Temperatuur",event["detail"])
