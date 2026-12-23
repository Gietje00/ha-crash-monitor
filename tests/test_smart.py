"""SMART tests use fake sysfs, D-Bus and smartctl responses, never a real disk."""
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "ha_crash_monitor"
sys.path.insert(0, str(APP))
import advanced
import monitor
import reporting
import smart

NOW = 1776000000
ATA = {"device": "sda", "transport": "sata", "diskseq": 1}
USB = {"device": "sdb", "transport": "usb", "port": "6-2", "diskseq": 3,
       "vendor_id": "152d", "product_id": "1576"}
NVME = {"device": "nvme0n1", "transport": "nvme"}
DRIVE = smart.BASE + "/drives/ACME_SECRET_SERIAL_NUMBER"
DEV = Path("/dev")


def variants(**props):
    return {k: {"data": v, "type": "b" if isinstance(v, bool) else "t"} for k, v in props.items()}


def reply(data, status=0, stderr=b""):
    return subprocess.CompletedProcess([], status, json.dumps(data).encode(), stderr)


def health(**overrides):
    data = dict(SmartSupported=True, SmartEnabled=True, SmartFailing=False, SmartUpdated=NOW,
                SmartTemperature=305.15, SmartNumBadSectors=0, SmartNumAttributesFailing=0,
                SmartPowerOnSeconds=36000, SmartNumAttributesFailedInThePast=-1)
    return variants(**{**data, **overrides})


def direct(payload, status=0, stderr=b""):
    with patch.object(Path, "lstat") as lstat, patch.object(smart, "run", return_value=reply(payload, status, stderr)):
        lstat.return_value.st_mode = stat.S_IFBLK
        return smart.smartctl(DEV / "sdb", "sat")


class DetectionTests(unittest.TestCase):
    def test_inventory_and_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocks = root/"sys/class/block"
            blocks.mkdir(parents=True)
            controller = root/"sys/devices/pci/usb6/6-2"
            for name in ("sda", "sdb", "sdb1", "nvme0n1", "nvme0n1p1", "loop1", "dm-0", "sr0"):
                parent = controller/"6-2:1.0" if name.startswith("sdb") else root/"sys/devices/ata1"
                disk = parent/"block"/name
                (disk/"device").mkdir(parents=True)
                (disk/"device/model").write_text("Generic")
                (disk/"diskseq").write_text("51")
                (disk/"size").write_text("250069680")
                (blocks/name).symlink_to(disk)
            (controller/"idVendor").write_text("152d")
            (controller/"idProduct").write_text("1576")
            (controller/"speed").write_text("5000")
            inventory = advanced.Storage(root/"sys", root/"dev", root/"proc").inventory()
            disks = inventory["devices"]
            self.assertEqual([(d["device"], d["transport"]) for d in disks],
                             [("nvme0n1", "nvme"), ("sda", "sata"), ("sdb", "usb")])
            self.assertEqual(disks[-1]["size_bytes"], 128035676160)
            self.assertEqual(disks[-1]["port"], "6-2")
            self.assertEqual(disks[-1]["diskseq"], 51)
            self.assertEqual(smart.selection("auto", disks)[0], disks)
            self.assertEqual(smart.selection("/dev/sdb", disks)[0], [disks[-1]])
            self.assertEqual(smart.selection("sdb", disks)[0], [disks[-1]])

    def test_explicit_and_disabled_settings_cannot_scan_wrong_device(self):
        for value, expected in [("", "disabled"), ("off", "disabled"), (None, "disabled"), ("../sdb", "invalid_device"),
                                ("smart_device: /dev/sdb", "invalid_device"), ("/dev/sdb1", "invalid_device"),
                                ("sda -t long", "invalid_device"), ("/dev/sdc", "missing")]:
            with self.subTest(value=value), patch.object(smart, "run") as run:
                p = smart.Probe(value)
                self.assertEqual(p.refresh([ATA, USB], 1), [])
                self.assertEqual(p.snapshot([ATA, USB], 1)["smart"]["reason"], expected)
                run.assert_not_called()

    def test_auto_is_bounded_and_no_system_changes(self):
        disks = [dict(ATA, device="sd" + chr(i)) for i in range(97, 108)]
        p = smart.Probe("auto")
        with patch.object(smart, "read_drive", return_value=smart.result("ok")) as read:
            p.refresh(disks, 0)
            self.assertEqual(read.call_count, smart.MAX_DRIVES)
            self.assertEqual(p.snapshot(disks, 0)["smart_omitted"], 3)
        manifest = (APP/"config.yaml").read_text()
        self.assertIn("host_dbus: true", manifest)
        self.assertIn("slug: ha_crash_monitor", manifest)
        self.assertIn("smart_device: str?", manifest)
        for option in ("full_access:", "privileged:", "devices:", "docker_api:", "apparmor: false"):
            self.assertNotIn(option, manifest)
        for file in ("config.yaml", "Dockerfile", "dashboard.html", "DOCS.md", "CHANGELOG.md"):
            self.assertIn(reporting.VERSION, (APP/file).read_text())
        self.assertIn("smart.py", (APP/"Dockerfile").read_text())

    def test_poll_every_900s_and_invalidate_when_replaced(self):
        p = smart.Probe("/dev/sdb")
        with patch.object(smart, "read_drive", return_value=smart.result("ok", ts=NOW, device="sdb")) as read:
            p.refresh([ATA, USB], 0)
            self.assertEqual(p.refresh([ATA, USB], 899.99), [])
            self.assertEqual(read.call_count, 1)
            p.refresh([USB], 900)
            self.assertEqual(read.call_count, 2)
            self.assertEqual(p.snapshot([USB], 1861)["smart"]["state"], "stale")
            replacement = dict(USB, diskseq=4)
            self.assertEqual(p.snapshot([replacement], 901)["smart"]["state"], "pending")
            p.refresh([replacement], 901)
            self.assertEqual(read.call_count, 3)
            self.assertEqual(p.snapshot([], 902)["smart"]["reason"], "missing")
            p.refresh([], 902)
            p.refresh([replacement], 903)
            self.assertEqual(read.call_count, 4)

    def test_slow_device_does_not_block_status(self):
        started = threading.Event()
        resume = threading.Event()
        def slow(*args):
            started.set()
            resume.wait(2)
            return smart.result("ok", device="sdb", ts=NOW)
        p = smart.Probe("auto")
        with patch.object(smart, "read_drive", side_effect=slow):
            worker = threading.Thread(target=p.refresh, args=([USB], 0))
            worker.start()
            try:
                self.assertTrue(started.wait(1))
                self.assertEqual(p.snapshot([USB], 0)["smart"]["state"], "pending")
            finally:
                resume.set()
                worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(p.snapshot([USB], 2)["smart"]["state"], "ok")


class UDisksTests(unittest.TestCase):
    def test_realistic_ata_exchange_no_secrets(self):
        attrs = [[199, "udma-crc-error-count", 0, 100, 100, 0, 7, 1, {}],
                 [197, "current-pending-sector", 0, 100, 100, 0, 10, 0, {}],
                 [231, "ssd-life-left", 0, 95, 95, 0, 42, 0, {}]]
        payload = [reply({"type": "o", "data": DRIVE}), reply({"type": "a{sv}", "data": [health()]}),
                   reply({"type": "a(ysqiiixia{sv})", "data": [attrs]})]
        with patch.object(subprocess, "run", side_effect=payload) as run:
            row = smart.read_drive(USB, DEV, NOW)
            self.assertEqual(row["state"], "ok")
            self.assertEqual(row["method"], "UDisks2")
            self.assertEqual(row["temperature_c"], 32)
            self.assertEqual(row["percentage_used"], 5)
            self.assertEqual(row["power_on_hours"], 10)
            self.assertEqual(row["bad_sectors"], 0)
            self.assertNotIn("attributes_failed_past", row)
            self.assertEqual(row["attributes"], {"199": 7})
            self.assertNotIn("SECRET", json.dumps(row))
            calls = [c.args[0] for c in run.call_args_list]
            self.assertIn(smart.BASE + "/block_devices/sdb", calls[0])
            self.assertIn("SmartGetAttributes", calls[-1])
            self.assertIn("nowakeup", calls[-1])
            for call in run.call_args_list:
                self.assertEqual(call.args[0][0], "busctl")
                self.assertIn("--allow-interactive-authorization=no", call.args[0])
                self.assertNotIn("shell", call.kwargs)
                self.assertEqual(set(call.kwargs["env"]), {"PATH", "LC_ALL"})

    def test_refresh_cache_and_never_treat_zero_as_ok(self):
        for timestamp, state in ((NOW, "ok"), (0, "unavailable"), (NOW-9999, "stale")):
            with self.subTest(ts=timestamp), patch.object(smart, "bus", side_effect=[
                    DRIVE, health(SmartUpdated=0), None, health(SmartUpdated=timestamp), []]) as bus, \
                    patch.object(smart, "smartctl", side_effect=smart.ReadError("not_exposed")):
                row = smart.read_drive(ATA, DEV, NOW)
                self.assertEqual(row["state"], state)
                args = bus.call_args_list[2].args
                self.assertIn("SmartUpdate", args)
                self.assertIn("nowakeup", args)
                self.assertIn("auth.no_user_interaction", args)

    def test_standby_and_disabled_never_force_other_method(self):
        for props, reason in ((health(SmartEnabled=False), "smart_off"), (health(SmartUpdated=0), "standby")):
            with patch.object(smart, "bus", side_effect=[DRIVE, props, smart.ReadError("standby")]), \
                 patch.object(smart, "smartctl") as direct_read:
                self.assertEqual(smart.read_drive(USB, DEV, NOW)["reason"], reason)
                direct_read.assert_not_called()

    def test_missing_attributes_do_not_hide_failure(self):
        with patch.object(smart, "bus", side_effect=[DRIVE, health(SmartFailing=True), smart.ReadError("denied")]):
            row = smart.read_drive(USB, DEV, NOW)
        self.assertEqual(row["state"], "failing")
        self.assertEqual(row["attributes_error"], "denied")

    def test_expired_result_and_sleeping_disk_are_not_shown_as_healthy(self):
        with patch.object(smart, "bus", side_effect=[DRIVE, health(SmartUpdated=NOW-1000),
                                                    smart.ReadError("standby")]), \
                patch.object(smart, "smartctl") as direct_read:
            row = smart.read_drive(USB, DEV, NOW)
            self.assertEqual(row["state"], "stale")
            self.assertEqual(row["update_error"], "standby")
            self.assertIn("slaapstand", row["update_message"])
            self.assertNotIn("temperature_c", row)
            direct_read.assert_not_called()

    def test_no_dbus_and_unsupported_bridge_show_both_attempts(self):
        with patch.object(smart, "run", return_value=reply({}, 1, b"Failed to connect to bus: SECRET")), \
             patch.object(Path, "lstat", side_effect=FileNotFoundError()):
            row = smart.read_drive(USB, DEV, NOW)
        self.assertEqual([x["reason"] for x in row["attempts"]], ["no_bus", "not_exposed"])
        self.assertNotIn("SECRET", json.dumps(row))
        self.assertEqual(row["state"], "unavailable")

    def test_drive_path_limited_to_udisks_drives(self):
        with patch.object(smart, "bus", return_value="/arbitrary/path") as bus:
            with self.assertRaisesRegex(smart.ReadError, "no_drive"):
                smart.udisks("sda", NOW)
            self.assertEqual(bus.call_count, 1)

    def test_nvme_unknown_temp_zero_wear_and_exceeded_endurance(self):
        for wear, critical, expected in ((0, [], "ok"), (103, [], "warning"), (30, ["reliability"], "warning")):
            with patch.object(smart, "bus", side_effect=[
                DRIVE, variants(SmartUpdated=NOW, SmartCriticalWarning=critical, SmartTemperature=0),
                variants(percent_used=wear, media_errors=0, unsafe_shutdowns=2, num_err_log_entries=8)]) as bus:
                row = smart.read_drive(NVME, DEV, NOW)
                self.assertEqual(row["state"], expected)
                self.assertEqual(row["percentage_used"], wear)
                self.assertEqual(row["media_errors"], 0)
                self.assertEqual(row["unsafe_shutdowns"], 2)
                self.assertNotIn("temperature_c", row)
                self.assertNotIn("nowakeup", bus.call_args_list[-1].args)
                self.assertIn(smart.NVME, bus.call_args_list[-1].args)


class DirectTests(unittest.TestCase):
    def test_jmicron_uses_safe_sat_fallback_only_for_protocol_errors(self):
        failed = reply({"smartctl": {"messages": [{"string": "unsupported scsi opcode"}]}}, 2)
        good = reply({"smart_status": {"passed": True}, "temperature": {"current": 42},
                      "serial_number": "NEVER_EXPORT",
                      "ata_smart_attributes": {"table": [
                          {"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": 0}},
                          {"id": 199, "name": "UDMA_CRC_Error_Count", "raw": {"value": 1}},
                          {"id": 231, "name": "SSD_Life_Left", "value": 93, "raw": {"value": 999}},
                          {"id": 202, "name": "VendorSpecific", "value": 15, "raw": {"value": "NEVER_EXPORT"}}]}})
        with patch.object(smart, "udisks", side_effect=smart.ReadError("no_interface")), \
                patch.object(Path, "lstat") as lstat, patch.object(smart, "run", side_effect=[failed, good]) as run:
            lstat.return_value.st_mode = stat.S_IFBLK
            row = smart.read_drive(USB, DEV, NOW)
            self.assertEqual(row["state"], "ok")
            self.assertEqual(row["method"], "smartctl sat,12")
            self.assertEqual(row["attributes"], {"5": 0, "199": 1})
            self.assertEqual(row["percentage_used"], 7)
            self.assertEqual(row["temperature_c"], 42)
            self.assertEqual(len(row["attempts"]), 3)
            self.assertNotIn("NEVER_EXPORT", json.dumps(row))
            for call, mode in zip(run.call_args_list, ("sat", "sat,12"), strict=True):
                self.assertEqual(call.args[0], ["smartctl", "-j", "-q", "noserial", "-H", "-A",
                                                "-d", mode, "-n", "standby", "/dev/sdb"])

    def test_no_retry_after_permission_standby_failure_or_timeout(self):
        for code, text, reason in [(2, "Permission denied SECRET", "denied"),
                                   (2, "Device is in STANDBY mode", "standby"),
                                   (8, "Device Failing", "failing"),
                                   (2, "input/output error", "unreadable"),
                                   (4, "timed out", "timeout")]:
            with self.subTest(reason=reason), \
                 patch.object(smart, "udisks", side_effect=smart.ReadError("no_interface")), \
                 patch.object(Path, "lstat") as lstat, patch.object(smart, "run", return_value=reply({}, code, text.encode())) as run:
                lstat.return_value.st_mode = stat.S_IFBLK
                row = smart.read_drive(USB, DEV, NOW)
                self.assertEqual(row["reason"], reason)
                self.assertEqual(row["exit_status"], code)
                self.assertEqual(run.call_count, 1)
                self.assertNotIn("SECRET", json.dumps(row))

    def test_return_flags_do_not_overrule_failure_and_unknown_is_not_ok(self):
        good = {"smart_status": {"passed": True}}
        for value, code, expected in ((good, 0, "ok"), (good, 8, "failing"), (good, 16, "warning"),
                                     (good, 4, "partial"), ({"temperature": {"current": 33}}, 0, "partial"),
                                     ({"smart_status": {"passed": False}}, 0, "failing"),
                                     ({"smart_status": {"passed": "true"}}, 0, "unavailable"),
                                     ({"temperature": {"current": float("nan")}}, 0, "unavailable"),
                                     ({}, 0, "unavailable")):
            self.assertEqual(direct(value, code)["state"], expected)
        self.assertNotIn("percentage_used", direct({"ata_smart_attributes": {"table": [
            {"id": 231, "name": "Unknown_Attribute", "raw": {"value": 0}, "value": 10}]}}))

    def test_nvme_fields_including_zero(self):
        data = {"smart_status": {"passed": True}, "nvme_smart_health_information_log": {
            "percentage_used": 0, "media_errors": 4, "num_err_log_entries": 5, "unsafe_shutdowns": 2}}
        with patch.object(smart, "udisks", side_effect=smart.ReadError("no_bus")), \
             patch.object(Path, "lstat") as lstat, patch.object(smart, "run", return_value=reply(data)) as run:
            lstat.return_value.st_mode = stat.S_IFBLK
            row = smart.read_drive(NVME, DEV, NOW)
            self.assertEqual(row["percentage_used"], 0)
            self.assertEqual(row["media_errors"], 4)
            self.assertEqual(row["error_log_entries"], 5)
            self.assertEqual(row["unsafe_shutdowns"], 2)
            self.assertEqual(row["method"], "smartctl nvme")
            self.assertNotIn("-n", run.call_args.args[0])

    def test_bad_output_permissions_missing_tool_and_timeout(self):
        for err, reason in [(FileNotFoundError(), "tool_missing"), (PermissionError(), "denied"),
                            (subprocess.TimeoutExpired("smartctl", 6), "timeout"),
                            (subprocess.CompletedProcess([], 3, b"wrong SECRET", b""), "bad_reply")]:
            with patch.object(smart, "udisks", side_effect=smart.ReadError("no_interface")), \
                 patch.object(Path, "lstat") as st, patch.object(subprocess, "run", side_effect=[err]):
                st.return_value.st_mode = stat.S_IFBLK
                row = smart.read_drive(USB, DEV, NOW)
                self.assertEqual(row["attempts"][-1]["reason"], reason)
                self.assertNotIn("SECRET", json.dumps(row))

    def test_no_raw_device_access_on_regular_file_or_symlink(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(smart, "run") as run:
            for name in ("sda", "sdb"):
                path = Path(tmp)/name
                if name == "sda":
                    path.touch()
                else:
                    path.symlink_to("sda")
                with self.assertRaisesRegex(smart.ReadError, "not_exposed"):
                    smart.smartctl(path, "auto")
            run.assert_not_called()


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.opts = {"smart_device": "auto", "min_free_mib": 0}
        self.m = monitor.Monitor(self.folder, self.opts)
        self.m.storage_status = {"state": "ok", "devices": [ATA, USB]}

    def test_failure_on_one_disk_does_not_hide_other_or_duplicate_alarms(self):
        def read(item, dev, now):
            return smart.result("failing" if item == USB else "ok", device=item["device"], ts=now)
        with patch.object(smart, "read_drive", side_effect=read):
            self.m.smart_tick(0)
            self.m.smart_tick(900)
            self.assertEqual(len(self.m.store.events()), 1)
            self.assertIn("sdb", self.m.store.events()[0]["detail"])
        self.assertEqual(self.m.store.storage_events()["counts"], {"smart_failure": 1})

    def test_replacement_at_same_path_has_independent_alarm(self):
        self.m.storage_status = {"state": "ok", "devices": [USB]}
        with patch.object(smart, "read_drive", side_effect=[
                smart.result("failing", device="sdb", ts=NOW),
                smart.result("failing", device="sdb", ts=NOW+10)]):
            self.m.smart_tick(0)
            self.m.storage_status = {"state": "ok", "devices": [dict(USB, diskseq=7)]}
            self.m.smart_tick(10)
        self.assertEqual(self.m.store.storage_events()["counts"], {"smart_failure": 2})

    def test_bad_disk_reply_and_missing_space(self):
        with patch.object(smart, "read_drive", side_effect=[ValueError("SECRET"), smart.result("ok", device="sdb", ts=NOW)]), \
             patch.object(self.m.store, "writable", return_value=False):
            self.m.smart_tick(10)
        state = self.m.storage_probe.probe.snapshot([ATA, USB], 10)
        self.assertEqual([r["reason"] for r in state["smart_drives"]], ["internal", "ok"])
        self.assertNotIn("SECRET", json.dumps(state))
        self.assertEqual(self.m.store.smart_history(0, NOW*2), [])

    def test_single_zip_mixed_smart_results_and_gap_history(self):
        def host(name, now):
            if name == "sdb":
                raise smart.ReadError("no_interface")
            return smart.result("ok", measured_ts=now, temperature_c=31, percentage_used=10, bad_sectors=0)

        mono = smart.time.monotonic()
        with patch.object(smart, "udisks", side_effect=host), \
             patch.object(smart, "smartctl", side_effect=smart.ReadError("denied")), \
             patch.object(smart.time, "time", return_value=NOW):
            self.m.smart_tick(mono)
            self.m.smart_tick(mono+10)
        status = self.m.storage_snapshot()
        self.assertEqual(status["smart"]["reason"], "denied")
        self.assertEqual(len(status["smart_drives"]), 2)
        sample = smart.compact_health(status)
        self.assertNotIn("attempts", json.dumps(sample))
        self.m.store.sample({"ts": NOW+10, "boot_id": "a"*32, "storage_health": sample})
        self.m.store.sample({"ts": NOW+500, "boot_id": "b"*32, "uptime_s": 30})
        with patch.object(smart, "run", side_effect=AssertionError("export must not query hardware")):
            _, out = self.m.reports.build(NOW+550)
        with zipfile.ZipFile(io.BytesIO(out)) as z:
            self.assertIsNone(z.testzip())
            report = json.loads(z.read("smart.json"))
            self.assertEqual(len(report["history"]), 2)
            self.assertEqual(len(report["drives"]), 2)
            self.assertEqual(report["drives"][0]["percentage_used"], 10)
            self.assertEqual(report["drives"][1]["attempts"][0]["reason"], "no_interface")
            self.assertEqual(report["drives"][1]["attempts"][1]["reason"], "denied")
            self.assertIn("SMART vóór onderbreking · sda", z.read("SAMENVATTING.txt").decode())
            self.assertIn("Toegang geweigerd", z.read("SAMENVATTING.txt").decode())
            analysis = json.loads(z.read("analyse.json"))["incidents"][0]
            self.assertEqual(len(analysis["smart_before"]), 2)
            self.assertNotIn("storage", analysis["signals"])
            manifest = json.loads(z.read("manifest.json"))
            self.assertEqual(manifest["smart_records"], 2)
            self.assertIn("smart.json", manifest["files"])
        self.assertEqual(self.m.store.events(), [])

    def test_persistent_migration_and_bounded_history(self):
        store = self.m.store
        store.sample({"ts": NOW, "ram_pct": 57})
        store.set("existing", 123)
        with store.connect() as db:
            db.execute("DROP TABLE smart_history")  # simulate 0.4.0
        updated = monitor.Monitor(self.folder, {"smart_device": "/dev/sdb"})
        self.assertEqual(updated.store.latest()["ram_pct"], 57)
        self.assertEqual(updated.store.get("existing"), 123)
        self.assertEqual(updated.storage_probe.probe.config, "/dev/sdb")
        updated.store.save_smart([smart.result("ok", ts=NOW+i, device="sdb") for i in range(1100)])
        self.assertEqual(len(updated.store.smart_history(NOW, NOW+1100)), 1024)
        updated.store.prune(NOW+86400+1099, 7)
        self.assertEqual(len(updated.store.smart_history(NOW, NOW+1100)), 1)
        self.assertEqual(updated.store.latest()["ram_pct"], 57)

    def test_warning_before_gap_not_confused_with_new_boot(self):
        self.m.store.sample({"ts": NOW, "boot_id": "c"*32, "storage_health": {"smart": smart.result("warning")}})
        self.m.store.sample({"ts": NOW+600, "boot_id": "d"*32, "storage_health": {"smart": smart.result("ok")}})
        report = self.m.reports.analyze(NOW+601)
        gap = report["incidents"][0]
        self.assertIn("storage", gap["signals"])
        self.assertEqual(gap["cause"], "Onbekend")
        self.assertEqual(gap["smart_before"][0]["state"], "warning")


class BusIntegrationTests(unittest.TestCase):
    def test_busctl_against_isolated_udisks_stub(self):
        import shutil
        import socket
        if not all(shutil.which(exe) for exe in ("dbus-run-session", "busctl", "/usr/bin/python3")):
            self.skipTest("Requires Linux with D-Bus and system Python")
        if subprocess.run(["/usr/bin/python3", "-c", "from gi.repository import Gio, GLib"],
                          capture_output=True).returncode:
            self.skipTest("Requires system python3-gi")
        try:
            with socket.socket(socket.AF_UNIX):
                pass
        except PermissionError:
            self.skipTest("This environment restricts Unix domain sockets")
        subprocess.run(["dbus-run-session", "--", "/usr/bin/python3",
                        str(ROOT/"tests/udisks_fixture.py")], check=True, timeout=25)
