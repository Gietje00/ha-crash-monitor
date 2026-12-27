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
import logbook
import memory_info as ram
import monitor

GIB = 2**30
BOOT = "a"*32
KERNEL = """DMI: Memory slots populated: 2/2
Memory: 3207140K/3598724K available (19488K kernel code, 386504K reserved)"""
DEVICES = """E:MEMORY_ARRAY_NUM_DEVICES=2
E:MEMORY_DEVICE_0_LOCATOR=DIMM1
E:MEMORY_DEVICE_0_SIZE=4294967296
E:MEMORY_DEVICE_0_MANUFACTURER=First
E:MEMORY_DEVICE_0_SERIAL_NUMBER=NEVER_SHOW_THIS
E:MEMORY_DEVICE_0_ASSET_TAG=PRIVATE_TAG
E:MEMORY_DEVICE_1_LOCATOR=DIMM2
E:MEMORY_DEVICE_1_SIZE=8589934592
E:MEMORY_DEVICE_1_TYPE=DDR3
E:MEMORY_DEVICE_1_MANUFACTURER=Second
E:MEMORY_DEVICE_1_PART_NUMBER=DEMO-RAM
E:MEMORY_DEVICE_1_CONFIGURED_SPEED_MTS=1333
E:MEMORY_DEVICE_1_SPEED_MTS=1600
"""


class MemoryTests(unittest.TestCase):
    def test_two_slots_can_have_unknown_capacity(self):
        d = ram.inventory("", KERNEL, int(3.3 * GIB))
        self.assertEqual((d["populated"], d["slots"]), (2, 2))
        self.assertIsNone(d["module_bytes"])
        self.assertEqual(d["boot_bytes"], 3598724*1024)
        self.assertFalse(d["modules"])
        self.assertFalse(d["warnings"])
        self.assertIn("2/2", next(ram.describe(d)))

    def test_modules_linux_difference_and_redaction(self):
        d = ram.inventory(DEVICES, KERNEL, int(3.3 * GIB))
        self.assertEqual(d["module_bytes"], 12*GIB)
        self.assertEqual(d["modules"][1]["configured_mts"], 1333)
        self.assertTrue(d["warnings"])
        for secret in ("NEVER_SHOW_THIS", "PRIVATE_TAG"):
            self.assertNotIn(secret, json.dumps(d) + " ".join(ram.describe(d)))
        self.assertIn("8.00 GiB · DDR3 · Second · DEMO-RAM", " ".join(ram.describe(d)))
        self.assertFalse(ram.inventory(DEVICES, "", int(11.25*GIB))["warnings"])

    def test_explicitly_empty_unknown_and_conflicting(self):
        text = DEVICES.split("E:MEMORY_DEVICE_1_SIZE=")[0]
        d = ram.inventory(text, "", 3*GIB)
        self.assertIsNone(d["populated"])
        self.assertIsNone(d["module_bytes"])
        d = ram.inventory(text+"E:MEMORY_DEVICE_1_PRESENT=0", "", 3*GIB)
        self.assertEqual((d["populated"], d["module_bytes"]), (1, 4*GIB))
        self.assertIn("leeg", list(ram.describe(d))[-1])
        d = ram.inventory(text+"E:MEMORY_DEVICE_1_PRESENT=0", KERNEL, 3*GIB)
        self.assertTrue(d["warnings"])
        self.assertIsNone(d["module_bytes"])

    def test_missing_and_invalid_data(self):
        d = ram.inventory("E:MEMORY_DEVICE_1_SIZE=oops", "DMI: Memory slots populated: 5/2", None)
        self.assertIsNone(d["slots"])
        self.assertIsNone(d["modules"][0]["size_bytes"])
        with patch.object(logbook, "journal_dirs", return_value=[]), \
             patch.object(logbook, "retrieve", side_effect=RuntimeError):
            d = ram.collect(BOOT, 9, Path("/nonexistent/dmi"))
            self.assertEqual(d["sources"], [])
            self.assertEqual(d["usable_bytes"], 9)

    def test_current_boot_only_and_supervisor_fallback(self):
        with patch.object(logbook, "journal_dirs", return_value=["test"]), \
             patch.object(logbook, "journal_read", return_value=KERNEL) as read, \
             patch.object(logbook, "retrieve") as get:
            with tempfile.TemporaryDirectory() as t:
                file = Path(t)/"+dmi:id"
                file.write_text(DEVICES)
                d = ram.collect(BOOT, 3*GIB, file)
                self.assertEqual(d["sources"], ["udev", "kernel"])
            self.assertIn("--boot="+BOOT, read.call_args.args[1])
            get.assert_not_called()
            read.side_effect = PermissionError
            get.return_value = (KERNEL, "Supervisor", False)
            self.assertEqual(ram.collect(BOOT, 0)["populated"], 2)
            get.assert_called_once_with(BOOT, "kernel", 10000)

    def test_api_logs_and_export(self):
        with tempfile.TemporaryDirectory() as root:
            m = monitor.Monitor(root, {})
            m.stop.set()
            with patch.object(ram, "collect", return_value=ram.inventory(DEVICES, KERNEL, 3*GIB)), \
                 self.assertLogs(monitor.LOG, "INFO") as recorded:
                m.resource_loop()
            self.assertIn("RAM DIMM2", " ".join(recorded.output))
            self.assertEqual(m.status()["memory"]["slots"], 2)
            with zipfile.ZipFile(io.BytesIO(m.reports.build(int(time.time()))[1])) as z:
                self.assertEqual(json.loads(z.read("werkgeheugen.json"))["module_bytes"], 12*GIB)
                self.assertIn("2/2", z.read("SAMENVATTING.txt").decode())
                for name in z.namelist():
                    self.assertNotIn(b"NEVER_SHOW_THIS", z.read(name))
