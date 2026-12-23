"""Exercise the actual busctl wire format on an isolated test session bus."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import time
from unittest.mock import patch

from gi.repository import Gio, GLib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ha_crash_monitor"))
import smart
import trends

BUS = os.environ["DBUS_SESSION_BUS_ADDRESS"]
BLOCK = smart.UDISKS + ".Block"
DRIVE = smart.BASE + "/drives/FAKE_UNIT_TEST"
block_xml = f"""<node><interface name="{BLOCK}">
  <property name="Drive" type="o" access="read"/>
</interface></node>"""
drive_xml = f"""<node><interface name="{smart.UDISKS}.Drive">
  <property name="WWN" type="s" access="read"/>
</interface></node>"""
ata_xml = f"""<node><interface name="{smart.ATA}">
  <property name="SmartUpdated" type="t" access="read"/>
  <property name="SmartSupported" type="b" access="read"/>
  <property name="SmartEnabled" type="b" access="read"/>
  <property name="SmartFailing" type="b" access="read"/>
  <property name="SmartTemperature" type="d" access="read"/>
  <method name="SmartUpdate"><arg type="a{{sv}}" direction="in"/></method>
  <method name="SmartGetAttributes"><arg type="a{{sv}}" direction="in"/>
    <arg type="a(ysqiiixia{{sv}})" direction="out"/></method>
</interface></node>"""
now = int(time.time())
props = {"Drive": GLib.Variant("o", DRIVE), "SmartUpdated": GLib.Variant("t", 0),
         "WWN": GLib.Variant("s", "0x50abcd3212345678"),
         "SmartSupported": GLib.Variant("b", True), "SmartEnabled": GLib.Variant("b", True),
         "SmartFailing": GLib.Variant("b", False), "SmartTemperature": GLib.Variant("d", 303.15)}
methods = []


def get_property(connection, sender, path, interface, name):
    return props[name]


def method_call(connection, sender, path, interface, method, params, invocation):
    if params.unpack() != ({"nowakeup": True, "auth.no_user_interaction": True},):
        invocation.return_dbus_error("org.example.BadOptions", "Unexpected options")
        return
    methods.append(method)
    if method == "SmartUpdate":
        props["SmartUpdated"] = GLib.Variant("t", now)
        invocation.return_value(None)
    elif method == "SmartGetAttributes":
        data = [(199, "udma-crc-error-count", 0, 100, 100, 0, 5, 1, {})]
        invocation.return_value(GLib.Variant("(a(ysqiiixia{sv}))", (data,)))


connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
connection.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                     "RequestName", GLib.Variant("(su)", (smart.UDISKS, 0)), None, Gio.DBusCallFlags.NONE, 2000, None)
for path, xml in [(smart.BASE + "/block_devices/sdb", block_xml), (DRIVE, ata_xml), (DRIVE, drive_xml)]:
    interface = Gio.DBusNodeInfo.new_for_xml(xml).interfaces[0]
    connection.register_object(path, interface, method_call, get_property, None)
loop = GLib.MainLoop()
original_run = smart.run


def session_command(args, timeout):
    assert args[:2] == ["busctl", "--system"]
    return original_run(["busctl", "--address=" + BUS, *args[2:]], timeout)


def read():
    try:
        with patch.object(smart, "run", side_effect=session_command):
            drive = trends.hardware_key(Path(__file__).parent, {"device":"sdb","transport":"usb"}, True)
            assert drive == ("wwn","50abcd3212345678"), drive
            return smart.udisks("sdb", now)
    finally:
        GLib.idle_add(loop.quit)


with ThreadPoolExecutor(max_workers=1) as executor:
    future = executor.submit(read)
    loop.run()
    row = future.result()
assert row["state"] == "ok" and row["temperature_c"] == 30, row
assert row["attributes"] == {"199": 5}, row
assert methods == ["SmartUpdate", "SmartGetAttributes"], methods
