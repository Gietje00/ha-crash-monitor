"""Read SMART from UDisks2 or an already accessible block device.

Only export allow-listed measurements and diagnostic codes. Never pass through
drive object paths (which often include serial numbers), stderr or JSON blobs.
"""
import json
import math
from pathlib import Path
import re
import stat
import subprocess
import time

INTERVAL = 15 * 60
MAX_DRIVES = 8
DISK = re.compile(r"sd[a-z]{1,3}|nvme[0-9]+n[0-9]+|mmcblk[0-9]+")
UDISKS = "org.freedesktop.UDisks2"
BASE = "/org/freedesktop/UDisks2"
ATA = UDISKS + ".Drive.Ata"
NVME = UDISKS + ".NVMe.Controller"
MESSAGES = {
    "disabled": "SMART is uitgeschakeld. Vul auto in om alle ondersteunde schijven te volgen.",
    "pending": "De eerste SMART-controle wordt voorbereid.",
    "invalid_device": "Vul alleen auto of een schijfpad zoals /dev/sdb in. Laat de veldnaam en het partitienummer weg.",
    "no_drives": "Geen geschikte fysieke schijf gevonden. De monitor controleert opnieuw zodra er een schijf verschijnt.",
    "missing": "De ingestelde schijf ontbreekt in het schijfoverzicht. Controleer het pad of kies auto.",
    "unsupported": "Voor deze schijf is geen ondersteunde SMART-methode gevonden.",
    "standby": "De schijf staat in slaapstand. De controle is overgeslagen.",
    "smart_off": "SMART staat op de schijf uit. De monitor wijzigt dit niet.",
    "no_bus": "De systeemdienst UDisks is niet bereikbaar via D-Bus.",
    "no_drive": "UDisks koppelt deze schijf niet aan een station.",
    "no_interface": "UDisks biedt voor deze schijf geen SMART-interface aan.",
    "no_values": "De bron geeft geen bruikbaar SMART-oordeel.",
    "not_exposed": "Het apparaat is niet rechtstreeks beschikbaar in de app.",
    "denied": "Toegang geweigerd. De app heeft geen toestemming voor deze uitleesmethode.",
    "protocol": "De schijf of USB-adapter herkent dit SMART-commando niet.",
    "unreadable": "Het uitlezen is mislukt. Controleer de metingen en kernelmeldingen in de ZIP.",
    "bus_missing": "Het hulpprogramma busctl ontbreekt.",
    "tool_missing": "Het hulpprogramma smartctl ontbreekt.",
    "bad_reply": "Het antwoord van de schijfdienst is onvolledig of ongeldig.",
    "timeout": "De schijf of schijfdienst reageerde te laat.",
    "stale": "Alleen een verouderde SMART-meting beschikbaar. De huidige toestand is onbekend.",
    "partial": "Enkele meetwaarden zijn beschikbaar. Het SMART-oordeel ontbreekt.",
    "warning": "SMART meldt een waarschuwing. Controleer de meetwaarden en je back-up.",
    "failing": "SMART meldt een fout. Controleer direct je externe back-up.",
    "ok": "SMART meldt geen actuele fout.",
    "internal": "Deze controle kon niet worden verwerkt. Andere metingen gaan door.",
}


def result(reason, **fields):
    state = reason if reason in {"ok", "failing", "warning", "partial", "stale", "disabled",
                                 "pending", "invalid_device"} else "unavailable"
    return dict(state=state, reason=reason, message=MESSAGES[reason], **fields)


class ReadError(Exception):
    """Fixed diagnostic codes only."""


def number(value, lower=0, upper=2**64 - 1):
    if type(value) in (float, int) and lower <= value <= upper and math.isfinite(value):
        return value
    return None


def metric(data, key, value, lower=0, upper=2**64 - 1):
    if number(value, lower, upper) is not None:
        data[key] = value


def error_code(text, default):
    text = text.lower()
    if any(part in text for part in ("permission denied", "operation not permitted", "access denied",
                                     "not authorized", "not authorised", "accessdenied", "not permitted")):
        return "denied"
    if any(part in text for part in ("wouldwakeup", "would wake", "would spin", "standby mode", "sleep mode")):
        return "standby"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "unknown interface" in text or "no such interface" in text or "no interface" in text:
        return "no_interface"
    if "unknown object" in text or "does not exist" in text:
        return "no_drive"
    if any(part in text for part in ("unsupported", "not supported", "invalid field in scsi",
                                     "unknown usb bridge", "invalid opcode", "unsupported scsi opcode")):
        return "protocol"
    if ("failed to connect to" in text or "serviceunknown" in text or "not provided by any" in text
            or "failed to get property drive: the name" in text):
        return "no_bus"
    return default


def run(args, timeout):
    try:
        # Keep supervisor credentials out of subprocess environments.
        return subprocess.run(args, capture_output=True, timeout=timeout, check=False,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except FileNotFoundError:
        raise ReadError("bus_missing" if args[0] == "busctl" else "tool_missing") from None
    except PermissionError:
        raise ReadError("denied") from None
    except subprocess.TimeoutExpired:
        raise ReadError("timeout") from None
    except OSError:
        raise ReadError("unreadable") from None


def decoded(raw):
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ReadError("bad_reply") from None
    if not isinstance(value, dict):
        raise ReadError("bad_reply")
    return value


def bus(verb, path, interface, member, *args):
    response = run(["busctl", "--system", "--json=short", "--timeout=3s",
                    "--allow-interactive-authorization=no", verb, UDISKS, path,
                    interface, member, *args], 4)
    if response.returncode:
        reason = "no_drive" if member == "Drive" else "unreadable"
        raise ReadError(error_code(response.stderr.decode(errors="replace"), reason))
    if member == "SmartUpdate":
        return None  # void reply
    data = decoded(response.stdout).get("data")
    if verb == "call":
        if not isinstance(data, list) or len(data) != 1:
            raise ReadError("bad_reply")
        return data[0]
    return data


def properties(data):
    if not isinstance(data, dict):
        raise ReadError("bad_reply")
    return {k: v["data"] for k, v in data.items() if isinstance(v, dict) and "data" in v}


# ATA IDs are vendor-specific. Only interpret named counters and percentages.
COUNTERS = {
    "reallocated-sector-ct": 5, "reallocated-sector-count": 5,
    "reported-uncorrect": 187, "reported-uncorrectable": 187,
    "command-timeout": 188, "current-pending-sector": 197,
    "offline-uncorrectable": 198, "udma-crc-error-count": 199,
    "interface-crc-error-count": 199,
}


def ata_attribute(data, ident, name, normalized, count):
    if not isinstance(name, str) or type(ident) is not int:
        return
    name = name.lower().replace("_", "-")
    if name in COUNTERS and ident == COUNTERS[name] and number(count) is not None:
        data.setdefault("attributes", {})[str(ident)] = count
    elif name in {"ssd-life-left", "percent-lifetime-remaining", "remaining-lifetime-perc",
                  "percent-lifetime-remain", "remaining-life-perc"} and number(normalized, 0, 100) is not None:
        data["percentage_used"] = 100 - normalized
    elif name in {"percentage-used", "percent-lifetime-used", "percentage-used-endurance-indicator"}:
        metric(data, "percentage_used", count, 0, 255)


def read_attributes(data, raw, nvme):
    if nvme:
        attrs = properties(raw)
        for key, source in (("percentage_used", "percent_used"), ("media_errors", "media_errors"),
                            ("unsafe_shutdowns", "unsafe_shutdowns"), ("error_log_entries", "num_err_log_entries")):
            metric(data, key, attrs.get(source))
    elif isinstance(raw, list):
        for row in raw[:256]:
            if isinstance(row, list) and len(row) >= 8:
                # UDisks "pretty" values with unknown units are not raw counters.
                ata_attribute(data, row[0], row[1], row[3], row[6] if row[7] in (1, 3) else None)
    else:
        raise ReadError("bad_reply")


def healthy_state(data, passed, warning=False):
    if passed is False:
        return "failing"
    if warning or data.get("percentage_used", 0) >= 100 or data.get("bad_sectors", 0) > 0:
        return "warning"
    if passed is True:
        return "ok"
    return "partial" if data else "no_values"


def udisks(name, now):
    """Only address the exact block object and its UDisks drive. No enumerating all host objects."""
    drive = bus("get-property", BASE + "/block_devices/" + name, UDISKS + ".Block", "Drive")
    if not isinstance(drive, str) or not re.fullmatch(BASE + r"/drives/[a-zA-Z0-9_]+", drive):
        raise ReadError("no_drive")
    nvme = name.startswith("nvme")
    interface = NVME if nvme else ATA

    def info():
        return properties(bus("call", drive, "org.freedesktop.DBus.Properties", "GetAll", "s", interface))

    props = info()
    if not props:
        raise ReadError("no_interface")
    if not nvme:
        if props.get("SmartSupported") is False:
            raise ReadError("unsupported")
        if props.get("SmartEnabled") is False:
            raise ReadError("smart_off")
    options = ["auth.no_user_interaction", "b", "true"]
    if not nvme:
        options += ["nowakeup", "b", "true"]
    params = ["a{sv}", str(len(options) // 3), *options]
    measured = number(props.get("SmartUpdated"), 1, now + 60)
    if not measured or now - measured >= INTERVAL:
        try:
            bus("call", drive, interface, "SmartUpdate", *params)
            props = info()
            measured = number(props.get("SmartUpdated"), 1, now + 60)
        except ReadError as exc:
            if measured:
                return result("stale", measured_ts=measured, update_error=str(exc), update_message=MESSAGES[str(exc)])
            raise
    if not measured:
        raise ReadError("no_values")
    if now - measured >= INTERVAL:
        return result("stale", measured_ts=measured)

    data = {}
    temp = number(props.get("SmartTemperature"), 200, 500)
    if temp is not None:
        data["temperature_c"] = round(temp - 273.15, 1)
    if nvme:
        critical = props.get("SmartCriticalWarning")
        passed = True if critical == [] else None
        warning = isinstance(critical, list) and bool(critical)
        if isinstance(critical, list):
            data["critical_warnings"] = len(critical)
        metric(data, "power_on_hours", props.get("SmartPowerOnHours"))
    else:
        passed = props.get("SmartFailing")
        passed = not passed if type(passed) is bool else None
        metric(data, "bad_sectors", props.get("SmartNumBadSectors"))
        metric(data, "attributes_failing", props.get("SmartNumAttributesFailing"))
        metric(data, "attributes_failed_past", props.get("SmartNumAttributesFailedInThePast"))
        seconds = number(props.get("SmartPowerOnSeconds"), 1)
        if seconds:
            data["power_on_hours"] = int(seconds // 3600)
        warning = data.get("attributes_failing", 0) > 0
    attr_error = None
    try:
        read_attributes(data, bus("call", drive, interface, "SmartGetAttributes", *params), nvme)
    except ReadError as exc:
        attr_error = str(exc)
    reading = result(healthy_state(data, passed, warning), measured_ts=measured, **data)
    if attr_error:
        reading["attributes_error"] = attr_error
        reading["attributes_message"] = MESSAGES[attr_error]
    return reading


def smartctl(path, mode):
    """Fixed read-only requests. Never enable SMART, run tests or send vendor commands."""
    try:
        if not stat.S_ISBLK(path.lstat().st_mode):
            raise ReadError("not_exposed")
    except PermissionError:
        raise ReadError("denied") from None
    except OSError:
        raise ReadError("not_exposed") from None
    args = ["smartctl", "-j", "-q", "noserial", "-H", "-A", "-d", mode]
    if mode != "nvme":
        args += ["-n", "standby"]
    proc = run([*args, str(path)], 6)
    code = proc.returncode
    if not 0 <= code <= 255:
        raise ReadError("unreadable")
    try:
        payload = decoded(proc.stdout)
    except ReadError:
        text = (proc.stderr + proc.stdout)[:4096].decode(errors="replace")
        return result(error_code(text, "bad_reply"), exit_status=code)

    def obj(key):
        value = payload.get(key)
        return value if isinstance(value, dict) else {}

    detail = proc.stderr[:4096].decode(errors="replace") + str(obj("smartctl").get("messages", ""))[:4096]
    data = {}
    metric(data, "temperature_c", obj("temperature").get("current"), -73, 227)
    metric(data, "power_on_hours", obj("power_on_time").get("hours"))
    nvme = obj("nvme_smart_health_information_log")
    for field in ("media_errors", "unsafe_shutdowns", "percentage_used", "num_err_log_entries"):
        metric(data, "error_log_entries" if field == "num_err_log_entries" else field, nvme.get(field))
    rows = obj("ata_smart_attributes").get("table", [])
    if isinstance(rows, list):
        for row in rows[:256]:
            if isinstance(row, dict) and isinstance(row.get("raw"), dict):
                ata_attribute(data, row.get("id"), row.get("name"), row.get("value"), row["raw"].get("value"))
    passed = obj("smart_status").get("passed")
    if code & 8:
        passed = False
    critical = number(nvme.get("critical_warning"))
    warning = bool(code & 16 or critical)
    state = healthy_state(data, passed, warning)
    if state not in ("failing", "warning"):
        if code & 7:
            state = "partial" if data or passed is True else error_code(detail, "unreadable")
        elif state == "no_values":
            state = error_code(detail, "no_values")
    return result(state, exit_status=code, **data)


def read_drive(item, dev, now):
    name = item["device"]
    if not DISK.fullmatch(name):
        return result("invalid_device")
    if name.startswith("mmcblk"):
        return result("unsupported", device=name, ts=now, attempts=[])
    if name.startswith("nvme"):
        modes = ["nvme"]
    elif item.get("transport") == "usb":
        modes = ["sat", "sat,12"]
    else:
        modes = ["auto"]

    attempts = []
    best = None
    for mode in ["udisks", *modes]:
        method = "UDisks2" if mode == "udisks" else "smartctl " + mode
        try:
            item_result = udisks(name, now) if mode == "udisks" else smartctl(dev / name, mode)
        except ReadError as exc:
            item_result = result(str(exc))
        item_result.update(method=method, device=name, ts=now)
        if mode != "udisks" and item_result["state"] in ("ok", "failing", "warning", "partial"):
            item_result["measured_ts"] = now
        attempt = {k: item_result[k] for k in ("method", "reason", "message", "exit_status",
                                               "attributes_error", "update_error", "measured_ts") if k in item_result}
        attempts.append(attempt)
        reason = item_result["reason"]
        if best is None or reason not in ("not_exposed", "tool_missing") or best["reason"] == "no_bus":
            best = item_result
        # A standby check, a failed health check and an I/O timeout are final.
        if reason in ("ok", "warning", "failing", "standby", "smart_off", "partial", "timeout"):
            break
        if reason == "stale" and item_result.get("update_error"):
            break
        # Retry with a 12-byte command only on a clear SAT compatibility error.
        if mode != "udisks" and reason != "protocol":
            break
    return {**best, "attempts": attempts}


def identity(item):
    return tuple(item.get(k) for k in ("device", "diskseq", "model", "port", "vendor_id", "product_id", "size_bytes"))


def selection(config, devices):
    value = config.strip() if isinstance(config, str) else ""
    if not value or value == "off":
        return [], result("disabled")
    if value == "auto":
        targets = [d for d in devices if DISK.fullmatch(d["device"]) and not d["device"].startswith("mmcblk")]
        return targets, None if targets else result("no_drives")
    name = value.removeprefix("/dev/")
    if not DISK.fullmatch(name):
        return [], result("invalid_device")
    target = next((d for d in devices if d["device"] == name), None)
    if not target:
        return [], result("missing", device=name)
    return [target], None


class Probe:
    """One writer, immutable cached results. Inventory polling never waits for a SMART read."""
    def __init__(self, value, dev=Path("/dev")):
        self.config = value.strip() if isinstance(value, str) else ""
        if self.config == "off":
            self.config = ""
        self.dev = Path(dev)
        self.cache = {}

    def refresh(self, devices, mono, stop=None):
        targets, _ = selection(self.config, devices)
        keys = {identity(d) for d in targets[:MAX_DRIVES]}
        self.cache = {k: v for k, v in self.cache.items() if k in keys}
        fresh = []
        for item in targets[:MAX_DRIVES]:
            if stop and stop.is_set():
                break
            key = identity(item)
            last = self.cache.get(key)
            if last and mono - last[0] < INTERVAL:
                continue
            now = int(time.time())
            try:
                reading = read_drive(item, self.dev, now)
            except Exception:
                # A malformed drive reply must not stall monitoring of the next disk.
                reading = result("internal", device=item["device"], ts=now)
            self.cache = {**self.cache, key: (mono, reading)}
            fresh.append(reading)
        return fresh

    def snapshot(self, devices, mono):
        targets, empty = selection(self.config, devices)
        cache = self.cache
        readings = []
        for item in targets[:MAX_DRIVES]:
            cached = cache.get(identity(item))
            if cached is None:
                reading = result("pending", device=item["device"])
            elif mono - cached[0] > INTERVAL + 60:
                reading = result("stale", device=item["device"], ts=cached[1]["ts"],
                                 measured_ts=cached[1].get("measured_ts"))
            else:
                reading = cached[1]
            readings.append(reading)
        if empty and empty.get("device"):
            readings.append(empty)
        # Keep the 0.4.0 single-disk object available for existing consumers.
        priority = ("failing", "warning", "unavailable", "stale", "partial", "pending", "ok")
        primary = empty or min(readings, key=lambda r: priority.index(r["state"]))
        return {"smart": primary, "smart_drives": readings, "smart_interval_s": INTERVAL,
                "smart_omitted": max(0, len(targets) - MAX_DRIVES),
                "smart_mode": "auto" if self.config == "auto" else "single" if self.config else "off"}


def compact_health(status):
    """Avoid copying the entire probe log into every five- or ten-second sample."""
    keys = ("device", "drive_id", "state", "reason", "ts", "measured_ts", "temperature_c", "percentage_used",
            "attributes", "bad_sectors", "media_errors", "exit_status")
    def compact(row):
        return {key: row[key] for key in keys if key in row}
    data = {k: v for k, v in status.items() if not k.startswith("smart")}
    data["smart"] = compact(status.get("smart", {}))
    if len(status.get("smart_drives", [])) > 1:
        data["smart_drives"] = [compact(row) for row in status["smart_drives"]]
    return data
