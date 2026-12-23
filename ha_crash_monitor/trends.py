"""SMART trends. Keep the hardware identifier local, never infer a zero or an incident time."""
from collections import Counter
import gzip
import hmac
import json
from pathlib import Path
import re
import secrets

import smart

DAY = 86400
MAX_POINTS = 6144
MAX_DISKS = 64

# Only these fields can raise an increase notification. A higher temperature,
# power-on time or estimated wear is not a new disk error.
COUNTERS = {
    "188": "Opdrachttime-outs", "199": "CRC-fouten", "5": "Vervangen sectoren",
    "187": "Onherstelbare fouten", "197": "Onstabiele sectoren", "198": "Onleesbare sectoren",
    "bad_sectors": "Slechte sectoren", "media_errors": "Mediafouten",
    "error_log_entries": "Foutenlog", "unsafe_shutdowns": "Onveilige stops",
    "attributes_failing": "Attributen onder grens", "critical_warnings": "Kritieke signalen",
}
METRICS = {"temperature_c": "Temperatuur", "percentage_used": "Slijtage",
           "power_on_hours": "Bedrijfsuren", **COUNTERS}
SCHEMA = """
CREATE TABLE IF NOT EXISTS smart_disks(
    drive_id TEXT PRIMARY KEY, ts INTEGER NOT NULL, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS smart_points(
    drive_id TEXT NOT NULL, measured INTEGER NOT NULL, ts INTEGER NOT NULL,
    boot TEXT, payload TEXT NOT NULL, PRIMARY KEY(drive_id, measured));
CREATE INDEX IF NOT EXISTS smart_points_ts ON smart_points(ts);
"""


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def metric_values(row):
    """Metric names and values are allow-listed. Missing fields are absent, never zero-filled."""
    attributes = row.get("attributes") or {}
    values = {}
    for key in METRICS:
        value = attributes.get(key) if key.isdigit() else row.get(key)
        if key == "temperature_c":
            if smart.number(value, -73, 227) is not None:
                values[key] = value
        elif type(value) is int and 0 <= value < 2**64:
            values[key] = value
    return values


def fingerprint(raw, secret):
    # A tag can only be correlated inside this installation. The local key is never exported.
    return hmac.digest(secret, encode(raw).encode(), "sha256").hex()[:24]


def normalized_wwn(raw):
    value = re.sub(r"^(?:naa\.|eui\.|0x|uuid\.)", "", raw.strip().lower()).replace("-", "")
    if re.fullmatch(r"[a-f0-9]{16}|[a-f0-9]{32}", value) and len(set(value)) > 1:
        return value
    return None


def hardware_key(root, item, use_service):
    """Prefer a worldwide name. A USB bridge serial may identify only the enclosure."""
    name = item["device"]
    if not smart.DISK.fullmatch(name):
        return None
    path = Path(root) / "class" / "block" / name
    for target in (path / "wwid", path / "device/wwid"):
        try:
            wwn = normalized_wwn(target.read_text(errors="replace")[:256])
        except OSError:
            continue
        if wwn:
            return ("wwn", wwn)
    if not use_service or name.startswith("nvme"):
        return None
    try:
        drive = smart.bus("get-property", smart.BASE + "/block_devices/" + name, smart.UDISKS + ".Block", "Drive")
        if not isinstance(drive, str) or not re.fullmatch(smart.BASE + r"/drives/[a-zA-Z0-9_]+", drive):
            return None
        def get(field):
            value = smart.bus("get-property", drive, smart.UDISKS + ".Drive", field)
            return value.strip()[:256] if isinstance(value, str) else ""
        wwn = normalized_wwn(get("WWN"))
        if wwn:
            return ("wwn", wwn)
        if item.get("transport") == "sata":
            serial = get("Serial")
            if len(serial) >= 5 and len(set(serial)) > 1 and serial.lower() not in ("unknown", "none", "default"):
                return ("sata", item.get("model"), serial)
    except smart.ReadError:
        pass
    return None


class Identifiers:
    """Map a connected drive to an installation-local pseudonym."""
    def __init__(self, store, sys, boot):
        self.sys, self.boot, self.store = sys, boot, store
        key = store.get("smart_local_key")
        if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{64}", key):
            key = secrets.token_hex(32)
            store.set("smart_local_key", key)
        self.secret = bytes.fromhex(key)
        self.connected = {}
        self.ambiguous = set(store.get("smart_ambiguous", []))

    def resolve(self, devices, fresh):
        # Linux diskseq identifies an insertion within a single system boot.
        current = {smart.identity(d): d for d in devices}
        self.connected = {key: pair for key, pair in self.connected.items() if key in current}
        readings = {r["device"]: r for r in fresh}
        for key, item in current.items():
            name = item["device"]
            if name not in readings or key in self.connected or not usable(readings[name]):
                continue
            row = readings[name]
            hardware = hardware_key(self.sys, item, row.get("method") == "UDisks2")
            permanent = fingerprint(["disk", hardware, item.get("size_bytes")], self.secret) if hardware else None
            if self.boot and item.get("diskseq") is not None:
                temporary = fingerprint(["boot", self.boot, key], self.secret)
            else:
                temporary = secrets.token_hex(12)
            self.connected[key] = (permanent, temporary)
        counts = Counter(pair[0] for pair in self.connected.values())
        # A duplicated bridge WWN remains ambiguous even when one enclosure disappears.
        duplicates = {disk for disk, n in counts.items() if disk and n > 1}
        if duplicates - self.ambiguous:
            self.ambiguous.update(duplicates)
            if self.store.writable():
                self.store.set("smart_ambiguous", sorted(self.ambiguous)[:MAX_DISKS])
        result = {}
        for key, (stable, temporary) in self.connected.items():
            if stable and stable not in self.ambiguous:
                result[key[0]] = (stable, "disk")
            else:
                result[key[0]] = (temporary, "connection")
        return result


def usable(row):
    measured = row.get("measured_ts")
    return (row.get("state") in ("ok", "warning", "partial", "failing")
            and type(measured) is int and measured > 0 and type(row.get("ts")) is int
            and -60 <= row["ts"] - measured < smart.INTERVAL)


def legacy(db, item, boot, now):
    """Associate 0.4.1 readings only with the same boot, diskseq and matching saved inventory."""
    if not boot or item.get("diskseq") is None:
        return
    query = """SELECT ts, payload FROM smart_history WHERE device=? AND ts BETWEEN ? AND ? ORDER BY ts"""
    for ts, body in db.execute(query, (item["device"], now - DAY, now)):
        try:
            row = json.loads(body)
            if (not isinstance(row, dict) or row.get("drive_id") or not usable(row)
                    or row.get("ts") != ts or row.get("device") != item["device"]):
                continue
            samples = db.execute("""SELECT payload FROM samples WHERE ts BETWEEN ? AND ?
                                    ORDER BY ts,id LIMIT 16""", (ts, min(now, ts + smart.INTERVAL)))
            for (raw,) in samples:
                sample = json.loads(raw)
                if sample.get("boot_id") != boot:
                    continue
                storage = sample.get("storage_health") or {}
                rows = storage.get("smart_drives") or [storage.get("smart") or {}]
                if not any(r.get("ts") == ts and r.get("device") == item["device"]
                           and r.get("measured_ts") == row.get("measured_ts") for r in rows):
                    continue
                if any(smart.identity(d) == smart.identity(item) for d in storage.get("devices", [])):
                    yield row
                break
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            continue


def changes(before, after):
    """Compare counters only when both values exist. A decrease starts a new baseline."""
    result = {}
    for key in COUNTERS:
        previous, current = before.get(key), after.get(key)
        if previous is None or current is None:
            continue
        result[key] = {"from": previous, "to": current,
                       "delta": current - previous if current >= previous else None,
                       "reset": current < previous}
    return result


def advance(db, state, disk, row, boot):
    """Only newer source timestamps count, including after a monitor restart."""
    if not usable(row) or row["measured_ts"] <= state.get("measured_ts", 0):
        return None
    measured, ts = row["measured_ts"], row["ts"]
    values = metric_values(row)
    baseline = state.setdefault("baseline", {})
    last = state.setdefault("last", {})
    counters = {k: v for k, v in values.items() if k in COUNTERS}
    delta = changes({k: reading["value"] for k, reading in last.items()}, counters)
    for k, value in counters.items():
        new = {"value": value, "measured_ts": measured}
        if k not in baseline or delta.get(k, {}).get("reset"):
            baseline[k] = new
        if k in delta:
            delta[k]["from_ts"] = last[k]["measured_ts"]
        last[k] = new
    state.update(measured_ts=measured, device=row["device"], delta=delta,
                 scope=row["scope"], ts=ts, count=state.get("count", 0) + 1)
    point = {"ts": ts, "measured_ts": measured, "device": row["device"], "state": row["state"],
             "values": values, "delta": {k: v for k, v in delta.items() if v["reset"] or v["delta"]}}
    db.execute("INSERT INTO smart_points VALUES(?,?,?,?,?)", (disk, measured, ts, boot, encode(point)))
    return point


def alarm(db, disk, point):
    increased = {k: v for k, v in point["delta"].items() if v["delta"]}
    if not increased:
        return None
    name, ts = point["device"], point["ts"]
    detail = name + " · " + " · ".join(
        f"{COUNTERS[k]} {v['from']} → {v['to']} (+{v['delta']})" for k, v in increased.items())
    kind = "smart_increase"
    key = f"{kind}:{disk}:{point['measured_ts']}"
    # A compact report is sufficient, even if a noisy device changes on every poll.
    report = {"event": {"ts": ts, "kind": kind, "detail": detail}, "smart": point,
              "drive_id": disk, "window_end": ts, "window_seconds": 0, "sample_count": 0, "samples": []}
    saved = db.execute("""INSERT OR IGNORE INTO events(ts,kind,detail,fingerprint,report) VALUES(?,?,?,?,?)""",
                       (ts, kind, detail, key, gzip.compress(encode(report).encode(), compresslevel=3)))
    if saved.rowcount:
        return (ts, kind, key)
    return None


def save(db, disk, item, row, boot):
    record = db.execute("SELECT state FROM smart_disks WHERE drive_id=?", (disk,)).fetchone()
    state = json.loads(record[0]) if record else {}
    if not record:
        for prior in legacy(db, item, boot, row["ts"]):
            # Preserve historical readings but do not replay old alerts on upgrade.
            advance(db, state, disk, {**prior, "scope": row["scope"]}, boot)
    point = advance(db, state, disk, row, boot)
    if state:
        db.execute("INSERT OR REPLACE INTO smart_disks VALUES(?,?,?)",
                   (disk, state["ts"], encode(state)))
    return alarm(db, disk, point) if point else None


def prune(db, cutoff):
    db.execute("DELETE FROM smart_points WHERE ts < ?", (cutoff,))
    db.execute("""DELETE FROM smart_points WHERE rowid IN
                  (SELECT rowid FROM smart_points ORDER BY ts DESC LIMIT -1 OFFSET ?)""", (MAX_POINTS,))
    db.execute("""DELETE FROM smart_disks WHERE drive_id IN
                  (SELECT drive_id FROM smart_disks ORDER BY ts DESC LIMIT -1 OFFSET ?)""", (MAX_DISKS,))
    db.execute("DELETE FROM smart_points WHERE drive_id NOT IN (SELECT drive_id FROM smart_disks)")


def history(store, now, hours):
    """Graph/ZIP data. No hardware calls, no raw device identifiers."""
    since = now - hours * 3600
    drives = {}
    with store.connect() as db:
        db.execute("BEGIN")
        for disk, body in db.execute("SELECT drive_id,state FROM smart_disks ORDER BY ts DESC"):
            state = json.loads(body)
            drives[disk] = {**state, "drive_id": disk, "points": []}
        query = """SELECT drive_id,payload,boot FROM smart_points
                   WHERE ts BETWEEN ? AND ? AND measured >= ? ORDER BY measured,drive_id"""
        previous = {}
        for disk, body, boot in db.execute(query, (since, now, since)):
            if disk in drives:
                point = json.loads(body)
                if disk in previous and previous[disk] != boot:
                    point["break_before"] = True
                drives[disk]["points"].append(point)
                previous[disk] = boot
    return {"from": since, "ts": now, "hours": hours, "metrics": METRICS,
            "drives": [item for item in drives.values() if item["points"]]}


def compare(db, left, right, before_boot, after_boot, start, end, boot_at=None):
    """Pair the last measured values before a gap with the first independent values afterwards."""
    if not before_boot or not after_boot:
        return []
    query = """SELECT drive_id, payload FROM smart_points WHERE boot=? AND ts BETWEEN ? AND ?
               AND measured BETWEEN ? AND ? ORDER BY measured {}"""
    before, after = {}, {}
    for disk, raw in db.execute(query.format("DESC"), (before_boot, start, left, start, left)):
        if disk not in before:
            before[disk] = json.loads(raw)
    # On a restart the first check can precede the first ordinary sample.
    # Limit the lower bound to the new boot or to fresh data after the gap.
    lower = max(left + 1, right - 60) if before_boot != after_boot else right
    measured_from = max(left + 1, int(boot_at)) if boot_at else lower
    for disk, raw in db.execute(query.format("ASC"), (after_boot, lower, end, measured_from, end)):
        if disk not in after:
            after[disk] = json.loads(raw)
    comparisons = []
    for disk in sorted(before.keys() | after.keys()):
        old, new = before.get(disk), after.get(disk)
        values = changes(old["values"], new["values"]) if old and new else {}
        comparisons.append({"drive_id": disk, "before": old, "after": new, "counters": values})
    return comparisons


def comparison_text(comparison):
    old, new = comparison["before"], comparison["after"]
    if not (old and new):
        return (old or new)["device"] + " · Geen vergelijkbare meting " + ("na" if old else "vóór") + " de onderbreking."
    name = old["device"] if old["device"] == new["device"] else old["device"] + " → " + new["device"]
    parts = []
    for key, change in comparison["counters"].items():
        if key in ("188","199") and change["delta"] == 0:
            parts.append(f"{COUNTERS[key]} {change['to']} (ongewijzigd)")
        elif change["reset"] or change["delta"]:
            label = "nieuwe beginstand" if change["reset"] else f"+{change['delta']}"
            parts.append(f"{COUNTERS[key]} {change['from']} → {change['to']} ({label})")
    if old["device"].startswith("sd"):
        for key in ("188","199"):
            if key not in comparison["counters"]:
                parts.append(COUNTERS[key] + " onbekend")
    if not parts:
        parts.append("Vergelijkbare tellers ongewijzigd." if comparison["counters"] else "Geen vergelijkbare fouttellers.")
    return name + " · " + " · ".join(parts)
