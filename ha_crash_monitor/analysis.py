"""Compare pre-gap observations. A gap does not prove a crash or its cause."""
from collections import Counter
from datetime import datetime
import json
import re
import zlib

import advanced
import logbook
import trends
import watch
import witness
from zoneinfo import ZoneInfo

ZONE = ZoneInfo("Europe/Amsterdam")
DAY = 86400
WINDOW = 1800
MAX_DETAILS = 12

SIGNALS = {
    **watch.LABELS,
    "outside": "Afwijking gemeten door het tweede apparaat",
    "oom": "Geheugentekort gemeld door de kernel",
    "storage": "USB- of opslagmelding",
    "kernel": "Kernelwaarschuwing",
    "memory": "Hoge geheugendruk of RAM-bezetting",
    "cpu": "Aanhoudend hoge CPU-belasting",
    "io": "Verhoogde I/O-wachttijd",
    "heat": "Hoge gemeten temperatuur",
    "ffmpeg": "FFmpeg boven de waarschuwinggrens",
    "network": "Verbindingsfouten gemeten",
}
STORAGE = {"usb_power","usb_disconnect", "usb_reset", "usb_timeout", "uas_error", "filesystem_error",
           "disk_error", "disk_missing", "usb_speed_drop", "disk_readonly", "smart_failure", "smart_increase", "disk_latency"}
METRICS = ("cpu_pct", "ram_pct", "ram_available", "swap_pct", "temperature_c", "memory_psi_avg10",
           "io_psi_avg10", "iowait_pct", "disk_busy_pct", "disk_read_await_ms", "disk_write_await_ms",
           "ffmpeg_rss_mib", "oom_kill")
LABELS = {"reboot": "Host opnieuw gestart", "monitor": "Onderbreking binnen dezelfde opstartsessie",
          "unknown": "Onderbreking in metingen"}


def local(ts):
    return datetime.fromtimestamp(ts, ZONE).isoformat(timespec="seconds")


def duration(seconds):
    return f"{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"


def changes(db, start, end, threshold):
    """Use the timestamp index before reading any potentially large sample payloads."""
    sql = """SELECT ts FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts, id"""
    previous = db.execute("SELECT max(ts) FROM samples WHERE ts<?", (start,)).fetchone()[0]
    gaps = []
    for (ts,) in db.execute(sql, (start, end)):
        if previous is not None and ts - previous > threshold:
            gaps.append((previous, ts))
        previous = ts
    return gaps


def kernel_observations(db, session, start, end):
    """Only use dated kernel lines from the same boot. Ignore unknown timezone/format."""
    key = logbook.boot_id(session)
    if not key:
        return {}
    row = db.execute("SELECT payload FROM log_tail WHERE boot=? AND source='kernel'", (key,)).fetchone()
    if not row:
        return {}
    try:
        log = logbook.unpack(row[0])
    except (ValueError, EOFError, OSError, zlib.error):
        return {}
    found = Counter()
    for line in log.splitlines():
        match = re.match(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[-+]\d\d:?\d\d))\s", line)
        if not match:
            continue
        try:
            ts = int(datetime.fromisoformat(match[1]).timestamp())
        except (ValueError, OverflowError):
            continue
        if start <= ts <= end:
            kind = advanced.classify(line)
            if kind:
                found[kind] += 1
    return dict(found)


def detail(db, left, right, begin, options):
    next_row = db.execute("SELECT payload FROM samples WHERE ts=? ORDER BY id LIMIT 1", (right,)).fetchone()
    after = json.loads(next_row[0]) if next_row else {}
    rows = db.execute("""SELECT payload FROM samples WHERE ts BETWEEN ? AND ?
                         ORDER BY ts DESC,id DESC LIMIT 400""", (begin, left))
    samples = []
    for (payload,) in rows:
        sample = json.loads(payload)
        if samples and sample.get("boot_id") != samples[0].get("boot_id"):
            break
        samples.append(sample)
    if not samples:
        return None
    last = samples[0]
    prev_id, next_id = last.get("boot_id"), after.get("boot_id")
    u1, u2 = last.get("uptime_s"), after.get("uptime_s")
    boot_at = right - u2 if isinstance(u2, (float, int)) and u2 >= 0 else None
    if prev_id and next_id:
        kind = "reboot" if prev_id != next_id else "monitor"
    elif boot_at is not None and left < boot_at <= right and u1 is not None:
        kind = "reboot"
    else:
        kind = "unknown"
    if kind != "reboot" or boot_at is None or not left < boot_at <= right:
        boot_at = None
    # Keep boot-time load, normal device enumeration and later faults out of the evidence.
    end = int(boot_at) - 1 if boot_at else left
    evidence = list(db.execute("SELECT id,ts,kind FROM events WHERE ts BETWEEN ? AND ? ORDER BY ts",
                               (samples[-1]["ts"], end)))
    events = Counter(row[2] for row in evidence)
    kernel = kernel_observations(db, prev_id, samples[-1]["ts"], end)
    observed = set(events) | set(kernel)
    metrics = {}
    for key in METRICS:
        values = [s[key] for s in samples if isinstance(s.get(key), (int, float))]
        if values:
            metrics[key] = {"min": min(values), "max": max(values), "mean": round(sum(values) / len(values), 2),
                            "last": last.get(key), "count": len(values)}
    def peak(key):
        return metrics.get(key, {}).get("max", 0)
    signals = []
    if {"oom", "oom_counter"} & observed or (peak("oom_kill") > metrics.get("oom_kill", {}).get("min", 0)):
        signals.append("oom")
    storage = last.get("storage_health") or {}
    smart_before = storage.get("smart_drives") or ([storage["smart"]] if storage.get("smart") else [])
    if observed & STORAGE or any(d.get("state") in ("failing", "warning") for d in smart_before):
        signals.append("storage")
    if "kernel_warning" in observed:
        signals.append("kernel")
    if peak("memory_psi_avg10") >= 10 or peak("ram_pct") >= options.get("memory_warning_percent", 90):
        signals.append("memory")
    if len(samples) >= 3 and all((s.get("cpu_pct") or 0) >= 90 for s in samples[:3]):
        signals.append("cpu")
    if peak("iowait_pct") >= 10 or peak("io_psi_avg10") >= 10:
        signals.append("io")
    if peak("temperature_c") >= 85:
        signals.append("heat")
    if peak("ffmpeg_rss_mib") >= options.get("ffmpeg_warning_mib", 512):
        signals.append("ffmpeg")
    if set(events) & {"cloudflare_failure", "connectivity_failure", "tunnel_warning"}:
        signals.append("network")
    fast = watch.evidence(db, left, begin, prev_id, right, kind == "monitor")
    tasks = {}
    for sample in samples:
        for task in sample.get("blocked_processes") or []:
            if task["observed_s"] >= watch.STALL:
                key = (task["pid"], task["start_ticks"])
                if key not in tasks and len(tasks) < 12:
                    tasks[key] = dict(task, ts=sample["ts"])
    if fast:
        signals.extend(fast["flags"])
        for task in fast["threads"]:
            if len(tasks) < 12:
                tasks.setdefault((task["pid"],task["start_ticks"]),dict(task,thread=True))
    if tasks and "blocked" not in signals:
        signals.append("blocked")
    return {
        "fast":fast, "blocked_processes":list(tasks.values()),
        "last_ts": left, "last_local": local(left), "first_ts": right, "first_local": local(right),
        "gap_s": right - left, "boot_ts": boot_at, "boot_local": local(boot_at) if boot_at else None,
        "type": kind, "label": LABELS[kind], "uptime_s": u1, "boot_before": prev_id, "boot_after": next_id,
        "window_start": samples[-1]["ts"], "count": len(samples), "metrics": metrics,
        "smart_before": smart_before,
        "event_counts": dict(events), "kernel_log_counts": kernel, "event_ids": [e[0] for e in evidence], "signals": signals,
        "observations": [SIGNALS[key] for key in signals],
        "cause": "Onbekend",
    }


def analyze(store, now, interval, days, options, outside=()):
    threshold = max(60, 3 * interval)
    start = now - min(days, 7) * DAY
    with store.connect() as db:
        gaps = changes(db, start, now, threshold)
        latest = db.execute("SELECT MAX(ts) FROM samples WHERE ts<=?", (now,)).fetchone()[0]
        incidents = []
        for i in range(len(gaps) - 1, max(-1, len(gaps) - MAX_DETAILS - 1), -1):
            left, right = gaps[i]
            begin = max(left - WINDOW, gaps[i-1][1] if i else start)
            if left < start:
                begin = left
            item = detail(db, left, right, begin, options)
            if item:
                # The first reading on recovery is useful for comparison only.
                # Never add a warning detected after a gap to its pre-gap signals.
                end = min(right + WINDOW, gaps[i+1][0] if i+1 < len(gaps) else now)
                pairs = trends.compare(db, left, right, item["boot_before"], item["boot_after"],
                                       begin, end, item["boot_ts"])
                item["smart_comparisons"] = pairs
                item["smart_notes"] = [trends.comparison_text(pair) for pair in pairs] or [
                    "Geen vergelijkbare SMART-metingen rond deze onderbreking."]
                remote = witness.compare(outside,left,(item["boot_ts"] or right)-1)
                item["witness"] = remote
                if remote:
                    repeated = [f"{msg} ({v['count']}×)" for msg,v in remote["observations"].items()
                                if v["count"] >= 2]
                    if repeated:
                        item["signals"].append("outside")
                        item["observations"].extend(repeated)
                incidents.append(item)
    repeated = Counter(signal for item in incidents for signal in item["signals"])
    patterns = [f"{SIGNALS[key]} bij {n} van {len(incidents)} onderbrekingen"
                for key, n in repeated.most_common() if n >= 2]
    details = Counter()
    for gap in incidents:
        details.update({t["name"] + " in wachtstand D" for t in gap["blocked_processes"]})
        details.update({watch.WORKERS[k]+" liep achter" for k in (gap["fast"] or {}).get("workers",[])
                        if k in watch.WORKERS})
        details.update({msg for msg,v in (gap["witness"] or {}).get("observations",{}).items() if v["count"]>=2})
    patterns.extend(f"{reason} bij {n} van {len(incidents)} onderbrekingen"
                    for reason,n in details.most_common(10) if n>=2)
    if len(incidents) > 1 and all(not item["signals"] and item["count"] >= 3
                                  and {"ram_pct", "cpu_pct"} <= item["metrics"].keys() for item in incidents):
        patterns.append("Geen waarschuwingsgrens overschreden in de vergeleken meetvensters.")
    return {"ts": now, "from": start, "threshold_s": threshold, "total": len(gaps),
            "count_24h": sum(right >= now - DAY for _, right in gaps),
            "active_since": latest if latest and now - latest > threshold else None,
            "incidents": incidents, "patterns": patterns,
            "note": "Het meetgat ligt tussen twee metingen. De duur van de storing en de oorzaak zijn onbekend. "
                    "Ook gepland onderhoud kan een onderbreking geven."}
