"""One-second evidence and progress clocks, independent of the database writer."""
from collections import deque
import gzip
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import threading
import time
import zlib

import advanced
import logbook

SCHEMA = """
CREATE TABLE IF NOT EXISTS flight (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, boot TEXT, payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS flight_time ON flight(ts);
"""
LABELS = {
    "write_error": "Meting kon niet worden opgeslagen",
    "reserve": "Opslag gepauzeerd door de vrije-ruimtegrens",
    "write_stall": "Bevestiging van databaseopslag blijft uit",
    "disk_stall": "Openstaande schijfopdrachten zonder gemeten voortgang",
    "blocked": "Taken herhaaldelijk in niet-onderbreekbare wachtstand",
    "worker_late": "Een onderdeel van de monitor loopt achter",
    "live_kernel": "Live kernelwaarschuwing ontvangen",
    "fast_gap": "Onderbreking in de secundemetingen",
}
WORKERS = {"sample": "Volledige meting", "fast": "Secundemeting", "journal": "Kernellog",
           "network": "Verbindingen", "storage": "USB-inventaris", "smart": "SMART",
           "resources": "Appstatistieken", "logs": "Logboeken", "external": "Externe meldingen",
           "witness": "Tweede apparaat", "kernel": "Live kernelcontrole", "tasks": "Wachtende taken"}
DEVICE = re.compile(r"(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|nvme\d+n\d+|mmcblk\d+)")
STALL = 10
RING = 300


def number(text, key):
    match = re.search(r"^" + key + r"\s+(\d+)", text, re.M)
    return int(match[1]) if match else None


class Probe:
    """No file creation, fsync, SMART, network, SQLite or process walks here."""
    def __init__(self, proc=Path("/proc")):
        self.proc = Path(proc)
        self.previous = {}
        self.last = None
        self.blocked_since = None
        self.cpu = None

    def collect(self, now, mono, generations=None):
        reset = self.last is not None and not 0 < mono - self.last <= 3
        if reset:
            self.previous.clear()
            self.blocked_since = self.cpu = None
        self.last = mono
        stat = advanced.read(self.proc / "stat")
        blocked = number(stat, "procs_blocked")
        self.blocked_since = (mono if self.blocked_since is None else self.blocked_since) if blocked else None
        cpu = None
        try:
            vals = [int(x) for x in stat.splitlines()[0].split()[1:9]]
            cur = (sum(vals), vals[3] + vals[4])
            if self.cpu and cur[0] > self.cpu[0] and cur[1] >= self.cpu[1]:
                cpu = max(0, round(100 * (1 - (cur[1] - self.cpu[1]) / (cur[0] - self.cpu[0])), 1))
            self.cpu = cur
        except (ValueError, IndexError):
            self.cpu = None
        available = number(advanced.read(self.proc / "meminfo"), "MemAvailable:")
        psi = advanced.read(self.proc / "pressure" / "io")
        full = re.search(r"^full avg10=([0-9.]+)", psi, re.M)
        row = dict(ts=now, cpu_pct=cpu, available_kib=available, blocked_tasks=blocked,
                   blocked_s=int(mono-self.blocked_since) if self.blocked_since is not None else None,
                   io_full_pct=float(full[1]) if full else None, disks=[], flags=[])
        if reset:
            row["flags"].append("fast_gap")
        next_state = {}
        for line in advanced.read(self.proc / "diskstats").splitlines():
            p = line.split()
            if len(p) < 14 or not DEVICE.fullmatch(p[2]):
                continue
            try:
                # Kernel fields 1/5/12/16 count completions. Field 9 is a gauge.
                done = tuple(int(p[i]) for i in (3, 7, 14, 18) if len(p) > i)
                pending = int(p[11])
            except ValueError:
                continue
            name = p[2]
            key = (name, p[0], p[1], (generations or {}).get(name))
            old = self.previous.get(key)
            since = mono
            if pending and old and old[0] == done:
                since = old[1]
            if pending:
                next_state[key] = (done, since)
            seconds = int(mono - since)
            row["disks"].append(dict(device=name, pending=pending, stalled_s=seconds))
            if seconds >= STALL and "disk_stall" not in row["flags"]:
                row["flags"].append("disk_stall")
            if len(row["disks"]) >= 8:
                break
        self.previous = next_state
        if (row["blocked_s"] or 0) >= STALL:
            row["flags"].append("blocked")
        return row


class Tasks:
    """Reuse the regular PID scan. A reused PID is a new task."""
    def __init__(self, max_gap=20):
        self.max_gap = max_gap
        self.seen = {}
        self.last = None

    def scan(self, proc, mono):
        """Inspect individual threads only on a sustained signal, separately from SQLite."""
        if advanced.read(proc/"1/comm") not in ("systemd", "init"):
            return self.observe([],mono,False),False
        found = []
        seen = 0
        for pid in proc.iterdir():
            if not pid.name.isdigit():
                continue
            for thread in (pid/"task").glob("[0-9]*"):
                if not thread.name.isdigit():
                    continue
                seen += 1
                raw = advanced.read(thread/"stat")
                end = raw.rfind(")")
                if end > 0 and raw[end+2:].startswith("D "):
                    try:
                        start = int(raw[end+2:].split()[19])
                        found.append((int(thread.name),start,raw[raw.index("(")+1:end],thread))
                    except (IndexError, ValueError):
                        pass
                if seen >= 4096 or len(found)>=128:
                    return self.observe(found, mono, True), True
        return self.observe(found, mono, True), False

    def observe(self, processes, mono, visible):
        if self.last is None or not 0 < mono - self.last <= self.max_gap or not visible:
            self.seen.clear()
        self.last = mono
        if not visible:
            return None
        found = {}
        result = []
        for pid, start, name, path in processes[:128]:
            key = pid, start
            found[key] = self.seen.get(key, mono)
            raw = advanced.read(path / "wchan")
            wait = raw if re.fullmatch(r"[a-zA-Z_][\w.]{0,62}", raw) else None
            result.append(dict(pid=pid, start_ticks=start, name=logbook.clean_line(name[:32]),
                               wait=wait, observed_s=int(mono-found[key])))
        self.seen = found
        return sorted(result, key=lambda x: -x["observed_s"])[:12]


class Watch:
    """Locks only protect in-memory values. Never hold them across a probe or store call."""
    def __init__(self, interval):
        self.interval = interval
        self.deadline = 2 * interval + 5
        self.lock = threading.RLock()
        self.pulses = {}
        self.ring = deque(maxlen=RING)
        self.messages = deque(maxlen=20)
        self.last_flags = set()
        self.seq = self.saved_seq = self.dropped = 0
        self.write_start = self.last_commit = self.committed_ts = None
        self.write_ms = self.measured_ts = self.committed_at = None
        self.failure = None
        self.fail_count = 0
        self.last_failure = None
        self.kernel_state = "pending"
        self.thread_scan = None
        self.scanner = Tasks(6)
        self.tasks = None
        self.task_ts = None
        self.issue = None
        self.started = time.monotonic()

    def arm(self, names):
        with self.lock:
            self.started = time.monotonic()
            limits = dict(sample=self.deadline, fast=5, network=65, journal=100, storage=35,
                          resources=100, smart=240, logs=360, external=30, witness=25, kernel=35, tasks=12)
            self.pulses = {k: (self.started, limits[k], False) for k in names}

    def pulse(self, name):
        with self.lock:
            if name in self.pulses:
                self.pulses[name] = (time.monotonic(), self.pulses[name][1], True)

    def start_write(self, sample):
        with self.lock:
            self.measured_ts = sample["ts"]
            self.write_start = time.monotonic()
            if sample.get("process_age_s") == 0:
                self.tasks, self.task_ts = sample.get("blocked_processes"), self.measured_ts

    def failed(self, reason="write_error"):
        with self.lock:
            self.failure = reason
            self.write_start = None
            self.fail_count += 1
            self.last_failure = {"ts": int(time.time()), "kind": reason}

    def committed(self, sample, seq):
        with self.lock:
            now = time.monotonic()
            self.write_ms = round(1000*(now-self.write_start), 1) if self.write_start is not None else None
            self.last_commit = now
            self.committed_at = int(time.time())
            self.committed_ts = sample["ts"]
            self.saved_seq = max(self.saved_seq, seq)
            self.write_start = self.failure = None
            self.pulse("sample")

    def snapshot(self, mono=None):
        mono = time.monotonic() if mono is None else mono
        with self.lock:
            age = None if self.last_commit is None else max(0, int(mono-self.last_commit))
            duration = None if self.write_start is None else max(0, int(mono-self.write_start))
            workers = {key: dict(age_s=max(0, int(mono-ts)), limit_s=limit,
                                 state="late" if mono-ts > limit else ("ok" if ran else "pending"))
                       for key,(ts,limit,ran) in self.pulses.items()}
            overdue = (mono - (self.last_commit if self.last_commit is not None else self.started) > self.deadline
                       or (duration is not None and duration >= 5))
            state = self.failure or ("write_stall" if overdue else ("pending" if age is None else "ok"))
            return dict(measured_ts=self.measured_ts, committed_sample_ts=self.committed_ts,
                        committed_at=self.committed_at, commit_age_s=age, commit_ms=self.write_ms,
                        write_in_progress_s=duration, write_state=state, failed_writes=self.fail_count,
                        last_failure=self.last_failure, workers=workers, dropped=self.dropped,
                        latest=self.ring[-1] if self.ring else None, kernel_state=self.kernel_state,
                        kernel=list(self.messages), blocked_processes=self.tasks, processes_ts=self.task_ts,
                        pending=min(RING,self.seq-self.saved_seq), issue=self.issue, thread_scan=self.thread_scan)

    def check_tasks(self, stop, proc=Path("/proc")):
        while not stop.is_set():
            self.pulse("tasks")
            with self.lock:
                row = self.ring[-1] if self.ring else None
            if row and ((row.get("blocked_s") or 0) >= 2 or "disk_stall" in row["flags"]):
                try:
                    items,limited = self.scanner.scan(proc,time.monotonic())
                    self.thread_scan = dict(ts=int(time.time()),items=items,limited=limited)
                except OSError:
                    self.thread_scan = dict(ts=int(time.time()),items=None,limited=True)
            else:
                self.thread_scan = None
                self.scanner.seen.clear()
            stop.wait(2)

    def record(self, row, external):
        now = row["ts"]
        status = self.snapshot()
        scan = status.get("thread_scan")
        if scan and 0 <= now-scan["ts"] <= 3:
            row["thread_scan"] = scan
        row["write_state"] = status["write_state"]
        row["commit_age_s"] = status["commit_age_s"]
        row["commit_ms"] = status["commit_ms"]
        row["committed_at"] = status["committed_at"]
        row["committed_sample_ts"] = status["committed_sample_ts"]
        row["late"] = [k for k,w in status["workers"].items() if w["state"] == "late"]
        if row["late"]:
            row["flags"].append("worker_late")
        if status["write_state"] in LABELS:
            row["flags"].append(status["write_state"])
        recent = [item["kind"] for item in status["kernel"] if 0 <= now-item["ts"] <= 3]
        if recent:
            row["kernel"] = sorted(set(recent))
            row["flags"].append("live_kernel")
        with self.lock:
            self.seq += 1
            row["seq"] = self.seq
            if len(self.ring) == RING and self.ring[0]["seq"] > self.saved_seq:
                self.dropped += 1
            self.ring.append(row)
            active = set(row["flags"])
            new = active-self.last_flags
            self.last_flags = active
        for flag in new:
            external.enqueue(now, flag, "watch:%s:%s" % (flag, now//60))

    def batch(self):
        with self.lock:
            rows = [r for r in self.ring if r["seq"] > self.saved_seq]
            seq = self.seq
        if not rows:
            return seq, None
        return seq, gzip.compress(json.dumps(rows, separators=(",",":")).encode(), compresslevel=2)

    def recent(self):
        with self.lock:
            return list(self.ring)

    def kernel_message(self, line, external):
        kind = advanced.classify(line[:4096])
        if not kind or kind == "usb_connect":
            return
        now = int(time.time())
        with self.lock:
            self.messages.append(dict(ts=now, kind=kind))
        external.enqueue(now, kind, "live:%s:%s" % (kind, now//30))

    def follow(self, stop, external):
        """Forward categories immediately. Normal journal scans still retain dated, filtered lines."""
        while not stop.is_set():
            self.pulse("kernel")
            try:
                directories = logbook.journal_dirs()
                if not directories:
                    raise OSError("no journal")
                with selectors.DefaultSelector() as selector:
                    children = []
                    try:
                        for directory in directories:
                            cmd = ["journalctl", "--directory="+directory, "--no-pager", "--quiet",
                                   "-n", "0", "-f", "-o", "cat", "--grep="+advanced.PATTERN, "_TRANSPORT=kernel"]
                            child = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                            children.append(child)
                            selector.register(child.stdout, selectors.EVENT_READ, b"")
                        self.kernel_state = "following"
                        while not stop.is_set():
                            self.pulse("kernel")
                            for key,_ in selector.select(1):
                                buf = os.read(key.fd, 16384)
                                if not buf:
                                    raise OSError("journal closed")
                                *lines, tail = (key.data + buf).split(b"\n")
                                selector.modify(key.fileobj, selectors.EVENT_READ, tail[-4096:])
                                for line in lines:
                                    self.kernel_message(line.decode("utf-8","replace"), external)
                    finally:
                        for child in children:
                            child.stdout.close()
                            if child.poll() is None:
                                child.kill()
                            child.wait(timeout=2)
            except (OSError, ValueError, subprocess.SubprocessError):
                self.kernel_state = "unavailable"
                stop.wait(15)


def history(db, start, end, boot=None):
    """The batch with the last point may have committed after the requested window."""
    sql = "SELECT ts,boot,payload FROM flight WHERE ts BETWEEN ? AND ? ORDER BY ts,id"
    for stamp,session,payload in db.execute(sql, (start-3, end+RING)):
        if boot and session != boot:
            continue
        try:
            rows = json.loads(logbook.unpack(payload, 2*1024*1024))
            if not isinstance(rows, list) or len(rows) > RING:
                raise ValueError
            for row in rows:
                if start <= row["ts"] <= end:
                    yield {**row, "boot":session}
        except (ValueError, KeyError, TypeError, OSError, EOFError, zlib.error):
            yield {"ts":stamp, "issue":"onleesbaar"}


def prune(db, now, days, threshold):
    # Keep one rolling hour and the final five minutes before up to twelve gaps.
    # A slow writer can resume on the same boot, so also keep the first batch after a gap.
    cutoff = now - min(days, 7)*86400
    db.execute("DELETE FROM flight WHERE ts<?", (cutoff,))
    rows = db.execute("""SELECT prev,ts FROM
        (SELECT ts,lag(ts) OVER (ORDER BY ts) AS prev FROM samples WHERE ts>=?)
        WHERE ts-prev>? ORDER BY ts DESC LIMIT 12""", (cutoff, threshold))
    query = "DELETE FROM flight WHERE ts<?"
    args = [now-3600]
    for left,right in rows:
        query += " AND NOT (ts BETWEEN ? AND ? OR ts=?)"
        args.extend([left-RING, left, right])
    db.execute(query, args)


def evidence(db, left, start, boot, right, same_boot):
    points = list(history(db, max(left-180, start), left, boot))
    # A stalled writer can flush buffered measurements on recovery. Exclude new boots.
    if same_boot:
        points.extend(history(db, left+1, right-1, boot))
    if not points:
        return None
    tasks = {}
    for p in reversed(points):
        scan = p.get("thread_scan") or {}
        for task in scan.get("items") or []:
            if task["observed_s"]>=STALL and len(tasks)<12:
                tasks.setdefault((task["pid"],task["start_ticks"]),dict(task,ts=scan["ts"]))
    flags = {f for p in points for f in p.get("flags", []) if f in LABELS}
    return dict(count=len(points), last_ts=points[-1]["ts"], flags=sorted(flags), threads=list(tasks.values()),
                max_stalled_s=max((d["stalled_s"] for p in points for d in p.get("disks", [])), default=None),
                workers=sorted({k for p in points for k in p.get("late", [])}),
                kernel=sorted({k for p in points for k in p.get("kernel", [])}))
