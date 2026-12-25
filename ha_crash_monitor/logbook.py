"""Read-only, bounded log collection and filtering for the local diagnostic archive."""
import gzip
from functools import lru_cache
import io
import json
import os
from pathlib import Path
import re
import selectors
import sqlite3
import subprocess
import threading
import time
import zlib
from urllib.error import HTTPError

import diagnostics as diag

MIB = 1024 * 1024
SESSIONS = 6
SOURCES = ("host", "kernel", "core", "supervisor")
TAIL_LINES = 1500
TAIL_BYTES = 512 * 1024
FILTERED = "[afgeschermd]"
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# Discard the whole line on credential indicators. Do not try to find the end
# of a quoted password, curl header, cookie or an embedded credentials object.
SECRET = re.compile(
    r"(?i)authorization|bearer\s+|(?:^|[\s,:])basic\s+[a-z0-9+/=]+|set-cookie|cookie|"
    r"pass(?:word|wd|phrase)|wachtwoord|[\"'\s-]pwd\s*[=:]|^pwd\s*[=:]|"
    r"api[ _-]?key|access[ _-]?key|token|secret|private[ _-]?key|"
    r"command line:|cmdline|private key|x-api|api[ _-]?secret|auth[ _-]?key|"
    r"client[ _-]?id|webhook|credentials?|x-auth|authentication[\"' ]*[:=]|"
    r"\b(?:username|user|login|key|session|code|pin|psk|ssid|auth|passwd|pass|signature|serial(?:number)?)"
    r"[\"'\s]*[:=]|(?:--(?:user|password|key)|-p|-u)\s+\S+|"
    r"\b(?:eyJ|gh[pousr]_|github_pat_|sk-)[a-z0-9_.-]{10,}|"
    r"[a-z0-9_+/=-]{48,}"
)
LOCATION = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,20}://\S+|\S+@\S+|/api/(?:webhook|hassio_ingress)/\S+")
SECRET_KEY = re.compile(r"(?i)password|passwd|secret|token|cookie|authorization|url$|api[_-]?key|cmdline|^argv$|private_key|^options$|^headers$|^credentials$|^serial(_number)?$")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
MAC = re.compile(r"(?i)(?:[a-f0-9]{2}:){5,7}[a-f0-9]{2}")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_line(line):
    line = CONTROL.sub("", ANSI.sub("", line))
    if SECRET.search(line):
        return FILTERED
    if "@" in line or "://" in line or "/api/" in line:
        line = LOCATION.sub("[adres]", line)
    return MAC.sub("[MAC]", IPV4.sub("[IP]", line))


def redact(text):
    return "\n".join(clean_line(line) if len(line) <= 4096 else "[lange regel weggelaten]"
                     for line in text.splitlines())


@lru_cache(maxsize=256)
def sensitive_key(key):
    return bool(SECRET_KEY.search(key))


def safe(value):
    """Also process legacy snapshots at export, without changing historical records."""
    if isinstance(value, dict):
        return {key: FILTERED if sensitive_key(key) else safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [safe(item) for item in value]
    if isinstance(value, str):
        return redact(value)
    return value


def boot_id(value):
    raw = str(value).lower().replace("-", "")
    return raw if re.fullmatch("[0-9a-f]{32}", raw) else None


def unpack(blob, maximum=TAIL_BYTES):
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError("Log te groot")
    return raw.decode("utf-8")


def journal_dirs():
    return [p for p in ("/var/log/journal", "/run/log/journal") if any(Path(p).glob("*/*.journal*"))]


def journal_read(directory, args, limit):
    """Bound even a single very long journal record. Never invoke a shell."""
    cmd = ["journalctl", "--directory=" + directory, "--no-pager", "--quiet", *args]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            end = time.monotonic() + 5
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    if not selector.select(max(0, end - time.monotonic())):
                        raise TimeoutError
                    block = os.read(proc.stdout.fileno(), 32768)
                    if not block:
                        break
                    output.extend(block)
                    if len(output) > limit:
                        raise ValueError("Te groot")
            if proc.wait(timeout=max(0.1, end - time.monotonic())):
                raise OSError("Journal niet beschikbaar")
            return output.decode("utf-8", "replace")
        finally:
            if proc.poll() is None:
                proc.kill()


def journal_boots():
    sessions = {}
    for directory in journal_dirs():
        try:
            lines = journal_read(directory, ["--list-boots"], 128 * 1024)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        for line in lines.splitlines():
            parts = line.split()
            if len(parts) > 1 and boot_id(parts[1]) and parts[0] in {str(-i) for i in range(SESSIONS)}:
                sessions.setdefault(parts[0], boot_id(parts[1]))
    return sessions


def discover(current, retained):
    """Resolve offsets once. All subsequent requests use stable, validated boot IDs."""
    try:
        boots = diag.supervisor_json("/host/logs/boots").get("boots", {})
        if not isinstance(boots, dict):
            boots = {}
    except (OSError, ValueError, RuntimeError, AttributeError):
        boots = {}
    if sum(bool(boot_id(v)) for v in boots.values()) < SESSIONS:
        for index, key in journal_boots().items():
            if not boot_id(boots.get(index)):
                boots[index] = key
    current = boot_id(current) or boot_id(boots.get("0"))
    if not current:
        return []
    order = [current]
    for item in [boots.get(str(-n)) for n in range(1, SESSIONS)] + list(retained):
        key = boot_id(item)
        if key and key not in order:
            order.append(key)
    return order[:SESSIONS]


def source_path(key, source):
    if not boot_id(key) or source not in SOURCES:
        raise ValueError("Ongeldige bron")
    if source == "kernel":
        return f"/host/logs/boots/{boot_id(key)}/identifiers/kernel"
    return f"/{source}/logs/boots/{boot_id(key)}"


def retrieve(key, source, lines):
    path = source_path(key, source)
    problem = "onbereikbaar"
    for count in dict.fromkeys((lines, min(lines, 100))):
        try:
            raw = diag.supervisor_get(f"{path}?lines={count}&verbose&no_colors", 2 * MIB)
            text = raw.decode("utf-8", "replace").strip()
            if not text:
                problem = "leeg"
                break
            if text.startswith(('{"result":"error"', '{"result": "error"', "<!DOCTYPE", "<html")):
                break
            return text, "Supervisor", count < lines
        except ValueError:
            problem = "te groot"
        except HTTPError as exc:
            problem = "geen toegang" if exc.code in (401, 403) else "niet beschikbaar"
            exc.close()
            break
        except (OSError, RuntimeError):
            break
    # The read-only journal remains useful during early startup or API outages.
    filters = {
        "host": [],
        "kernel": ["_TRANSPORT=kernel"],
        "core": ["CONTAINER_NAME=homeassistant", "+", "SYSLOG_IDENTIFIER=homeassistant"],
        "supervisor": ["CONTAINER_NAME=hassio_supervisor", "+", "SYSLOG_IDENTIFIER=hassio_supervisor"],
    }
    for directory in journal_dirs():
        try:
            text = journal_read(directory, ["--boot=" + boot_id(key), "--lines=" + str(lines),
                                "--output=short-iso-precise", "--no-hostname", *filters[source]], 2 * MIB)
            if text.strip():
                return text.strip(), "journal", False
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
    if problem == "leeg":
        return "", "Supervisor", False
    raise RuntimeError(problem)


def merge_tail(previous, incoming):
    """Remove only an overlapping suffix/prefix, preserving repetitions in a single batch."""
    old, new = previous.splitlines(), incoming.splitlines()
    if not new:
        return previous, False
    overlap = min(len(old), len(new))
    while overlap and old[-overlap:] != new[:overlap]:
        overlap -= 1
    lines = old + new[overlap:]
    clipped = len(lines) > TAIL_LINES
    raw = "\n".join(lines[-TAIL_LINES:]).encode()
    if len(raw) > TAIL_BYTES:
        raw = raw[-TAIL_BYTES:]
        raw = raw.split(b"\n", 1)[-1]
        clipped = True
    return raw.decode("utf-8", "replace"), clipped


SCHEMA = """
CREATE TABLE IF NOT EXISTS log_tail(
    boot TEXT NOT NULL, source TEXT NOT NULL, saved INTEGER NOT NULL,
    origin TEXT NOT NULL, clipped INTEGER NOT NULL, lines INTEGER NOT NULL,
    payload BLOB NOT NULL, PRIMARY KEY(boot, source)
);
"""


class LogBook:
    def __init__(self, store, stop):
        self.store = store
        self.stop = stop
        self.current = boot_id(diag.read(Path("/proc/sys/kernel/random/boot_id")).strip())
        saved = store.get("log_sessions", [])
        self.order = [boot_id(key) for key in saved if boot_id(key)][:SESSIONS]
        if self.current and (not self.order or self.current != self.order[0]):
            self.order = [self.current] + [k for k in self.order if k != self.current][:SESSIONS-1]
        self.checks = {}
        self.lock = threading.Lock()
        self.issue = None
        self.updated = None
        self.backfilled = set()

    def refresh_order(self):
        order = discover(self.current, self.order)
        if not order:
            self.issue = "Geen opstartsessies gevonden"
            return False
        if self.store.get("log_sessions", []) != order and self.store.writable():
            with self.store.connect() as db:
                db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", ("log_sessions", json.dumps(order)))
                marks = ",".join("?" for _ in order)
                db.execute(f"DELETE FROM log_tail WHERE boot NOT IN ({marks})", order)
        with self.lock:
            self.order = order
            self.issue = None
        return True

    def save(self, key, source, text, origin, clipped, now):
        if not boot_id(key) or source not in SOURCES:
            raise ValueError("Ongeldige bron")
        if not text:
            return "leeg"
        if not self.store.writable():
            return "opslagreserve"
        with self.store.connect() as db:
            row = db.execute("SELECT payload,clipped FROM log_tail WHERE boot=? AND source=?",
                             (key, source)).fetchone()
            old = ""
            if row:
                try:
                    old = unpack(row[0])
                except (OSError, EOFError, ValueError, zlib.error):
                    pass
            # Limit line length before running the privacy filters. Drop the
            # remainder, never emit the unfiltered prefix of a cut-off record.
            lines = text.splitlines()
            guarded = [clean_line(s) if len(s) <= 4096 else "[lange regel weggelaten]" for s in lines[-TAIL_LINES:]]
            content, cut = merge_tail(old, "\n".join(guarded))
            trimmed = bool(clipped or cut or (row and row[1]) or len(lines) >= TAIL_LINES
                           or any(len(s) > 4096 for s in lines))
            if content == old and row and bool(row[1]) == trimmed:
                return "beschikbaar"
            blob = gzip.compress(content.encode(), compresslevel=3)
            used = (db.execute("PRAGMA page_count").fetchone()[0] -
                    db.execute("PRAGMA freelist_count").fetchone()[0]) * db.execute("PRAGMA page_size").fetchone()[0]
            if used + len(blob) + 8192 > (self.store.max_mib * MIB - 32 * MIB) * 0.9:
                return "opslaglimiet"
            db.execute("INSERT OR REPLACE INTO log_tail VALUES (?,?,?,?,?,?,?)",
                       (key, source, now, origin, int(trimmed), len(content.splitlines()), blob))
        return "beschikbaar"

    def collect(self, historical=False):
        for index, key in enumerate(self.order):
            if index and not historical:
                break
            for source in SOURCES:
                if self.stop.is_set():
                    return
                item = (key, source)
                if index and item in self.backfilled:
                    continue
                count = 250 if not index and item in self.backfilled else TAIL_LINES
                try:
                    body, origin, limited = retrieve(key, source, count)
                    state = self.save(key, source, body, origin, limited or len(body.splitlines()) >= count, int(time.time()))
                    if state == "beschikbaar":
                        self.backfilled.add(item)
                except RuntimeError as err:
                    state = str(err) if str(err) in ("onbereikbaar", "te groot", "geen toegang", "niet beschikbaar") else "onbereikbaar"
                except (sqlite3.Error, OSError):
                    state = "opslagfout"
                except Exception:
                    state = "leesfout"
                with self.lock:
                    self.checks[item] = (state, int(time.time()))
                    self.updated = int(time.time())

    def run(self):
        round_number = 0
        while not self.stop.is_set():
            if getattr(self,"progress",None):
                self.progress()
            try:
                # A delayed Supervisor may only expose older sessions after startup.
                history = round_number in (0, 2) or round_number % 30 == 0
                if (not history and self.order) or self.refresh_order():
                    self.collect(history)
            except Exception:
                self.issue = "Logverzameling tijdelijk onderbroken"
            round_number += 1
            self.stop.wait(30)

    def snapshot(self):
        with self.lock:
            order = list(self.order)
            checks = dict(self.checks)
            issue, updated = self.issue, self.updated
        with self.store.connect() as db:
            rows = {(k, src): dict(saved=t, origin=o, clipped=bool(c), lines=n)
                    for k, src, t, o, c, n in db.execute("SELECT boot,source,saved,origin,clipped,lines FROM log_tail")}
        sessions = []
        for i in range(SESSIONS):
            key = order[i] if i < len(order) else None
            sources = {}
            for src in SOURCES:
                state, checked = checks.get((key, src), ("wachten" if key or not updated else "ontbreekt", None))
                sources[src] = dict(rows.get((key, src), {}), state=state, checked=checked)
            sessions.append({"offset": -i, "boot": key, "sources": sources})
        return {"sessions": sessions, "issue": issue, "updated": updated}

    def read(self, key, source):
        with self.store.connect() as db:
            row = db.execute("SELECT payload FROM log_tail WHERE boot=? AND source=?", (key, source)).fetchone()
        return redact(unpack(row[0])) if row else None
