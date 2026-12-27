"""Keep failed SQLite files in place. Publish a checked successor as one directory rename."""
from contextlib import closing, contextmanager
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import zlib

import logbook

LOG = logging.getLogger("crash-monitor")
MIB = 1024 * 1024
CHECK_INTERVAL = 86400
SALVAGE_SECONDS = 30
TABLES = ("meta", "samples", "events", "log_tail", "smart_disks", "smart_points",
          "smart_history", "flight", "hourly", "archive")
INDEXES = {"samples": "samples_ts", "events": "events_ts", "flight": "flight_time",
           "smart_points": "smart_points_ts"}


class Damaged(Exception):
    """A check returned a structural error instead of raising SQLITE_CORRUPT."""


class InvalidRecord(Damaged):
    """The latest sample or essential state is unreadable, even if its page is intact."""


def code(exc):
    return getattr(exc, "sqlite_errorcode", 0) & 255


def corruption(exc):
    if isinstance(exc, InvalidRecord):
        return "invalid_record"
    if isinstance(exc, Damaged):
        return "quick_check"
    return {sqlite3.SQLITE_CORRUPT: "SQLITE_CORRUPT",
            sqlite3.SQLITE_NOTADB: "SQLITE_NOTADB"}.get(code(exc))


@contextmanager
def source(path, *, offline=False):
    # Avoid creating sidecars for a closed file. A WAL or rollback journal must
    # always go through normal SQLite locking and recovery, never immutable mode.
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    if offline and not any(os.path.lexists(str(path)+suffix) for suffix in ("-wal", "-journal")):
        uri += "&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 * MIB)
        yield db


def check(db, seconds, stop=None):
    until = time.monotonic() + seconds
    db.set_progress_handler(lambda: time.monotonic() >= until or bool(stop and stop.is_set()), 10000)
    try:
        if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
            raise Damaged()
    except sqlite3.DatabaseError as exc:
        if code(exc) == sqlite3.SQLITE_INTERRUPT:
            return False
        raise
    finally:
        db.set_progress_handler(None, 0)
    return True


def decode(value):
    def reject_constant(text):
        raise ValueError(text)
    return json.loads(value, parse_constant=reject_constant)


def valid(table, row, columns):
    """Require the types of our own fresh schema and bound decompression of legacy data."""
    for (name, kind, required), value in zip(columns, row):
        if value is None:
            if required:
                return False
            continue
        if not isinstance(value, {"TEXT": str, "INTEGER": int, "BLOB": bytes}[kind]):
            return False
        if name in ("ts", "hour", "saved", "measured") and not 0 <= value < 253402300800:
            return False
        if name == "id" and not 0 < value < 2**63 - 1:
            return False
    if table == "meta":
        key, raw = row
        obj = decode(raw)
        if key == "smart_local_key":
            return isinstance(obj, str) and re.fullmatch(r"[a-f0-9]{64}", obj)
        if key in ("smart_ambiguous", "log_sessions"):
            return isinstance(obj, list) and all(isinstance(s, str) for s in obj)
        if key == "journal_since":
            return type(obj) is int and 0 <= obj <= time.time()
        return key != "recovery_v1" and isinstance(obj, bool)
    if table == "log_tail":
        return (row[1] in logbook.SOURCES and logbook.boot_id(row[0])
                and bool(logbook.unpack(row[-1])))
    data = row[-1]
    if isinstance(data, bytes):
        data = logbook.unpack(data, 2 * MIB if table == "flight" else 24 * MIB)
    obj = decode(data)
    if table in ("archive", "flight"):
        return (isinstance(obj, list) and (len(obj) == row[1] if table == "archive" else len(obj) <= 300)
                and all(isinstance(s, dict) and type(s.get("ts")) is int for s in obj))
    if not isinstance(obj, dict):
        return False
    if table == "samples":
        return type(obj.get("ts")) is int and obj["ts"] == row[1]
    if table == "events":
        return isinstance(obj.get("event"), dict)
    return True


def rows(db, table, names, report, deadline):
    """Read the newest records first. A broken leaf need not hide the rest of the table."""
    query = f"SELECT rowid,{names} FROM {table} NOT INDEXED"
    last = 2**63 - 1
    try:
        for record in db.execute(query + " ORDER BY rowid DESC"):
            last = record[0]
            yield record[1:]
        return
    except sqlite3.DatabaseError as exc:
        if code(exc) == sqlite3.SQLITE_ERROR and str(exc).startswith("no such table:"):
            return  # Schema additions since the previous release.
        report["unreadable"].append(table)
        if not corruption(exc) and code(exc) not in (sqlite3.SQLITE_TOOBIG, sqlite3.SQLITE_ERROR):
            return
    # The independent time index may still contain the rowids on both sides of bad pages.
    if table in INDEXES:
        try:
            keys = db.execute(f"SELECT rowid FROM {table} INDEXED BY {INDEXES[table]} "
                              "WHERE rowid < ? ORDER BY ts DESC", (last,))
            for (ident,) in keys:
                if time.monotonic() >= deadline:
                    report["limit"] = "time"
                    return
                try:
                    record = db.execute(query + " WHERE rowid=?", (ident,)).fetchone()
                except sqlite3.DatabaseError as exc:
                    if not corruption(exc) and code(exc) != sqlite3.SQLITE_ERROR:
                        break
                    continue
                if record:
                    yield record[1:]
            else:
                return
        except sqlite3.DatabaseError:
            pass
    try:
        for record in db.execute(query + " WHERE rowid < ? ORDER BY rowid", (last,)):
            yield record[1:]
    except sqlite3.DatabaseError:
        pass


def salvage(old, new, report, path, budget, reserve):
    deadline = time.monotonic() + SALVAGE_SECONDS
    old.set_progress_handler(lambda: time.monotonic() >= deadline, 5000)
    # Names and columns always come from our schema, never from recovered SQL.
    pending = 0
    for table in TABLES:
        info = new.execute(f"PRAGMA table_info({table})").fetchall()
        columns = [(r[1], r[2], bool(r[3] or r[5])) for r in info]
        names = ",".join(col[0] for col in columns)
        sql = f"INSERT OR IGNORE INTO {table}({names}) VALUES ({','.join('?'*len(info))})"
        report["copied"][table] = 0
        for row in rows(old, table, names, report, deadline):
            if time.monotonic() >= deadline:
                report["limit"] = "time"
                return
            try:
                good = valid(table, row, columns)
            except (TypeError, ValueError, RecursionError, OverflowError, EOFError, OSError, zlib.error):
                good = False
            if not good:
                report["skipped"] += 1
                continue
            cost = 256 + sum(len(x) for x in row if isinstance(x, (str, bytes)))
            if pending + cost >= 2*MIB:
                new.commit()
                pending = 0
                remaining = min(budget - path.stat().st_size, shutil.disk_usage(path.parent).free - reserve)
                if remaining < cost + 4*MIB:
                    report["limit"] = "space"
                    return
            report["copied"][table] += new.execute(sql, row).rowcount
            pending += cost
        new.commit()
        if time.monotonic() >= deadline:
            report["limit"] = "time"
            return


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Database:
    """One writer/connection at a time, including implicit WAL checkpoints on close.

    Only the periodic read-only integrity check can overlap. It never writes, and
    verifies that the same generation is still active before reporting a fault.
    """
    def open_database(self, path):
        self.base = Path(path)
        self.lock = threading.RLock()
        self.temporary = None
        self.switched = False
        self.generation = 0
        self.path = str(self.base)
        self.health = dict(state="pending", sqlite=sqlite3.sqlite_version, check="pending",
                           checked_at=None, recovery=None, active=self.base.name)
        try:
            # Only fully published directories are candidates. Never select incomplete staging.
            prefix = self.base.name + ".herstel-"
            for item in self.base.parent.iterdir():
                if re.fullmatch(re.escape(prefix) + r"[0-9]{6}", item.name):
                    self.generation = max(self.generation, int(item.name[-6:]))
            if self.generation:
                folder = self.base.parent / (prefix + f"{self.generation:06d}")
                active = folder / self.base.name
                if folder.is_symlink() or active.is_symlink() or not active.is_file():
                    raise OSError("Incomplete recovery directory")
                self.path = str(active)
                self.health.update(active=str(active.relative_to(self.base.parent)))
            current = Path(self.path)
            if current.is_file() and current.stat().st_size:
                try:
                    with source(current, offline=True) as db:
                        if db.execute("SELECT 1 FROM sqlite_schema WHERE name='samples'").fetchone():
                            row = db.execute("SELECT ts,payload FROM samples ORDER BY id DESC LIMIT 1").fetchone()
                            if row:
                                try:
                                    obj = decode(row[1])
                                    if not isinstance(obj, dict) or type(obj.get("ts")) is not int or obj["ts"] != row[0]:
                                        raise InvalidRecord()
                                except (TypeError, ValueError, RecursionError, OverflowError) as exc:
                                    raise InvalidRecord() from exc
                        self._checked(check(db, 6))
                except sqlite3.DatabaseError as exc:
                    # An interrupted rollback journal needs SQLite's native writable recovery.
                    if getattr(exc, "sqlite_errorname", "") != "SQLITE_READONLY_ROLLBACK":
                        raise
            with self._connection() as db:
                db.execute("PRAGMA journal_mode=WAL")
                self._schema(db)
                if self.generation:
                    row = db.execute("SELECT value FROM meta WHERE key='recovery_v1'").fetchone()
                    if row:
                        try:
                            report = decode(row[0])
                            if isinstance(report, dict) and isinstance(report.get("copied"), dict) and type(report.get("ts")) is int:
                                self.health.update(recovery=report)
                        except (TypeError, ValueError, RecursionError):
                            LOG.warning("Het vorige herstelverslag is onleesbaar.")
            self.health.update(state="recovered" if self.generation else "ok")
        except (sqlite3.DatabaseError, Damaged, OSError) as exc:
            if corruption(exc):
                self._recover(corruption(exc))
            else:
                self._pause(exc)

    def _checked(self, completed):
        self.health = dict(self.health, check="ok" if completed else "incomplete", checked_at=int(time.time()))

    def initialize(self, operation):
        """Retry startup only after a switch or a transition to diagnostics-only mode."""
        before = self.path
        try:
            operation()
            return
        except (sqlite3.DatabaseError, InvalidRecord) as exc:
            if self.path == before and self.temporary is None:
                if corruption(exc):
                    self._recover(corruption(exc))
                elif code(exc) in (sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL, sqlite3.SQLITE_CANTOPEN,
                                  sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_READONLY):
                    self._pause(exc)
                else:
                    raise
        operation()

    def close(self):
        if self.temporary is not None:
            with self.lock:
                self.temporary.close()

    @contextmanager
    def _connection(self):
        if self.temporary is not None:
            with self.temporary as db:
                yield db
            return
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            self._configure(db)
            with db:
                yield db

    @contextmanager
    def connect(self):
        with self.lock:
            try:
                with self._connection() as db:
                    yield db
            except sqlite3.DatabaseError as exc:
                # Any transaction has rolled back and its connection is closed. Do not replay writes.
                if corruption(exc) and self.temporary is None:
                    self._recover(corruption(exc))
                raise

    def _pause(self, exc):
        # Allow live measurements, diagnosis and an explicit alert even without writable storage.
        # This empty schema is only for the UI. Never confirm a sample to the heartbeat.
        LOG.error("Databaseopslag gepauzeerd (%s). Controleer de opslag en herstart de app.",
                  getattr(exc, "sqlite_errorname", type(exc).__name__))
        self.temporary = sqlite3.connect(":memory:", check_same_thread=False)
        self._schema(self.temporary)
        self.health = dict(self.health, state="paused", error=getattr(exc, "sqlite_errorname", type(exc).__name__))

    def _recover(self, reason):
        if self.switched or self.generation >= 999999:
            self._pause(RuntimeError("Repeated corruption"))
            return
        self.switched = True
        old_path = Path(self.path)
        root = self.base.parent
        target = root / (self.base.name + f".herstel-{self.generation+1:06d}")
        self.health = dict(self.health, state="recovering", check="damaged", checked_at=int(time.time()))
        report = dict(ts=int(time.time()), reason=reason, source=self.health["active"],
                      copied={}, skipped=0, unreadable=[], limit=None)
        LOG.warning("SQLite meldt %s. Origineel blijft behouden. Herstel gestart.", reason)
        try:
            reserve = self.reserve_mib * MIB
            free = shutil.disk_usage(root).free
            if free < reserve + 8*MIB:
                raise OSError("Not enough free space for recovery")
            budget = min((self.max_mib - 32)*MIB*0.8, free - reserve - 4*MIB)
            with tempfile.TemporaryDirectory(prefix=".monitor-herstel-", dir=root) as work:
                staged = Path(work) / self.base.name
                with closing(sqlite3.connect(staged)) as db:
                    self._configure(db)
                    self._schema(db)
                    try:
                        with source(old_path, offline=True) as old:
                            salvage(old, db, report, staged, budget, reserve)
                    except sqlite3.DatabaseError as exc:
                        if not corruption(exc):
                            raise
                        report["unreadable"].append("schema")
                    db.execute("INSERT OR REPLACE INTO meta VALUES('recovery_v1',?)", (json.dumps(report),))
                    db.commit()
                    if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
                        raise Damaged()
                    db.execute("SELECT payload FROM samples ORDER BY id DESC LIMIT 1").fetchone()
                    db.execute("PRAGMA journal_mode=WAL")
                sync_directory(work)
                # No old database, WAL, SHM or rollback journal is moved, replaced or deleted.
                os.rename(work, target)
                sync_directory(root)
            active = target / self.base.name
            self.path = str(active)
            self.generation += 1
            self.health = dict(self.health, state="recovered", recovery=report,
                               active=str(active.relative_to(root)))
            self._checked(True)
            LOG.warning("Nieuwe database gecontroleerd. %s metingen overgenomen. Controleer de back-up.",
                        report["copied"].get("samples", 0))
        except (sqlite3.DatabaseError, OSError, Damaged) as exc:
            self._pause(exc)

    def check_database(self, stop=None):
        path = self.path
        if self.temporary is not None:
            return
        try:
            with source(path) as db:
                complete = check(db, 120, stop)
        except (sqlite3.DatabaseError, Damaged, OSError) as exc:
            with self.lock:
                if self.path == path and self.temporary is None:
                    if corruption(exc):
                        self._recover(corruption(exc))
                    else:
                        self._checked(False)
            return
        with self.lock:
            if self.path == path and self.temporary is None:
                self._checked(complete)
