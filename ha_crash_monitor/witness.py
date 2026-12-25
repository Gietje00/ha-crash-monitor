"""HA Crash Monitor 0.5.0 | Op een tweede computer uitvoeren met Python 3.10+.

Alleen voor een vertrouwd thuisnetwerk. De controles blijven draaien als de
HA-host stopt. De koppelcode is privé. Deel uitsluitend de diagnose-ZIP.
"""
import argparse
from collections import deque
from contextlib import closing
import hmac
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import sqlite3
import subprocess
import threading
import time
from urllib.parse import urlsplit
import urllib.request
import urllib.error

PORT = 48571
INTERVAL = 5
TARGETS = ("router", "host", "observer", "core", "public")
TITLES = {"router":"Router","host":"Host","observer":"Observer","core":"Home Assistant","public":"Publiek"}
# Numeric fields only. No addresses, command lines, log lines or process names.
FIELDS = ("ts", *TARGETS, "received", "sample", "commit", "write_ok", "fast",
          "blocked", "stalled_s", "kernel", "late", "ram_kib", "cpu_pct")
LIMIT = 512
DAY = 86400
LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]


def private_ip(value):
    addr = ipaddress.IPv4Address(value)
    if not any(addr in subnet for subnet in LAN):
        raise ValueError("Gebruik een lokaal IPv4-adres.")
    return str(addr)


def public_url(url):
    if not url:
        return ""
    p = urlsplit(url)
    if (p.scheme != "https" or not p.hostname or p.username is not None or p.password is not None
            or p.query or p.fragment or p.path not in ("", "/")):
        raise ValueError("Vul alleen de publieke HTTPS-basis-URL in.")
    return url


def ping(ip):
    ip = private_ip(ip)
    command = ["ping", "-n", "1", "-w", "1500", ip] if os.name == "nt" else ["ping", "-n", "-c", "1", ip]
    try:
        proc = subprocess.run(command, capture_output=True, timeout=2.5)
        if os.name == "nt" and b"ttl=" not in proc.stdout.lower():
            return -1
        return 1 if proc.returncode == 0 else -1
    except subprocess.TimeoutExpired:
        return -2
    except OSError:
        return None


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(url):
    if not url:
        return None
    try:
        client = urllib.request.build_opener(Direct(), urllib.request.ProxyHandler({}))
        with client.open(urllib.request.Request(url, headers={"Cache-Control":"no-cache"}), timeout=2.5) as reply:
            return reply.status
    except urllib.error.HTTPError as error:
        error.close()
        return error.code
    except (TimeoutError, socket.timeout):
        return -2
    except (OSError, ValueError, HTTPException):
        return -1


class Checks:
    """One bounded worker per target. Even a stuck public DNS lookup cannot block LAN checks."""
    def __init__(self, host, router, public):
        self.jobs = (lambda: ping(router) if router else None, lambda: ping(host),
                     lambda: http(f"http://{host}:4357/ping"), lambda: http(f"http://{host}:8123/"),
                     lambda: http(public))
        self.threads = {}

    def measure(self):
        results = [None]*len(self.jobs)
        def run(index, job):
            results[index] = job()
        deadline = time.monotonic() + 3.5
        for i,job in enumerate(self.jobs):
            if i in self.threads and self.threads[i].is_alive():
                continue
            t = threading.Thread(target=run, args=(i,job), daemon=True)
            self.threads[i] = t
            t.start()
        for i,t in self.threads.items():
            t.join(max(0, deadline-time.monotonic()))
            if t.is_alive():
                results[i] = -2
        return list(results)


def signed(key, direction, raw):
    return hmac.digest(key, direction + raw, "sha256").hex()


def numbers(values, count):
    if (not isinstance(values, list) or len(values) != count or
            any(v is not None and (type(v) is not int or not -9 <= v <= 10**12) for v in values)):
        raise ValueError("Ongeldige meting")
    return values


def packet(watch, rows):
    # Transmit peaks over the preceding five seconds rather than just the last value.
    latest = watch["latest"] or {}
    return [watch["measured_ts"], watch["committed_at"],
            int(watch["write_state"] == "ok") if watch["write_state"] != "pending" else None,
            latest.get("ts"), max((r["blocked_tasks"] for r in rows if r.get("blocked_tasks") is not None), default=None),
            max((d["stalled_s"] for r in rows for d in r["disks"]),default=None),
            sum("live_kernel" in r["flags"] for r in rows),
            sum(x["state"] == "late" for x in watch["workers"].values()),
            latest.get("available_kib"), round(latest["cpu_pct"]) if latest.get("cpu_pct") is not None else None]


class Recorder:
    """Independent SQLite file on the second machine. Never on a network share on HA."""
    def __init__(self, db, key):
        self.db = db
        self.key = key
        self.pulse = [None]*(len(FIELDS)-6)
        self.nonces = deque(maxlen=256)
        self.lock = threading.Lock()
        with closing(sqlite3.connect(db)) as c, c:
            c.execute("CREATE TABLE IF NOT EXISTS checks(ts INTEGER PRIMARY KEY, payload TEXT NOT NULL)")

    def record(self, ts, results):
        with self.lock:
            pulse = self.pulse
        row = numbers([ts, *results, *pulse], len(FIELDS))
        with closing(sqlite3.connect(self.db,timeout=2)) as c,c:
            c.execute("INSERT OR REPLACE INTO checks VALUES(?,?)",(ts,json.dumps(row,separators=(",",":"))))
            c.execute("DELETE FROM checks WHERE ts<?",(ts-7*DAY,))
        return row

    def exchange(self, raw, mac):
        if not hmac.compare_digest(signed(self.key,b"post:",raw),mac):
            raise ValueError
        data = json.loads(raw)
        now = int(time.time())
        nonce = data["nonce"]
        if not re.fullmatch("[a-f0-9]{32}",nonce) or abs(now-data["ts"])>60:
            raise ValueError
        values = numbers(data["v"],len(FIELDS)-7)
        since = max(now-DAY,int(data["since"]))
        with self.lock:
            if nonce in self.nonces:
                raise ValueError
            self.nonces.append(nonce)
            self.pulse = [now, *values]
        with closing(sqlite3.connect(self.db,timeout=2)) as c:
            records = c.execute("SELECT payload FROM checks WHERE ts>? AND ts<=? ORDER BY ts LIMIT ?",
                                (since,now,LIMIT))
            body = ("[" + ",".join(p for (p,) in records) + "]").encode()
        return body, signed(self.key,b"reply:"+nonce.encode()+b":",body)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/v1" or self.client_address[0] != self.server.host_ip:
            return self.send_error(403)
        try:
            length = int(self.headers.get("Content-Length","0"))
            if not 0 < length <= 2048:
                raise ValueError
            body, signature = self.server.recorder.exchange(self.rfile.read(length), self.headers.get("X-Sign",""))
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            return self.send_error(403)
        except (OSError,sqlite3.Error):
            return self.send_error(503)
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Sign",signature)
        self.end_headers()
        self.wfile.write(body)


class Client:
    """The add-on only initiates outgoing requests to a paired LAN address."""
    def __init__(self, pairing):
        self.state = "disabled"
        self.last = self.error = self.since = None
        self.last_row = None
        self.rows = deque(maxlen=18000)
        self.lock = threading.Lock()
        self.syncing = False
        if pairing:
            try:
                addr,secret = pairing.strip().split(":")
                self.addr = private_ip(addr)
                if not re.fullmatch("[0-9a-f]{64}",secret):
                    raise ValueError
                self.key = bytes.fromhex(secret)
                self.state = "pending"
            except (ValueError,AttributeError):
                self.state = "invalid"

    @property
    def enabled(self):
        return self.state not in ("disabled","invalid")

    def sync(self, values):
        now = int(time.time())
        since = max(self.since or 0,now-DAY)
        nonce = secrets.token_hex(16)
        raw = json.dumps(dict(ts=now,nonce=nonce,since=since,v=values),separators=(",",":")).encode()
        with closing(HTTPConnection(self.addr,PORT,timeout=3)) as client:
            client.request("POST","/v1",raw,{"X-Sign":signed(self.key,b"post:",raw),"Content-Type":"application/json"})
            with client.getresponse() as res:
                if res.status == 403:
                    raise PermissionError
                if res.status != 200:
                    raise OSError
                body = res.read(128*1024+1)
                if len(body)>128*1024 or not hmac.compare_digest(
                        signed(self.key,b"reply:"+nonce.encode()+b":",body),res.getheader("X-Sign","")):
                    raise ValueError
        rows = json.loads(body)
        if not isinstance(rows,list) or len(rows)>LIMIT:
            raise ValueError
        for row in rows:
            numbers(row,len(FIELDS))
            if not since < row[0] <= now+60:
                raise ValueError
            since=row[0]
        with self.lock:
            self.rows.extend(rows)
            self.last_row = rows[-1] if rows else self.last_row
            self.since, self.last = since, now
            self.state, self.error = "linked", None
            self.syncing = len(rows)==LIMIT
        return self.syncing

    def run(self, stop, watch):
        while not stop.is_set():
            watch.pulse("witness")
            try:
                more = self.sync(packet(watch.snapshot(),watch.recent()[-5:]))
            except Exception as exc:
                more = False
                self.state = "unreachable"
                self.syncing = False
                self.error = "pairing" if isinstance(exc, PermissionError) else "connection"
            stop.wait(0.15 if more else INTERVAL)

    def status(self):
        with self.lock:
            state = self.state
            if state == "linked" and (not self.last_row or not -5 <= time.time()-self.last_row[0] <= 20):
                state = "stale"
            return dict(state=state, last=self.last, error=self.error, count=len(self.rows),
                        syncing=self.syncing, latest=dict(zip(FIELDS,self.last_row)) if self.last_row else None)

    def history(self, now):
        with self.lock:
            return [r for r in self.rows if now-DAY <= r[0] <= now]


def describe(row):
    """Report differences in reachability, not assumed root causes."""
    status = dict(zip(FIELDS,row))
    ok = lambda key: status[key] is not None and (status[key] == 1 or 200 <= status[key] < 400)
    if status["router"] is not None and not ok("router"):
        return "Routerping mislukt"
    if ok("observer") and not ok("core") and status["core"] is not None:
        return "Observer bereikbaar, Home Assistant geeft geen goed antwoord"
    if ok("core") and status["public"] is not None and not ok("public"):
        return "Lokaal bereikbaar, publieke controle mislukt"
    if not ok("core") and not ok("observer") and None not in (status["core"], status["observer"]):
        if ok("host"):
            return "Host reageert op ping, beide lokale webcontroles mislukken"
        if ok("router") and status["host"] is not None:
            return "Router reageert, hostping en beide lokale webcontroles mislukken"
    if status["received"] is not None:
        if status["ts"] - status["received"] > 15:
            return "Signaal van de monitor ontbreekt"
        if status["write_ok"] == 0:
            return "Monitor actief, databaseopslag niet bevestigd"
    return None


def compare(rows, left, end):
    selected = [r for r in rows if left-30 <= r[0] <= end]
    if not selected:
        return None
    results = {}
    for row in selected:
        reason = describe(row)
        if reason:
            item = results.setdefault(reason, dict(first=row[0],last=row[0],count=0))
            item.update(last=row[0],count=item["count"]+1)
    return dict(first=selected[0][0],last=selected[-1][0],count=len(selected), observations=results)


def local_address(host):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((host,8123))
        return private_ip(sock.getsockname()[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ha", help="Lokaal IPv4-adres van de Home Assistant-host")
    parser.add_argument("--router", help="Lokaal IPv4-adres van de router")
    parser.add_argument("--public", help="Eigen publieke HTTPS-basis-URL")
    parser.add_argument("--once",action="store_true",help="Alleen eenmalig controleren, zonder koppelpoort of opslag")
    parser.add_argument("--folder",type=Path,default=Path.home()/"HA-Crash-Monitor")
    args = parser.parse_args()
    interactive = not args.ha
    try:
        host = private_ip(args.ha or input("Lokaal IP-adres van Home Assistant: ").strip())
        router = args.router or (input("IP-adres van de router (optioneel): ").strip() if interactive else "")
        if router:
            router = private_ip(router)
        public = public_url(args.public or (input("Publieke HTTPS-URL (optioneel): ").strip() if interactive else ""))
        checks = Checks(host,router,public)
        if args.once:
            print(dict(zip(TARGETS,checks.measure())))
            return
        local = local_address(host)
        args.folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        path = args.folder/"koppeling.txt"
        if not path.exists():
            with path.open("x",opener=lambda p,f: os.open(p,f,0o600)) as f:
                f.write(secrets.token_hex(32))
        key = bytes.fromhex(path.read_text().strip())
        if len(key)!=32:
            raise ValueError("Ongeldige koppelcode")
        recorder = Recorder(args.folder/"metingen.sqlite3",key)
        with HTTPServer((local,PORT), Handler) as server:
            server.host_ip, server.recorder = host,recorder
            threading.Thread(target=server.serve_forever,daemon=True).start()
            print("Bewaking actief. Laat dit venster open. Stoppen met Ctrl+C.")
            if interactive or os.isatty(1):
                print("Plak deze privécode in witness_pair van de app. Deel hem niet.")
                print(local + ":" + key.hex())
            else:
                print("Gebruik het lokale computeradres en de code uit koppeling.txt voor witness_pair.")
            print("Ping 1 = antwoord, HTTP 200 = bereikbaar, -1 = fout, -2 = timeout, None = onbekend.")
            last = None
            while True:
                start = time.monotonic()
                results = checks.measure()
                row = recorder.record(int(time.time()),results)
                reason = describe(row)
                status = (results, reason, row[6] is not None and row[0]-row[6] <= 15)
                if status != last:
                    print(time.strftime("%d-%m %H:%M:%S"), dict(zip(TARGETS,results)),
                          "Appsignaal aanwezig" if status[2] else "Geen recent appsignaal", reason or "",flush=True)
                    last = status
                time.sleep(max(0,INTERVAL-time.monotonic()+start))
    except KeyboardInterrupt:
        print("Bewaking gestopt.")
    except (OSError, ValueError, sqlite3.Error) as exc:
        print("Controleer de adressen, de opslagmap en de lokale poort.",type(exc).__name__)
        if interactive:
            input("Druk op Enter om af te sluiten.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
