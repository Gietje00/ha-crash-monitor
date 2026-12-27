"""Read-only host monitor. No process command lines leave the sampler."""
import csv
import gzip
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import re
import signal
import shutil
import sqlite3
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
import sys
sys.path.insert(0, str(Path(__file__).parent))
import diagnostics as diag
import advanced as adv
import logbook
import reporting
import recovery
import memory_info
import smart
import trends
import watch
import witness

LOG = logging.getLogger('crash-monitor')
ROOT = Path(__file__).parent
MIB = 1024 * 1024
PAGE = os.sysconf('SC_PAGE_SIZE')
CLOCK = os.sysconf('SC_CLK_TCK')
INGRESS = '172.30.32.2'
PATTERN = adv.PATTERN

def read(path):
    try:
        return Path(path).read_text(errors='replace').strip()
    except OSError:
        return ''

def pct(a, b):
    return round(a * 100 / b, 1) if b else None

def compact(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=False, allow_nan=False)

def meminfo(proc=Path('/proc')):
    vals = {}
    for line in read(proc / 'meminfo').splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            vals[parts[0].rstrip(':')] = int(parts[1]) * 1024
    total, avail = vals.get('MemTotal'), vals.get('MemAvailable')
    swap, free = vals.get('SwapTotal'), vals.get('SwapFree')
    return {'ram_total': total, 'ram_available': avail,
            'ram_used': total-avail if total is not None and avail is not None else None,
            'ram_pct': pct(total-avail, total) if total and avail is not None else None,
            'swap_total': swap, 'swap_used': swap-free if swap is not None and free is not None else None,
            'swap_pct': pct(swap-free, swap) if swap and free is not None else None}

def stat_fields(line):
    # comm can contain spaces and closing parentheses; last ')' ends comm.
    start, end = line.index('('), line.rindex(')')
    p = line[end+2:].split()
    return line[start+1:end], int(p[11])+int(p[12]), int(p[19]), max(0, int(p[21]))*PAGE

def group(path):
    cgroup = read(path / 'cgroup')
    match = re.search(r'(?:docker[-/])([a-f0-9]{12,64})', cgroup)
    return match.group(1)[:12] if match else None

def role(path, name):
    # Match a few known services locally; never return argv, URLs or secrets.
    if name.lower().startswith('ffmpeg'):
        return 'FFmpeg'
    try:
        with (path / 'cmdline').open('rb') as f:
            args = f.read(4096).lower()
    except OSError:
        return name[:64]
    for pattern, label in [(b'homeassistant', 'Home Assistant'), (b'music_assistant', 'Music Assistant'),
                           (b'esphome', 'ESPHome'), (b'ledfx', 'LedFX'), (b'hassio-supervisor', 'Supervisor')]:
        if pattern in args:
            return label
    return name[:64]

class Sampler:
    def __init__(self, data, proc=Path('/proc'), sys=Path('/sys')):
        self.data, self.proc, self.sys = Path(data), Path(proc), Path(sys)
        self.previous = {}; self.last_cpu = None; self.last_mono = None
        self.hardware = diag.Hardware(self.proc,self.sys)
        self.process_cache = None; self.process_at = 0
        self.growth = adv.Growth()
        self.blocked = watch.Tasks()
    def collect(self):
        now, mono = time.time(), time.monotonic()
        s = meminfo(self.proc)
        s['ts'] = int(now)
        s['boot_id'] = read(self.proc/'sys/kernel/random/boot_id') or None
        s['host_pid_visible'] = read(self.proc/'1/comm') in ('systemd','init')
        try:
            cpu = [int(x) for x in read(self.proc/'stat').splitlines()[0].split()[1:9]]
            total, idle = sum(cpu), cpu[3]+cpu[4]
            s['cpu_pct'] = None if self.last_cpu is None else pct(max(0,(total-self.last_cpu[0])-(idle-self.last_cpu[1])), total-self.last_cpu[0]) if total>self.last_cpu[0] else None
            self.last_cpu = total, idle
        except (ValueError, IndexError):
            s['cpu_pct'] = None
        try:
            s['uptime_s'] = int(float(read(self.proc/'uptime').split()[0]))
        except (ValueError, IndexError):
            s['uptime_s'] = None
        du = shutil.disk_usage(self.data)
        s.update(disk_total=du.total, disk_free=du.free, disk_pct=pct(du.used,du.total))
        s.update(self.hardware.collect(mono))
        temperatures = []
        for path in list(self.sys.glob('class/thermal/thermal_zone*/temp')) + list(self.sys.glob('class/hwmon/hwmon*/temp*_input')):
            try:
                value = int(read(path))/1000
                if -20 < value < 150:
                    temperatures.append(value)
            except ValueError:
                pass
        s['temperature_c'] = round(max(temperatures),1) if temperatures else None
        if self.process_cache is not None and mono-self.process_at<(4 if (s.get('ram_pct') or 0)>=80 or (s.get('memory_psi_avg10') or 0)>=3 else 10):
            s.update(self.process_cache); s['process_age_s']=round(mono-self.process_at,1)
            return s
        processes, ffmpeg, current = [], [], {}
        blocked = []
        count = unread = 0
        for path in self.proc.iterdir():
            if not path.name.isdigit():
                continue
            count += 1
            try:
                stat = read(path/'stat')
                name, ticks, start, rss = stat_fields(stat)
                if stat[stat.rindex(')')+2:].startswith('D '):
                    blocked.append((int(path.name),start,name,path))
                pid = int(path.name); key = (pid,start)
                previous = self.previous.get(key)
                cpu = round(max(0,ticks-previous)/CLOCK/(mono-self.last_mono)*100,1) if previous is not None and self.last_mono is not None and mono>self.last_mono else None
                current[key] = ticks
                processes.append((rss, pid, name, cpu, path, start))
            except (ValueError, IndexError, OSError):
                unread += 1
        s["blocked_processes"] = self.blocked.observe(blocked, mono, s["host_pid_visible"])
        self.previous, self.last_mono = current, mono
        def render(p):
            rss,pid,name,cpu,path,start = p
            return {'pid':pid,'start_ticks':start,'name':name[:64],'label':role(path,name),'rss_mib':round(rss/MIB,1),'cpu_pct':cpu,'container_id':group(path),**adv.enrich(path,start,s.get('uptime_s'),CLOCK)}
        processes.sort(reverse=True, key=lambda x:x[0])
        ff = [p for p in processes if p[2].lower().startswith('ffmpeg')]
        s.update(process_count=count, unread_processes=unread, top=[render(p) for p in processes[:12]], ffmpeg=[render(p) for p in ff[:16]], ffmpeg_count=len(ff), ffmpeg_rss_mib=round(sum(p[0] for p in ff)/MIB,1))
        unique={(p['pid'],p['start_ticks']):p for p in s['top']+s['ffmpeg']}
        self.growth.collect(list(unique.values()),mono)
        for key in ('top','ffmpeg'):
            s[key]=[unique[(p['pid'],p['start_ticks'])] for p in s[key]]
        if not s['host_pid_visible']:
            s['ffmpeg_rss_mib'] = None
            s['ffmpeg_count'] = None
        groups={}
        for rss,pid,name,cpu,path,start in processes:
            cid=group(path)
            if not cid: continue
            item=groups.setdefault(cid,{'container_id':cid,'rss_mib':0,'cpu_pct':0,'processes':0})
            item['rss_mib']+=rss/MIB; item['cpu_pct']+=(cpu or 0); item['processes']+=1
        s['containers']=sorted(groups.values(),key=lambda x:x['rss_mib'],reverse=True)[:32] if s['host_pid_visible'] else []
        s['top_cpu']=[render(p) for p in sorted(processes,key=lambda p:p[3] or 0,reverse=True)[:12]] if s['host_pid_visible'] else []
        self.process_cache={k:s[k] for k in ('blocked_processes','process_count','unread_processes','top','ffmpeg','ffmpeg_count','ffmpeg_rss_mib','containers','top_cpu')}; self.process_at=mono
        s['process_age_s']=0
        return s

class Store(recovery.Database):
    def __init__(self, path, max_mib=1024, reserve_mib=2048, archive_days=90):
        self.on_event = None
        self.max_mib=max_mib; self.reserve_mib=reserve_mib; self.archive_days=archive_days
        self.open_database(path)

    @staticmethod
    def _schema(c):
        c.executescript('''CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, payload TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, report BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS archive(hour INTEGER PRIMARY KEY, count INTEGER NOT NULL, payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS hourly(hour INTEGER PRIMARY KEY, count INTEGER NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS smart_history(
            ts INTEGER NOT NULL, device TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(ts,device));''')
        c.executescript(logbook.SCHEMA)
        c.executescript(trends.SCHEMA)
        c.executescript(watch.SCHEMA)

    def _configure(self, c):
        c.execute('PRAGMA busy_timeout=5000')
        c.execute('PRAGMA synchronous=FULL')
        # Reserve WAL/headroom; SQLite cannot shrink an already oversized legacy DB here.
        page=c.execute('PRAGMA page_size').fetchone()[0]
        c.execute('PRAGMA max_page_count='+str(max(256,(self.max_mib*MIB-32*MIB)//page)))
        c.execute('PRAGMA journal_size_limit=8388608')
    def get(self,key,default=None):
        with self.connect() as c:
            row=c.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        if not row:
            return default
        try:
            value = recovery.decode(row[0])
        except (ValueError, TypeError, RecursionError, OverflowError) as exc:
            raise recovery.InvalidRecord() from exc
        if key in ("smart_ambiguous", "log_sessions") and (
                not isinstance(value, list) or not all(isinstance(item, str) for item in value)):
            raise recovery.InvalidRecord()
        if key == "journal_since" and type(value) is not int:
            raise recovery.InvalidRecord()
        return value
    def set(self,key,value):
        with self.connect() as c:
            c.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,compact(value)))
    def storage(self):
        physical=0
        for suffix in ('','-wal','-shm'):
            try: physical+=Path(self.path+suffix).stat().st_size
            except FileNotFoundError: pass
        with self.connect() as c:
            page=c.execute('PRAGMA page_size').fetchone()[0]; used=(c.execute('PRAGMA page_count').fetchone()[0]-c.execute('PRAGMA freelist_count').fetchone()[0])*page
            archived=c.execute('SELECT COUNT(*) FROM archive').fetchone()[0]; hourly=c.execute('SELECT COUNT(*) FROM hourly').fetchone()[0]
        return {'physical_bytes':physical,'used_bytes':used,'max_bytes':self.max_mib*MIB,'free_bytes':shutil.disk_usage(Path(self.path).parent).free,'reserve_bytes':self.reserve_mib*MIB,'archive_hours':archived,'hourly_hours':hourly}
    def writable(self):
        return self.temporary is None and shutil.disk_usage(self.base.parent).free > self.reserve_mib*MIB
    def sample(self,s,batch=None):
        with self.connect() as c:
            if self.temporary is not None:
                raise sqlite3.OperationalError("Persistente opslag gepauzeerd")
            c.execute('INSERT INTO samples(ts,payload) VALUES (?,?)',(s['ts'],compact(s)))
            if batch:
                c.execute('INSERT INTO flight(ts,boot,payload) VALUES(?,?,?)',(s['ts'],s.get('boot_id'),batch))
    def save_smart(self, readings, devices=(), boot=None):
        if not readings:
            return
        # A separate, bounded record per probe instead of repeating all attempts
        # and diagnostic text in every 5-10 second process snapshot.
        inventory = {item["device"]: item for item in devices}
        notices = []
        with self.connect() as c:
            if inventory:
                # Keep the new point, reference values and any warning in the same transaction.
                for row in readings:
                    if row.get("drive_id") and row["device"] in inventory:
                        notice = trends.save(c, row["drive_id"], inventory[row["device"]], row, boot)
                        if notice:
                            notices.append(notice)
                trends.prune(c, max(r["ts"] for r in readings) - 7 * trends.DAY)
            c.executemany("INSERT OR REPLACE INTO smart_history VALUES (?,?,?)",
                          [(r["ts"], r["device"], compact(r)) for r in readings])
            c.execute("""DELETE FROM smart_history WHERE rowid IN
                         (SELECT rowid FROM smart_history ORDER BY ts DESC,device LIMIT -1 OFFSET 1024)""")
        if self.on_event:
            for notice in notices:
                self.on_event(*notice)

    def smart_history(self, since, now):
        with self.connect() as c:
            rows = c.execute("SELECT payload FROM smart_history WHERE ts BETWEEN ? AND ? ORDER BY ts,device",
                             (since, now))
            return [json.loads(row[0]) for row in rows]
    def latest(self):
        with self.connect() as c:
            row=c.execute('SELECT payload FROM samples ORDER BY id DESC LIMIT 1').fetchone()
        return json.loads(row[0]) if row else None
    def history(self,begin,end,limit=22000):
        with self.connect() as c:
            rows=c.execute('SELECT payload FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts DESC,id DESC LIMIT ?',(begin,end,limit)).fetchall()
        return [json.loads(x[0]) for x in reversed(rows)]
    def graph(self,begin,end):
        # Bounded server-side buckets; preserve max RAM/FFmpeg spikes.
        bucket=max(10,(end-begin+719)//720)
        with self.connect() as c:
            rows=c.execute('''SELECT MIN(ts), MAX(json_extract(payload,'$.ram_pct')), MAX(json_extract(payload,'$.swap_pct')), MAX(json_extract(payload,'$.cpu_pct')), MAX(json_extract(payload,'$.ffmpeg_rss_mib')) FROM samples WHERE ts BETWEEN ? AND ? GROUP BY (ts / ?) ORDER BY 1''',(begin,end,bucket)).fetchall()
        return [{'ts':r[0],'ram_pct':r[1],'swap_pct':r[2],'cpu_pct':r[3],'ffmpeg_rss_mib':r[4]} for r in rows]
    def aggregates(self,begin,end):
        with self.connect() as c:
            rows=c.execute('SELECT hour,count,payload FROM hourly WHERE hour BETWEEN ? AND ? ORDER BY hour',(begin,end)).fetchall()
        return [{'ts':h,'count':n,**json.loads(p)} for h,n,p in rows]
    def archived(self,hour):
        with self.connect() as c:
            row=c.execute('SELECT payload FROM archive WHERE hour=?',(hour,)).fetchone()
        return row[0] if row else None
    def csv_export(self,begin,end):
        cols=['ts','ram_pct','ram_total','ram_available','swap_pct','swap_total','cpu_pct','temperature_c','disk_pct','ffmpeg_count','ffmpeg_rss_mib','uptime_s','iowait_pct','swap_in_kib_s','swap_out_kib_s','memory_psi_avg10','io_psi_avg10','disk_read_kib_s','disk_write_kib_s','disk_read_await_ms','disk_write_await_ms','disk_busy_pct','process_age_s']
        out=io.StringIO(); writer=csv.writer(out); writer.writerow(cols)
        fields=','.join(['ts']+["json_extract(payload,'$."+col+"')" for col in cols[1:]])
        with self.connect() as c:
            for row in c.execute('SELECT '+fields+' FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts,id',(begin,end)):
                writer.writerow(row)
        return out.getvalue().encode()
    def event(self,ts,kind,detail,fingerprint,anchor=None):
        if self.temporary is not None:
            return False
        detail = logbook.redact(detail)
        anchor = ts if anchor is None else anchor
        with self.connect() as c:
            if c.execute('SELECT 1 FROM events WHERE fingerprint=?',(fingerprint,)).fetchone():
                return False
        if self.on_event: self.on_event(ts,kind,fingerprint)
        history=self.history(anchor-1800,anchor,400)
        report={'event':{'ts':ts,'kind':kind,'detail':detail},'window_end':anchor,'window_seconds':1800,'sample_count':len(history),'samples':history}
        with self.connect() as c:
            c.execute('INSERT OR IGNORE INTO events(ts,kind,detail,fingerprint,report) VALUES (?,?,?,?,?)',(ts,kind,detail,fingerprint,gzip.compress(compact(report).encode(),compresslevel=3)))
        return True
    def events(self):
        with self.connect() as c:
            rows=c.execute('SELECT id,ts,kind,detail FROM events ORDER BY ts DESC,id DESC LIMIT 150').fetchall()
        return [dict(zip(('id','ts','kind','detail'),r)) for r in rows]
    def storage_events(self):
        with self.connect() as c:
            where="kind LIKE 'usb_%' OR kind LIKE 'disk_%' OR kind LIKE 'uas_%' OR kind LIKE 'smart_%' OR kind LIKE 'filesystem_%'"
            counts=dict(c.execute('SELECT kind,COUNT(*) FROM events WHERE '+where+' GROUP BY kind').fetchall())
            rows=c.execute('SELECT id,ts,kind,detail FROM events WHERE '+where+' ORDER BY ts DESC,id DESC LIMIT 100').fetchall()
        return {'counts':counts,'events':[dict(zip(('id','ts','kind','detail'),r)) for r in rows]}
    def report(self,id):
        with self.connect() as c:
            row=c.execute('SELECT report FROM events WHERE id=?',(id,)).fetchone()
        return gzip.decompress(row[0]) if row else None
    def prune(self,now,days,interval=10):
        # Archive complete UTC hours transactionally, bounded work per maintenance pass.
        cutoff=((now-days*86400)//3600)*3600
        with self.connect() as c:
            hours=c.execute('SELECT DISTINCT (ts/3600)*3600 FROM samples WHERE ts < ? ORDER BY 1 LIMIT 48',(cutoff,)).fetchall()
        for (hour,) in hours:
            with self.connect() as c:
                c.execute('BEGIN IMMEDIATE')
                rows=c.execute('SELECT payload FROM samples WHERE ts>=? AND ts<? ORDER BY ts,id',(hour,hour+3600)).fetchall()
                if not rows: continue
                samples=[json.loads(r[0]) for r in rows]
                old=c.execute('SELECT payload FROM archive WHERE hour=?',(hour,)).fetchone()
                if old: samples=json.loads(gzip.decompress(old[0]))+samples
                summary=diag.summarize(samples)
                # Delete within the same transaction so freed pages can be reused; rollback restores raw data on error.
                c.execute('DELETE FROM samples WHERE ts>=? AND ts<?',(hour,hour+3600))
                c.execute('INSERT OR REPLACE INTO hourly VALUES (?,?,?)',(hour,len(samples),compact(summary)))
                c.execute('INSERT OR REPLACE INTO archive VALUES (?,?,?)',(hour,len(samples),gzip.compress(compact(samples).encode(),compresslevel=3)))
        with self.connect() as c:
            watch.prune(c, now, days, max(60,3*interval))
            c.execute('DELETE FROM smart_history WHERE ts < ?', (now - 86400,))
            trends.prune(c, now - min(days, 7) * trends.DAY)
            c.execute('DELETE FROM archive WHERE hour < ?',(now-self.archive_days*86400,))
            # Important reports receive priority, but cannot grow unbounded.
            c.execute("DELETE FROM events WHERE kind NOT IN ('oom','kernel_warning','host_reboot','monitor_interrupted','cloudflare_failure','cloudflare_recovery','tunnel_warning','connectivity_failure','connectivity_recovery','usb_disconnect','usb_reset','usb_timeout','uas_error','filesystem_error','disk_error','disk_missing','disk_returned','usb_speed_drop','disk_readonly','smart_failure','smart_increase','disk_latency','oom_counter','guard_attempt','guard_result') AND ts < ?",(now-90*86400,))
            c.execute('DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY (kind IN (\'oom\',\'kernel_warning\',\'host_reboot\',\'monitor_interrupted\',\'cloudflare_failure\',\'cloudflare_recovery\',\'tunnel_warning\',\'connectivity_failure\',\'connectivity_recovery\',\'usb_disconnect\',\'usb_reset\',\'usb_timeout\',\'uas_error\',\'filesystem_error\',\'disk_error\',\'disk_missing\',\'disk_returned\',\'usb_speed_drop\',\'disk_readonly\',\'smart_failure\',\'smart_increase\',\'disk_latency\',\'oom_counter\',\'guard_attempt\',\'guard_result\')) DESC,ts DESC,id DESC LIMIT 1000)')
        # Reclaim logical space before reaching the SQLite cap; retain event reports.
        for table,key in (('archive','hour'),('samples','id'),('hourly','hour')):
            for _ in range(12):
                if self.storage()['used_bytes']<self.max_mib*MIB*0.85: break
                with self.connect() as c:
                    c.execute(f'DELETE FROM {table} WHERE {key} IN (SELECT {key} FROM {table} ORDER BY {key} LIMIT ?)',(500 if table=='samples' else 24,))
        with self.connect() as c: c.execute('PRAGMA wal_checkpoint(PASSIVE)')

class Monitor:
    def __init__(self,data,options):
        self.data=Path(data); self.options=options; self.store=Store(self.data/'monitor.sqlite3',int(options.get('max_storage_mib',1024)),int(options.get('min_free_mib',2048)),int(options.get('archive_days',90))); self.sampler=Sampler(data)
        self.stop=threading.Event(); self.errors={}; self.last_prune=0; self.journal_ok=None
        self.interval=max(5,min(60,int(options.get('interval_seconds',10))))
        self.days=max(1,min(14,int(options.get('retention_days',7))))
        self.network=diag.Network(options); self.network_status={}; self.last_network={}
        self.resources=diag.Resources(); self.resource_status={}; self.tunnel_at=0; self.resource_at=0
        self.external=adv.External(options); self.store.on_event=self.external.enqueue
        self.storage_probe=adv.Storage(smart_device=options.get('smart_device',''))
        self.drive_aliases = {}
        self.storage_status={}; self.live_sample={}; self.guard=adv.Guard(options)
        self.last_oom=None; self.last_leak=0; self.last_smart_state={}
        self.effective_interval=self.interval
        self.latency_since=None
        self.sampler.blocked.max_gap = max(20, self.interval*1.5)
        self.watch = watch.Watch(self.interval)
        self.witness = witness.Client(options.get("witness_pair"))
        self.fast_probe = watch.Probe()
        self.memory = memory_info.inventory("", "", meminfo().get("ram_total"))
        self.reports = reporting.Reports(self)
        self.store.initialize(self._bind_history)

    def _bind_history(self):
        self.drive_ids = trends.Identifiers(self.store, self.storage_probe.sys, read('/proc/sys/kernel/random/boot_id'))
        self.book = logbook.LogBook(self.store, self.stop)
        self.book.progress = lambda: self.watch.pulse("logs")

    def startup(self):
        self.store.initialize(self._startup)

    def _startup(self):
        previous=self.store.latest(); boot=read('/proc/sys/kernel/random/boot_id')
        now=int(time.time()); clean=self.store.get('clean_stop',False)
        if previous and boot and previous.get('boot_id') and previous['boot_id']!=boot:
            self.store.event(now,'host_reboot','Nieuwe hostboot; vorige meting is eindpunt, geen bewijs van crash.',f'boot:{boot}',previous['ts'])
        elif previous and not clean:
            self.store.event(now,'monitor_interrupted','Monitor niet netjes afgesloten; oorzaak onbekend.',f'interrupt:{previous["ts"]}',previous['ts'])
        self.store.set('clean_stop',False)
        if self.store.get('journal_since') is None:
            self.store.set('journal_since',now-7*86400)
    def threshold(self,s,key,value,limit,detail):
        active=self.store.get(key,False)
        if value is not None and value>=limit and not active:
            self.store.event(s['ts'],key,detail,f'{key}:{s["ts"]}')
            self.store.set(key,True)
        elif active and value is not None and value<limit*0.85:
            self.store.set(key,False)
    def sample_once(self):
        s=self.sampler.collect(); s['connectivity']=dict(self.network_status); s['resources']=self.resource_status
        s['storage_health']=smart.compact_health(self.storage_snapshot())
        self.live_sample=s
        self.watch.start_write(s)
        self.effective_interval=min(self.interval,5) if (s.get('ram_pct') or 0)>=80 or (s.get('memory_psi_avg10') or 0)>=3 else self.interval
        if (s.get('ram_pct') or 0)>=92:
            self.external.enqueue(s['ts'],'critical_memory','critical:'+str(s['ts']//300))
        oom=s.get('oom_kill')
        previous_oom = self.last_oom
        oom_key = None
        if oom is not None and previous_oom is not None and oom>previous_oom:
            oom_key=f'oom-counter:{s.get("boot_id")}:{oom}'
            self.external.enqueue(s['ts'],'oom_counter',oom_key)
        try:
            if self.store.temporary is not None:
                self.errors["storage"]="Database niet beschikbaar. Alleen live bewaking is actief."
                self.watch.failed()
                return
            if not self.store.writable():
                self.errors["storage"]="Vrije schijfruimte onder reserve. Opslag is gepauzeerd."
                self.watch.failed("reserve")
                return
            seq,batch = self.watch.batch()
            try:
                self.store.sample(s,batch)
            except sqlite3.OperationalError as e:
                if getattr(e,'sqlite_errorcode',None)!=sqlite3.SQLITE_FULL:
                    raise
                self.store.prune(s["ts"],self.days,self.interval)
                self.store.sample(s,batch)
        except Exception:
            self.watch.failed()
            raise
        # The context manager has committed and closed the SQLite connection.
        self.watch.committed(s,seq)
        self.last_oom = oom
        if oom_key:
            self.store.event(s["ts"],"oom_counter",f"Kernel OOM-teller {previous_oom} -> {oom}",oom_key)
        self.errors.pop("storage",None)
        self.threshold(s,'ram_warning',s['ram_pct'],self.options.get('memory_warning_percent',90),f'RAM-gebruik {s["ram_pct"]}%')
        if s['host_pid_visible']:
            self.threshold(s,'ffmpeg_warning',s['ffmpeg_rss_mib'],self.options.get('ffmpeg_warning_mib',512),f'FFmpeg totaal RSS {s["ffmpeg_rss_mib"]} MiB')
        if s.get('host_pid_visible') and s.get('process_age_s',999)<2:
            suspects=[p for p in s.get('top',[])+s.get('ffmpeg',[]) if p.get('growth_window_s',0)>=60 and p.get('growth_window_mib',0)>=128]
            if suspects and s['ts']-self.last_leak>=300:
                p=max(suspects,key=lambda p:p['growth_window_mib'])
                self.store.event(s['ts'],'memory_growth',f'{p["label"]} PID {p["pid"]}: +{p["growth_window_mib"]} MiB in {p["growth_window_s"]}s (indicatie, geen bewezen lek)',f'growth:{s["ts"]}')
                self.last_leak=s['ts']
        self.threshold(s,'memory_pressure',s.get('memory_psi_avg10'),10,'Hoge geheugendruk (PSI avg10 >=10%)')
        self.threshold(s,'swap_warning',s.get('swap_pct'),90,'Swap voor minstens 90% bezet')
        latencies=[s.get(k) for k in ('disk_read_await_ms','disk_write_await_ms') if s.get(k) is not None]
        latency=max(latencies,default=0)
        if latency>=100 and ((s.get('io_psi_avg10') or 0)>=5 or (s.get('iowait_pct') or 0)>=5):
            if self.latency_since is None: self.latency_since=time.monotonic()
            if time.monotonic()-self.latency_since>=30:
                self.threshold(s,'disk_latency',latency,100,f'Aanhoudende schijflatentie: {latency} ms met I/O-druk')
        else:
            self.latency_since=None
            self.threshold(s,'disk_latency',0,100,'')
        candidate=self.guard.candidate(s,time.monotonic())
        if candidate:
            self.store.event(s['ts'],'guard_attempt',f'Optionele FFmpeg-bescherming: PID {candidate["pid"]}',f'guard:{s["ts"]}')
            self.guard.terminate(candidate,time.monotonic(),stat_fields)
            self.store.event(s['ts'],'guard_result',self.guard.status,f'guard-result:{s["ts"]}')
        if s['ts']-self.last_prune>=3600:
            self.store.prune(s['ts'],self.days,self.interval); self.last_prune=s['ts']
    def sample_loop(self):
        while not self.stop.is_set():
            start=time.monotonic()
            try:
                self.sample_once(); self.errors.pop('sample',None)
            except Exception as e:
                self.errors['sample']=type(e).__name__; LOG.exception('Sampling failed')
            self.stop.wait(max(0.1,self.effective_interval-(time.monotonic()-start)))
    def network_loop(self):
        while not self.stop.is_set():
            self.watch.pulse("network")
            try:
                current=self.network.collect(); self.network_status=current
                for name,result in current.items():
                    if not isinstance(result,dict) or 'state' not in result: continue
                    state=result['state']; signature=(state,result.get('http_status'),result.get('cloudflare_code'),result.get('error'))
                    prior=self.last_network.get(name)
                    if state in ('failure','reachable') and signature!=prior and (state=='failure' or (prior and prior[0]=='failure')) and self.store.writable():
                        kind=('cloudflare_' if name=='public' else 'connectivity_')+('failure' if state=='failure' else 'recovery')
                        ts=int(time.time()); detail=compact({'target':name,**result})[:1000]
                        self.store.event(ts,kind,detail,f'{kind}:{name}:{ts}')
                    self.last_network[name]=signature
                self.errors.pop('network',None)
            except Exception as e:
                self.errors['network']=type(e).__name__; LOG.warning('Connectivity sampling failed: %s',type(e).__name__)
            self.stop.wait(30)
    def resource_loop(self):
        try:
            self.memory = memory_info.collect(self.book.current, meminfo().get("ram_total"))
            for line in memory_info.describe(self.memory):
                LOG.info("RAM %s", line)
        except Exception as exc:
            self.errors["ram"] = type(exc).__name__
        while not self.stop.is_set():
            self.watch.pulse("resources")
            if self.options.get('addon_diagnostics',True):
                start=time.monotonic()
                if start-self.resource_at>=120 or not self.resource_at:
                    try:
                        self.resource_status=self.resources.collect(self.stop); self.errors.pop('resources',None)
                    except Exception as e:
                        self.errors['resources']=type(e).__name__
                    self.resource_at=start
                if start-self.tunnel_at>=60 or not self.tunnel_at:
                    try:
                        for slug in self.resources.tunnels[:4]:
                            if self.stop.is_set(): break
                            raw=diag.supervisor_get('/addons/'+slug+'/logs?lines=80&no_colors&verbose',65536)
                            for line in raw.decode('utf-8','replace').splitlines():
                                label=diag.tunnel_category(line,'cloudflared')
                                if label and self.store.writable():
                                    fp=hashlib.sha256((slug+line).encode()).hexdigest()
                                    self.store.event(int(time.time()),'tunnel_warning',label+' (laatste logcontrole)',fp)
                        self.errors.pop('tunnel',None)
                    except Exception as e:
                        self.errors['tunnel']=type(e).__name__
                    self.tunnel_at=start
            self.stop.wait(10)
    def storage_snapshot(self):
        inventory = self.storage_status
        devices = inventory.get("devices", [])
        health = self.storage_probe.probe.snapshot(devices, time.monotonic())
        aliases = self.drive_aliases
        by_name = {d["device"]: aliases.get(smart.identity(d)) for d in devices}
        def tagged(row):
            pair = by_name.get(row.get("device"))
            return dict(row, drive_id=pair[0], scope=pair[1]) if pair else row
        health["smart_drives"] = [tagged(r) for r in health["smart_drives"]]
        health["smart"] = tagged(health["smart"])
        return {**inventory, **health}

    def smart_tick(self, mono):
        devices = self.storage_status.get("devices", [])
        connected = {d["device"]: smart.identity(d) for d in devices}
        self.last_smart_state = {key: value for key, value in self.last_smart_state.items()
                                 if key in connected.values()}
        fresh = self.storage_probe.probe.refresh(devices, mono, self.stop)
        # A USB device can vanish or be replaced while UDisks is responding.
        current = self.storage_status.get("devices", [])
        present = {smart.identity(d) for d in current}
        fresh = [r for r in fresh if connected.get(r["device"]) in present]
        aliases = self.drive_ids.resolve(current, fresh)
        self.drive_aliases = {smart.identity(d): aliases[d["device"]] for d in current if d["device"] in aliases}
        if not fresh:
            return
        fresh = [dict(r, drive_id=aliases[r["device"]][0], scope=aliases[r["device"]][1])
                 if r["device"] in aliases else r for r in fresh]
        writable = self.store.writable()
        for row in fresh:
            name, state, ts = row["device"], row["state"], row["ts"]
            key = connected[name]
            if state == "failing" and self.last_smart_state.get(key) != state:
                fp = f"smart:{name}:{ts}"
                self.external.enqueue(ts, "smart_failure", fp)
                if writable:
                    self.store.event(ts, "smart_failure", f"SMART meldt een fout op {name}", fp)
            # Missing access or a standby period is not a recovery.
            if state in ("ok", "failing"):
                self.last_smart_state[key] = state
        if writable:
            self.store.save_smart(fresh, devices, self.drive_ids.boot)

    def smart_loop(self):
        while not self.stop.is_set():
            self.watch.pulse("smart")
            try:
                self.smart_tick(time.monotonic())
                self.errors.pop("smart", None)
            except Exception as exc:
                self.errors["smart"] = type(exc).__name__
            self.stop.wait(10 if self.storage_status else 1)

    def storage_loop(self):
        previous=None
        while not self.stop.is_set():
            self.watch.pulse("storage")
            try:
                current=self.storage_probe.inventory()
                self.storage_status=current
                ts=int(time.time())
                for kind,detail in adv.storage_changes(previous,current):
                    fp=f'{kind}:{ts}:{detail}'
                    self.external.enqueue(ts,kind,fp)
                    if self.store.writable(): self.store.event(ts,kind,detail,fp)
                if current['state']=='ok': previous=current
                self.errors.pop('storage_probe',None)
            except Exception as e:
                self.errors['storage_probe']=type(e).__name__
            self.stop.wait(10)
    def fast_once(self):
        generations = {d["device"]:d.get("diskseq") for d in self.storage_status.get("devices", [])}
        row = self.fast_probe.collect(int(time.time()),time.monotonic(),generations)
        self.watch.pulse("fast")
        self.watch.record(row,self.external)
        self.watch.issue = None

    def fast_loop(self):
        while not self.stop.is_set():
            start = time.monotonic()
            try:
                self.fast_once()
            except Exception as exc:
                self.watch.issue = type(exc).__name__
            self.stop.wait(max(0.1, 1 - (time.monotonic()-start)))

    def database_loop(self):
        # A long read must not occupy the sample thread or hold a write lock.
        last = self.store.health.get("checked_at")
        delay = recovery.CHECK_INTERVAL if last and self.store.health["check"] == "ok" else 60
        while not self.stop.wait(delay):
            self.store.check_database(self.stop)
            delay = recovery.CHECK_INTERVAL

    def start_workers(self):
        jobs = {"sample":self.sample_loop, "journal":self.journal_loop, "network":self.network_loop,
                "resources":self.resource_loop, "storage":self.storage_loop, "external":self.external_loop,
                "logs":self.book.run, "smart":self.smart_loop, "fast":self.fast_loop,
                "tasks":lambda:self.watch.check_tasks(self.stop),
                "kernel":lambda:self.watch.follow(self.stop,self.external)}
        if self.witness.enabled:
            jobs["witness"] = lambda:self.witness.run(self.stop,self.watch)
        self.watch.arm(jobs)
        jobs["database"] = self.database_loop
        workers = [threading.Thread(name=name,target=run,daemon=True) for name,run in jobs.items()]
        for t in workers:
            t.start()
        return workers

    def health(self):
        # This route must remain usable when SQLite is blocked.
        return dict(**self.watch.snapshot(), witness=self.witness.status(), labels=watch.WORKERS,
                    flags=watch.LABELS, external=dict(self.external.status), database=self.store.health)

    def external_loop(self):
        while not self.stop.is_set():
            self.watch.pulse("external")
            try:
                self.external.tick(self.live_sample,self.network_status,time.monotonic(),self.watch.snapshot())
                self.errors.pop('external',None)
            except Exception as e: self.errors['external']=type(e).__name__
            self.stop.wait(5)
    def journal_once(self):
        now=int(time.time()); since=max(now-7*86400,self.store.get('journal_since',now-7*86400)-120)
        # Explicit mounted host journal paths avoid relying on container machine-id.
        dirs=logbook.journal_dirs()
        if not dirs:
            raise RuntimeError('Geen leesbaar hostjournal gevonden')
        for directory in dirs:
            cmd=['journalctl','--directory='+directory,'--no-pager','--output=json','--since=@'+str(since),'--until=@'+str(now),'--lines=2000','--grep='+PATTERN,'_TRANSPORT=kernel']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=12,check=False)
            if result.returncode not in (0,1) or (result.returncode==1 and result.stderr.strip()):
                raise RuntimeError('Hostjournal niet leesbaar')
            for line in result.stdout.splitlines():
                try:
                    row=json.loads(line); msg=row.get('MESSAGE',''); ts=int(row['__REALTIME_TIMESTAMP'])//1000000
                    if not isinstance(msg,str) or not re.search(PATTERN,msg):
                        continue
                    kind=adv.classify(msg) or 'kernel_warning'
                    # No unrestricted logs or command-line exports.
                    msg=re.sub(r'(?i)(https?://|rtsps?://)\S+','[URL verwijderd]',msg)[:1000]
                    fingerprint=hashlib.sha256(str(row.get('__CURSOR',str(ts)+msg)).encode()).hexdigest()
                    if self.store.writable(): self.store.event(ts,kind,msg,fingerprint)
                    elif ts>=now-300: self.external.enqueue(ts,kind,fingerprint)
                except (ValueError,KeyError,TypeError):
                    continue
        if self.store.writable(): self.store.set('journal_since',now)
        self.journal_ok=True
        # Cloudflared journal records when the host exposes them; never export raw text/credentials.
        for directory in dirs:
            cmd=['journalctl','--directory='+directory,'--no-pager','--output=json','--since=@'+str(max(since,now-300)),'--lines=100','--grep=cloudflared|tunnel|QUIC']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=8,check=False)
            for line in result.stdout.splitlines():
                try:
                    row=json.loads(line); msg=str(row.get('MESSAGE','')); label=diag.tunnel_category(msg,str(row.get('CONTAINER_NAME','')))
                    if label:
                        ts=int(row['__REALTIME_TIMESTAMP'])//1000000; fingerprint=hashlib.sha256(str(row.get('__CURSOR',str(ts)+label)).encode()).hexdigest()
                        self.store.event(ts,'tunnel_warning',label,fingerprint)
                except (ValueError,KeyError,TypeError): continue
    def journal_loop(self):
        while not self.stop.is_set():
            self.watch.pulse("journal")
            try:
                self.journal_once(); self.errors.pop('journal',None)
            except Exception as e:
                self.journal_ok=False; self.errors['journal']=str(e)[:160]; LOG.warning('Journal: %s',type(e).__name__)
            self.stop.wait(30)
    def status(self):
        s=self.store.latest()
        return {'watch':self.health(),'database':self.store.health,'memory':self.memory,'sample':s,'journal_ok':self.journal_ok,'errors':dict(self.errors),'interval':self.interval,'retention_days':self.days,'stale':not s or time.time()-s['ts']>self.interval*3,'version':reporting.VERSION,'effective_interval':self.effective_interval,'storage_health':self.storage_snapshot(),'external':dict(self.external.status),'guard':self.guard.status,'connectivity':self.network_status,'storage':self.store.storage(),'resources':self.resource_status}

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup(); self.connection.settimeout(15)
    def log_message(self,*args):
        pass
    def send_body(self,body,typ='application/json',status=200,filename=None,omitted=None):
        self.send_response(status); self.send_header('Content-Type',typ); self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'")
        if omitted is not None: self.send_header('X-Omitted-Reports', str(omitted))
        if filename: self.send_header('Content-Disposition',f'attachment; filename="{filename}"')
        self.end_headers(); self.wfile.write(body)
    def js(self,obj,status=200): self.send_body(compact(obj).encode(),status=status)
    def do_GET(self):
        if self.client_address[0] != INGRESS:
            self.js({'error':'Alleen Home Assistant Ingress'},403); return
        u=urlsplit(self.path); path=u.path; monitor=self.server.monitor
        try:
            if path in ('/','/dashboard.html','/dashboard.js','/bundle.js','/dashboard.css'):
                file='dashboard.html' if path=='/' else path[1:]
                typ={'html':'text/html; charset=utf-8','js':'text/javascript; charset=utf-8','css':'text/css; charset=utf-8'}[file.rsplit('.',1)[1]]
                self.send_body((ROOT/file).read_bytes(),typ)
            elif path=='/api/watch': self.js(monitor.health())
            elif path=='/api/witness.py':
                self.send_body((ROOT/'witness.py').read_bytes(),'application/octet-stream',filename='HA-Buitenmonitor.py')
            elif path=='/api/status': self.js(monitor.status())
            elif path=='/api/diagnosis':
                self.js(monitor.reports.status())
            elif path=='/api/export.zip':
                if not monitor.reports.lock.acquire(blocking=False):
                    self.js({'error':'Er wordt al een rapport gemaakt'}, 409)
                    return
                try:
                    filename, body = monitor.reports.build(int(time.time()))
                    self.send_body(body, 'application/zip', filename=filename, omitted=monitor.reports.last['omitted_reports'])
                finally:
                    monitor.reports.lock.release()
            elif path=='/api/hourly':
                now=int(time.time()); self.js(monitor.store.aggregates(now-366*86400,now))
            elif re.fullmatch(r'/api/archive/\d{1,12}',path):
                hour=int(path.rsplit('/',1)[1]); payload=monitor.store.archived(hour)
                if payload is None: self.js({'error':'Archief niet gevonden'},404)
                else: self.send_body(payload,'application/gzip',filename=f'metingen-{hour}.json.gz')
            elif path=='/api/events': self.js(monitor.store.events())
            elif path=='/api/storage-events': self.js(monitor.store.storage_events())
            elif path=='/api/smart-history':
                hours = int(parse_qs(u.query).get("hours", ["24"])[0])
                if hours not in (6, 24, 168):
                    raise ValueError("period")
                self.js(trends.history(monitor.store, int(time.time()), min(hours, monitor.days * 24)))
            elif path=='/api/history':
                hours=max(1,min(168,int(parse_qs(u.query).get('hours',['24'])[0]))); now=int(time.time())
                self.js(monitor.store.graph(now-hours*3600,now))
            elif path=='/api/export.csv':
                now=int(time.time()); self.send_body(monitor.store.csv_export(now-86400,now),'text/csv; charset=utf-8',filename='ha-crash-monitor-24h.csv')
            elif re.fullmatch(r'/api/report/\d{1,12}',path):
                id=int(path.rsplit('/',1)[1]); report=monitor.store.report(id)
                if report is None: self.js({'error':'Rapport niet gevonden'},404)
                else: self.send_body(reporting.encode(json.loads(report)),filename=f'crashrapport-{id}.json')
            else: self.js({'error':'Niet gevonden'},404)
        except (ValueError,OverflowError): self.js({'error':'Ongeldige aanvraag'},400)
        except (BrokenPipeError,ConnectionResetError): pass
        except Exception:
            LOG.exception('Request failed'); self.js({'error':'Interne fout'},500)

class Server(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    slots=threading.BoundedSemaphore(4)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request); return
        try: super().process_request(request,address)
        except BaseException: self.slots.release(); raise
    def process_request_thread(self,request,address):
        try: super().process_request_thread(request,address)
        finally: self.slots.release()

def main():
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    data=Path('/data'); data.mkdir(exist_ok=True)
    options=json.loads(read(data/'options.json') or '{}')
    monitor=Monitor(data,options); monitor.startup()
    workers=monitor.start_workers()
    server=Server(('0.0.0.0',8099),Handler); server.monitor=monitor; server.timeout=0.5
    def stop(*_): monitor.stop.set()
    signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGINT,stop)
    LOG.info('HA Crash Monitor started')
    try:
        while not monitor.stop.is_set(): server.handle_request()
    finally:
        monitor.stop.set(); server.server_close()
        for t in workers: t.join(timeout=15)
        if all(not t.is_alive() for t in workers) and monitor.store.temporary is None:
            monitor.store.set('clean_stop',True)
        monitor.store.close()

if __name__=='__main__': main()
