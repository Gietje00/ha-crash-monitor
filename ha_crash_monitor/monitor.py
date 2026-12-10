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

LOG = logging.getLogger('crash-monitor')
ROOT = Path(__file__).parent
MIB = 1024 * 1024
PAGE = os.sysconf('SC_PAGE_SIZE')
CLOCK = os.sysconf('SC_CLK_TCK')
INGRESS = '172.30.32.2'
PATTERN = r'(?i)out of memory|oom-kill|killed process|kernel panic|soft lockup|hard lockup|blocked for more than|I/O error|EXT4-fs error|BTRFS error|nvme.*(timeout|reset)|critical temperature|thermal.*(critical|shutdown)'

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
        temperatures = []
        for path in self.sys.glob('class/thermal/thermal_zone*/temp'):
            try:
                value = int(read(path))/1000
                if -20 < value < 150:
                    temperatures.append(value)
            except ValueError:
                pass
        s['temperature_c'] = round(max(temperatures),1) if temperatures else None
        processes, ffmpeg, current = [], [], {}
        count = unread = 0
        for path in self.proc.iterdir():
            if not path.name.isdigit():
                continue
            count += 1
            try:
                name, ticks, start, rss = stat_fields(read(path/'stat'))
                pid = int(path.name); key = (pid,start)
                previous = self.previous.get(key)
                cpu = round(max(0,ticks-previous)/CLOCK/(mono-self.last_mono)*100,1) if previous is not None and self.last_mono is not None and mono>self.last_mono else None
                current[key] = ticks
                processes.append((rss, pid, name, cpu, path, start))
            except (ValueError, IndexError, OSError):
                unread += 1
        self.previous, self.last_mono = current, mono
        def render(p):
            rss,pid,name,cpu,path,start = p
            return {'pid':pid,'start_ticks':start,'name':name[:64],'label':role(path,name),'rss_mib':round(rss/MIB,1),'cpu_pct':cpu,'container_id':group(path)}
        processes.sort(reverse=True, key=lambda x:x[0])
        ff = [p for p in processes if p[2].lower().startswith('ffmpeg')]
        s.update(process_count=count, unread_processes=unread, top=[render(p) for p in processes[:12]], ffmpeg=[render(p) for p in ff[:16]], ffmpeg_count=len(ff), ffmpeg_rss_mib=round(sum(p[0] for p in ff)/MIB,1))
        if not s['host_pid_visible']:
            s['ffmpeg_rss_mib'] = None
            s['ffmpeg_count'] = None
        return s

class Store:
    def __init__(self, path):
        self.path = str(path)
        with self.connect() as c:
            c.execute('PRAGMA journal_mode=WAL')
            c.executescript('''CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, payload TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, report BLOB NOT NULL);
            CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);''')
    def connect(self):
        c = sqlite3.connect(self.path, timeout=5)
        c.execute('PRAGMA busy_timeout=5000')
        c.execute('PRAGMA synchronous=FULL')
        return c
    def get(self,key,default=None):
        with self.connect() as c:
            row=c.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        return json.loads(row[0]) if row else default
    def set(self,key,value):
        with self.connect() as c:
            c.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,compact(value)))
    def sample(self,s):
        with self.connect() as c:
            c.execute('INSERT INTO samples(ts,payload) VALUES (?,?)',(s['ts'],compact(s)))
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
    def csv_export(self,begin,end):
        cols=['ts','ram_pct','ram_total','ram_available','swap_pct','swap_total','cpu_pct','temperature_c','disk_pct','ffmpeg_count','ffmpeg_rss_mib']
        out=io.StringIO(); writer=csv.writer(out); writer.writerow(cols)
        fields=','.join(['ts']+["json_extract(payload,'$."+col+"')" for col in cols[1:]])
        with self.connect() as c:
            for row in c.execute('SELECT '+fields+' FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts,id',(begin,end)):
                writer.writerow(row)
        return out.getvalue().encode()
    def event(self,ts,kind,detail,fingerprint,anchor=None):
        anchor = ts if anchor is None else anchor
        with self.connect() as c:
            if c.execute('SELECT 1 FROM events WHERE fingerprint=?',(fingerprint,)).fetchone():
                return False
        history=self.history(anchor-1800,anchor,400)
        report={'event':{'ts':ts,'kind':kind,'detail':detail},'window_end':anchor,'window_seconds':1800,'sample_count':len(history),'samples':history}
        with self.connect() as c:
            c.execute('INSERT OR IGNORE INTO events(ts,kind,detail,fingerprint,report) VALUES (?,?,?,?,?)',(ts,kind,detail,fingerprint,gzip.compress(compact(report).encode(),compresslevel=3)))
        return True
    def events(self):
        with self.connect() as c:
            rows=c.execute('SELECT id,ts,kind,detail FROM events ORDER BY ts DESC,id DESC LIMIT 150').fetchall()
        return [dict(zip(('id','ts','kind','detail'),r)) for r in rows]
    def report(self,id):
        with self.connect() as c:
            row=c.execute('SELECT report FROM events WHERE id=?',(id,)).fetchone()
        return gzip.decompress(row[0]) if row else None
    def prune(self,now,days):
        with self.connect() as c:
            c.execute('DELETE FROM samples WHERE ts < ?',(now-days*86400,))
            c.execute('DELETE FROM samples WHERE id < (SELECT COALESCE(MAX(id),0)-120000 FROM samples)')
            c.execute('DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY ts DESC,id DESC LIMIT 150)')

class Monitor:
    def __init__(self,data,options):
        self.data=Path(data); self.options=options; self.store=Store(self.data/'monitor.sqlite3'); self.sampler=Sampler(data)
        self.stop=threading.Event(); self.errors={}; self.last_prune=0; self.journal_ok=None
        self.interval=max(5,min(60,int(options.get('interval_seconds',10))))
        self.days=max(1,min(14,int(options.get('retention_days',7))))
    def startup(self):
        previous=self.store.latest(); boot=read('/proc/sys/kernel/random/boot_id')
        now=int(time.time()); clean=self.store.get('clean_stop',False)
        if previous and boot and previous.get('boot_id') and previous['boot_id']!=boot:
            self.store.event(now,'host_reboot','Nieuwe hostboot; vorige meting is eindpunt, geen bewijs van crash.',f'boot:{boot}',previous['ts'])
        elif previous and not clean:
            self.store.event(now,'monitor_interrupted','Monitor niet netjes afgesloten; oorzaak onbekend.',f'interrupt:{previous["ts"]}',previous['ts'])
        self.store.set('clean_stop',False)
    def threshold(self,s,key,value,limit,detail):
        active=self.store.get(key,False)
        if value is not None and value>=limit and not active:
            self.store.event(s['ts'],key,detail,f'{key}:{s["ts"]}')
            self.store.set(key,True)
        elif active and value is not None and value<limit*0.85:
            self.store.set(key,False)
    def sample_once(self):
        s=self.sampler.collect(); self.store.sample(s)
        self.threshold(s,'ram_warning',s['ram_pct'],self.options.get('memory_warning_percent',90),f'RAM-gebruik {s["ram_pct"]}%')
        if s['host_pid_visible']:
            self.threshold(s,'ffmpeg_warning',s['ffmpeg_rss_mib'],self.options.get('ffmpeg_warning_mib',512),f'FFmpeg totaal RSS {s["ffmpeg_rss_mib"]} MiB')
        if s['ts']-self.last_prune>=3600:
            self.store.prune(s['ts'],self.days); self.last_prune=s['ts']
    def sample_loop(self):
        while not self.stop.is_set():
            start=time.monotonic()
            try:
                self.sample_once(); self.errors.pop('sample',None)
            except Exception as e:
                self.errors['sample']=type(e).__name__; LOG.exception('Sampling failed')
            self.stop.wait(max(0.1,self.interval-(time.monotonic()-start)))
    def journal_once(self):
        now=int(time.time()); since=max(now-7*86400,self.store.get('journal_since',now-7*86400)-120)
        # Explicit mounted host journal paths avoid relying on container machine-id.
        dirs=[p for p in ('/var/log/journal','/run/log/journal') if Path(p).is_dir() and any(Path(p).glob('*/*.journal*'))]
        if not dirs:
            raise RuntimeError('Geen leesbaar hostjournal gevonden')
        for directory in dirs:
            cmd=['journalctl','--directory='+directory,'--no-pager','--output=json','--since=@'+str(since),'--until=@'+str(now),'--lines=500','--grep='+PATTERN,'_TRANSPORT=kernel']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=12,check=False)
            if result.returncode not in (0,1) or (result.returncode==1 and result.stderr.strip()):
                raise RuntimeError('Hostjournal niet leesbaar')
            for line in result.stdout.splitlines():
                try:
                    row=json.loads(line); msg=row.get('MESSAGE',''); ts=int(row['__REALTIME_TIMESTAMP'])//1000000
                    if not isinstance(msg,str) or not re.search(PATTERN,msg):
                        continue
                    kind='oom' if re.search(r'out of memory|oom-kill|killed process',msg,re.I) else 'kernel_warning'
                    # No unrestricted logs or command-line exports.
                    msg=re.sub(r'(?i)(https?://|rtsps?://)\S+','[URL verwijderd]',msg)[:1000]
                    fingerprint=hashlib.sha256(str(row.get('__CURSOR',str(ts)+msg)).encode()).hexdigest()
                    self.store.event(ts,kind,msg,fingerprint)
                except (ValueError,KeyError,TypeError):
                    continue
        self.store.set('journal_since',now); self.journal_ok=True
    def journal_loop(self):
        while not self.stop.is_set():
            try:
                self.journal_once(); self.errors.pop('journal',None)
            except Exception as e:
                self.journal_ok=False; self.errors['journal']=str(e)[:160]; LOG.warning('Journal: %s',type(e).__name__)
            self.stop.wait(30)
    def status(self):
        s=self.store.latest()
        return {'sample':s,'journal_ok':self.journal_ok,'errors':dict(self.errors),'interval':self.interval,'retention_days':self.days,'stale':not s or time.time()-s['ts']>self.interval*3,'version':'0.1.0'}

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup(); self.connection.settimeout(15)
    def log_message(self,*args):
        pass
    def send_body(self,body,typ='application/json',status=200,filename=None):
        self.send_response(status); self.send_header('Content-Type',typ); self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'")
        if filename: self.send_header('Content-Disposition',f'attachment; filename="{filename}"')
        self.end_headers(); self.wfile.write(body)
    def js(self,obj,status=200): self.send_body(compact(obj).encode(),status=status)
    def do_GET(self):
        if self.client_address[0] != INGRESS:
            self.js({'error':'Alleen Home Assistant Ingress'},403); return
        u=urlsplit(self.path); path=u.path; monitor=self.server.monitor
        try:
            if path in ('/','/dashboard.html','/dashboard.js','/dashboard.css'):
                file='dashboard.html' if path=='/' else path[1:]
                typ={'html':'text/html; charset=utf-8','js':'text/javascript; charset=utf-8','css':'text/css; charset=utf-8'}[file.rsplit('.',1)[1]]
                self.send_body((ROOT/file).read_bytes(),typ)
            elif path=='/api/status': self.js(monitor.status())
            elif path=='/api/events': self.js(monitor.store.events())
            elif path=='/api/history':
                hours=max(1,min(168,int(parse_qs(u.query).get('hours',['24'])[0]))); now=int(time.time())
                self.js(monitor.store.graph(now-hours*3600,now))
            elif path=='/api/export.csv':
                now=int(time.time()); self.send_body(monitor.store.csv_export(now-86400,now),'text/csv; charset=utf-8',filename='ha-crash-monitor-24h.csv')
            elif re.fullmatch(r'/api/report/\d{1,12}',path):
                id=int(path.rsplit('/',1)[1]); report=monitor.store.report(id)
                if report is None: self.js({'error':'Rapport niet gevonden'},404)
                else: self.send_body(report,filename=f'crashrapport-{id}.json')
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
    workers=[threading.Thread(target=monitor.sample_loop,daemon=True),threading.Thread(target=monitor.journal_loop,daemon=True)]
    for t in workers: t.start()
    server=Server(('0.0.0.0',8099),Handler); server.monitor=monitor; server.timeout=0.5
    def stop(*_): monitor.stop.set()
    signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGINT,stop)
    LOG.info('HA Crash Monitor started')
    try:
        while not monitor.stop.is_set(): server.handle_request()
    finally:
        monitor.stop.set(); server.server_close()
        for t in workers: t.join(timeout=15)
        if all(not t.is_alive() for t in workers): monitor.store.set('clean_stop',True)

if __name__=='__main__': main()
