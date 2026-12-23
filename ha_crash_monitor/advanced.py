"""Bounded host diagnostics; no raw argv, serial numbers or secret URLs exported."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time
import urllib.request
from urllib.parse import urlsplit
from collections import deque
import threading
import diagnostics as diag

RULES=(
 ('oom',r'out of memory|oom-kill|killed process'),
 ('usb_disconnect',r'usb .*disconnect'),
 ('usb_reset',r'usb .*reset .*speed|reset SuperSpeed|reset high-speed'),
 ('usb_timeout',r'usb .*(?:timed out|timeout|error -110|not accepting address|device descriptor read|error -71|error -32)'),
 ('uas_error',r'uas.*(?:abort|reset|error|timeout|failed)|usb-storage.*(?:error|timeout|reset)'),
 ('filesystem_error',r'EXT4-fs.*(?:error|abort|remounting filesystem read-only)|BTRFS.*(?:error|corrupt)|XFS.*(?:error|shutdown)'),
 ('disk_error',r'I/O error|Buffer I/O|blk_update_request|critical medium error|rejecting I/O|ata\d.*(?:failed|error|reset|timeout)|nvme.*(?:timeout|reset)|scsi.*(?:abort|timeout|error)|sd .*FAILED Result'),
 ('usb_connect',r'usb .*new .*USB device'),
 ('kernel_warning',r'kernel panic|soft lockup|hard lockup|blocked for more than|critical temperature|thermal.*(?:critical|shutdown)|watchdog.*(?:lockup|timeout)|rcu.*stall|segfault|general protection fault|machine check|hardware error'),
)
PATTERN='(?i)'+'|'.join('(?:'+v+')' for _,v in RULES)
def classify(msg):
    return next((kind for kind,p in RULES if re.search(p,msg,re.I)),None)

def read(path):
    try: return Path(path).read_text(errors='replace').strip()
    except OSError: return ''

def enrich(path,start,uptime,clock):
    data={'age_s':max(0,round(uptime-start/clock)) if uptime is not None else None}
    for line in read(path/'status').splitlines():
        p=line.split()
        if len(p)>=2 and p[0] in ('VmHWM:','VmSwap:'):
            try: data[{'VmHWM:':'peak_mib','VmSwap:':'swap_mib'}[p[0]]]=round(int(p[1])/1024,1)
            except ValueError: pass
    try:
        pid=int(read(path/'stat').rsplit(')',1)[1].split()[1])
        data.update(parent_pid=pid,parent_name=read(path.parent/str(pid)/'comm')[:64])
    except (ValueError,IndexError): pass
    return data

class Growth:
    def __init__(self): self.previous={}
    def collect(self,items,mono):
        current={}
        for p in items:
            key=(p['pid'],p['start_ticks']); rss=p['rss_mib']; old=self.previous.get(key)
            if old and 0<mono-old[0]<=120:
                p['growth_mib_min']=round((rss-old[1])*60/(mono-old[0]),1)
                origin=old[2] if rss>=old[1]-8 else (mono,rss)
            else: origin=(mono,rss)
            p.update(growth_window_mib=round(rss-origin[1],1),growth_window_s=round(mono-origin[0]))
            current[key]=(mono,rss,origin)
        self.previous=current

class Storage:
    def __init__(self,sys=Path('/sys'),dev=Path('/dev'),proc=Path('/proc'),smart_device=''):
        self.sys,self.dev,self.proc=Path(sys),Path(dev),Path(proc)
        self.smart_device=smart_device or ''
        self.last_smart=-3600
        self.smart={'state':'pending' if self.smart_device else 'disabled'}
    def inventory(self):
        root=self.sys/'class/block'; devices=[]
        for p in sorted(root.glob('*'))[:128]:
            if not re.fullmatch(r'sd[a-z]+|nvme\d+n\d+|mmcblk\d+|hd[a-z]+|vd[a-z]+',p.name): continue
            physical=p.resolve()
            usb=next((x for x in (physical,*physical.parents) if read(x/'idVendor') and read(x/'idProduct')),None)
            ro=read(p/'ro')
            item={'device':p.name,'model':read(p/'device/model')[:80],
                  'read_only':ro=='1' if ro else None,'transport':'usb' if usb else 'other/unknown'}
            if usb:
                item.update(port=usb.name,vendor_id=read(usb/'idVendor'),product_id=read(usb/'idProduct'),
                            product=read(usb/'product')[:80],speed_mbps=read(usb/'speed'))
                for x in physical.parents:
                    if x.parent==usb and (x/'driver').exists():
                        item['driver']=(x/'driver').resolve().name
                        break
            devices.append(item)
        mounts=read(self.proc/'self/mountinfo')
        return {'state':'ok' if root.is_dir() and devices else 'unavailable','devices':devices,
                'data_read_only':next(('ro' in l.split()[5].split(',') for l in mounts.splitlines() if len(l.split())>5 and l.split()[4]=='/data'),None)}
    def smart_once(self,mono):
        if not self.smart_device or mono-self.last_smart<900: return self.smart
        self.last_smart=mono
        name=self.smart_device.removeprefix('/dev/')
        if not re.fullmatch(r'sd[a-z]+|nvme\d+n\d+|mmcblk\d+',name):
            self.smart={'state':'invalid_device'}; return self.smart
        try:
            path=self.dev/name
            if not stat.S_ISBLK(path.stat().st_mode): raise OSError()
            args=['smartctl','-j','-H','-A','-n','standby']
            if any(d['device']==name and d['transport']=='usb' for d in self.inventory()['devices']): args+=['-d','sat']
            r=subprocess.run(args+[str(path)],capture_output=True,timeout=8,check=False)
            raw=json.loads(r.stdout); passed=raw.get('smart_status',{}).get('passed')
            self.smart={'state':'ok' if passed is True else 'failing' if passed is False else 'unavailable',
                        'device':name,'ts':int(time.time()),'exit_status':r.returncode}
            if passed is not None:
                self.smart['temperature_c']=raw.get('temperature',{}).get('current')
                nv=raw.get('nvme_smart_health_information_log',{})
                self.smart.update(media_errors=nv.get('media_errors'),percentage_used=nv.get('percentage_used'))
                self.smart['attributes']={str(a['id']):a.get('raw',{}).get('value') for a in raw.get('ata_smart_attributes',{}).get('table',[]) if a.get('id') in (5,187,188,197,198,199)}
        except (OSError,ValueError,subprocess.TimeoutExpired): self.smart={'state':'unavailable','device':name,'ts':int(time.time())}
        return self.smart

def storage_changes(old,new):
    if not old or old.get('state')!='ok' or new.get('state')!='ok': return []
    def key(d): return (d.get('port') or d['device'],d.get('vendor_id'),d.get('product_id'))
    before={key(d):d for d in old['devices']}; after={key(d):d for d in new['devices']}
    events=[]
    for k,d in before.items():
        if k not in after: events.append(('disk_missing',d['device']+' / '+str(k[0])))
    for k,d in after.items():
        if k not in before: events.append(('disk_returned',d['device']+' / '+str(k[0])))
        else:
            prev=before[k]
            try:
                if float(d.get('speed_mbps'))<float(prev.get('speed_mbps')):
                    events.append(('usb_speed_drop',str(k[0])+': '+str(prev['speed_mbps'])+' -> '+str(d['speed_mbps'])+' Mb/s'))
            except (TypeError,ValueError): pass
            if d.get('read_only') and not prev.get('read_only'): events.append(('disk_readonly',d['device']))
    if new.get('data_read_only') and not old.get('data_read_only'): events.append(('disk_readonly','/data'))
    return events

def send(url,payload=None):
    if not url: return 'disabled'
    try:
        p=urlsplit(url)
        if p.scheme!='https' or not p.hostname or p.username or p.password or p.fragment: return 'invalid_url'
        headers={'User-Agent':'HA-Crash-Monitor/0.4'}
        data=None
        if payload is not None:
            data=json.dumps(payload,separators=(',',':'),allow_nan=False).encode()
            headers['Content-Type']='application/json'
        opener=urllib.request.build_opener(diag.NoRedirect(),urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(url,data=data,headers=headers),timeout=4) as response:
            return 'ok' if 200<=response.code<300 else 'failure'
    except Exception: return 'failure'

class External:
    def __init__(self,options):
        self.heartbeat=options.get('heartbeat_url',''); self.endpoint=options.get('external_event_url','')
        self.queue=deque(maxlen=100); self.seen=deque(maxlen=1000); self.lock=threading.Lock()
        self.status={'heartbeat':'pending' if self.heartbeat else 'disabled','events':'pending' if self.endpoint else 'disabled'}
        self.last_heartbeat=-30; self.dropped=0
    def enqueue(self,ts,kind,fingerprint):
        if not self.endpoint: return
        with self.lock:
            if fingerprint in self.seen: return
            self.seen.append(fingerprint)
            if len(self.queue)==self.queue.maxlen: self.dropped+=1
            self.queue.append({'ts':ts,'kind':kind,'id':hashlib.sha256(fingerprint.encode()).hexdigest()})
    def tick(self,sample,network,mono):
        if mono-self.last_heartbeat>=30:
            if sample and time.time()-sample['ts']<=90: self.status['heartbeat']=send(self.heartbeat)
            elif self.heartbeat: self.status['heartbeat']='stale_sample'
            self.last_heartbeat=mono
        if self.endpoint:
            with self.lock: item=self.queue[0] if self.queue else None
            if item:
                payload={**item,'ram_pct':sample.get('ram_pct'),'ffmpeg_rss_mib':sample.get('ffmpeg_rss_mib'),
                         'oom_kill':sample.get('oom_kill'),'connectivity':{k:v.get('state') for k,v in network.items()}}
                self.status['events']=send(self.endpoint,payload)
                if self.status['events']=='ok':
                    with self.lock:
                        if self.queue and self.queue[0]==item: self.queue.popleft()
        with self.lock: self.status.update(queued=len(self.queue),dropped=self.dropped)

class Guard:
    """Optional narrow FFmpeg SIGTERM; never kill Core or restart host."""
    def __init__(self,options):
        self.enabled=options.get('protect_ffmpeg',False); self.limit=options.get('protect_ffmpeg_mib',1024)
        self.previous=None; self.last=-3600; self.status='armed' if self.enabled else 'disabled'
    def candidate(self,s,mono):
        if not self.enabled or not s.get('host_pid_visible') or mono-self.last<900:
            self.previous=None; return None
        if s.get('process_age_s',999)>2: return None
        if (s.get('ram_pct') or 0)<92 or (s.get('memory_psi_avg10') or 0)<5:
            self.previous=None; return None
        p=max(s.get('ffmpeg',[]),key=lambda p:p['rss_mib'],default=None)
        if not p or p['rss_mib']<self.limit: self.previous=None; return None
        key=(p['pid'],p['start_ticks']); old=self.previous; self.previous=(key,mono)
        return p if old and old[0]==key and 0<mono-old[1]<=30 else None
    def terminate(self,p,mono,stat_parser):
        self.last=mono; self.previous=None
        try:
            fd=os.pidfd_open(p['pid'])
            try:
                name,_,start,rss=stat_parser(read(Path('/proc')/str(p['pid'])/'stat'))
                if name.lower()!='ffmpeg' or start!=p['start_ticks'] or rss/1048576<self.limit:
                    self.status='identity_changed'; return False
                signal.pidfd_send_signal(fd,signal.SIGTERM)
                self.status='sigterm_sent'; return True
            finally: os.close(fd)
        except (OSError,AttributeError,ValueError,IndexError):
            self.status='unavailable'; return False
