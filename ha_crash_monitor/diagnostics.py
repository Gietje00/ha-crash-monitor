"""Bounded read-only Linux and connectivity probes; no third-party dependencies."""
import argparse
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import re
import socket
import ssl
import time
import urllib.request
import urllib.error
from urllib.parse import urlsplit
import os

def read(path):
    try: return path.read_text().strip()
    except OSError: return ''

class Hardware:
    def __init__(self,proc=Path('/proc'),sys=Path('/sys')):
        self.proc,self.sys=proc,sys
        self.prev=None
    def collect(self,mono):
        values={}
        try:
            cpu=list(map(int,read(self.proc/'stat').splitlines()[0].split()[1:9]))
            values.update(cpu_total=sum(cpu),iowait=cpu[4])
        except (IndexError,ValueError): pass
        for line in read(self.proc/'vmstat').splitlines():
            p=line.split()
            if len(p)==2 and p[0] in ('pswpin','pswpout','pgmajfault','oom_kill'):
                try: values[p[0]]=int(p[1])
                except ValueError: pass
        for resource in ('memory','io','cpu'):
            for line in read(self.proc/'pressure'/resource).splitlines():
                if line.startswith('some '):
                    match=re.search(r'avg10=([\d.]+)',line)
                    if match: values[resource+'_psi_avg10']=float(match[1])
        disks={}
        for line in read(self.proc/'diskstats').splitlines():
            p=line.split()
            if len(p)<14: continue
            name=p[2]
            # Whole physical devices only (no partitions, loop, dm or zram).
            if not re.fullmatch(r'(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|nvme\d+n\d+|mmcblk\d+)',name): continue
            try: disks[name]=list(map(int,p[3:14]))
            except ValueError: pass
        result={k:values.get(k) for k in ('memory_psi_avg10','io_psi_avg10','cpu_psi_avg10','oom_kill')}
        for k in ('iowait_pct','swap_in_kib_s','swap_out_kib_s','major_faults_s','disk_read_kib_s','disk_write_kib_s','disk_read_await_ms','disk_write_await_ms','disk_busy_pct'): result[k]=None
        result['disks']=[]
        if self.prev:
            t,prev,old=self.prev; dt=mono-t
            def diff(k):
                if k not in values or k not in prev or values[k]<prev[k]: return None
                return values[k]-prev[k]
            if dt>0:
                total=diff('cpu_total'); wait=diff('iowait')
                if total and wait is not None: result['iowait_pct']=round(100*wait/total,2)
                for k,out,mult in [('pswpin','swap_in_kib_s',os.sysconf('SC_PAGE_SIZE')/1024),('pswpout','swap_out_kib_s',os.sysconf('SC_PAGE_SIZE')/1024),('pgmajfault','major_faults_s',1)]:
                    d=diff(k)
                    if d is not None: result[out]=round(d*mult/dt,2)
                for name,v in disks.items():
                    if name not in old: continue
                    d=[x-y for x,y in zip(v,old[name])]
                    if any(d[i]<0 for i in (0,2,3,4,6,7,9)): continue
                    result['disks'].append({'device':name,'read_kib_s':round(d[2]/2/dt,2),'write_kib_s':round(d[6]/2/dt,2),'read_await_ms':round(d[3]/d[0],2) if d[0] else None,'write_await_ms':round(d[7]/d[4],2) if d[4] else None,'busy_pct':round(min(100,d[9]/dt/10),2)})
                for k in ('read_kib_s','write_kib_s','read_await_ms','write_await_ms','busy_pct'):
                    nums=[d[k] for d in result['disks'] if d[k] is not None]
                    if nums: result['disk_'+k]=round(sum(nums) if k.endswith('kib_s') else max(nums),2)
        self.prev=mono,values,disks
        return result

FIELDS=('ram_pct','swap_pct','cpu_pct','temperature_c','ffmpeg_rss_mib','iowait_pct','swap_in_kib_s','swap_out_kib_s','memory_psi_avg10','io_psi_avg10','disk_read_kib_s','disk_write_kib_s','disk_read_await_ms','disk_write_await_ms','disk_busy_pct')
def summarize(samples):
    result={}
    for k in FIELDS:
        vals=[s[k] for s in samples if isinstance(s.get(k),(float,int))]
        if vals: result[k]={'avg':round(sum(vals)/len(vals),3),'max':max(vals),'n':len(vals)}
    return result

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
def probe(url,token=None):
    if not url: return {'state':'disabled'}
    try:
        p=urlsplit(url)
        if p.scheme not in ('http','https') or not p.hostname or p.username or p.password or p.query or p.fragment: return {'state':'invalid_url'}
    except ValueError: return {'state':'invalid_url'}
    start=time.monotonic(); result={'ts':int(time.time())}
    try:
        headers={'User-Agent':'HA-Crash-Monitor/0.2','Cache-Control':'no-cache','Accept-Encoding':'identity'}
        if token: headers['Authorization']='Bearer '+token
        opener=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({}))
        try: response=opener.open(urllib.request.Request(url,headers=headers),timeout=4)
        except urllib.error.HTTPError as e: response=e
        with response:
            status=response.code; ray=response.headers.get('CF-Ray','')
            result.update(http_status=status,state='reachable' if 200<=status<400 else 'failure')
            if re.fullmatch(r'[a-zA-Z0-9-]{1,80}',ray): result['ray_id']=ray
            if status>=400 and (ray or 'cloudflare' in response.headers.get('Server','').lower()):
                body=response.read(32768).decode('utf-8','replace')
                match=re.search(r'(?i)(?:error(?:\s+code)?\s*[:#]?\s*|cf-error-code[^>]*>\s*)(1\d{3})\b',body)
                if match: result['cloudflare_code']=int(match[1])
                result['cloudflare_edge']=True
    except Exception as e:
        reason=getattr(e,'reason',e)
        category='dns' if isinstance(reason,socket.gaierror) else 'tls' if isinstance(reason,ssl.SSLError) else 'timeout' if isinstance(reason,TimeoutError) else 'network'
        result.update(state='failure',error=category)
    result['latency_ms']=round((time.monotonic()-start)*1000)
    return result

def tunnel_category(msg,container=''):
    if not re.search(r'cloudflared|cloudflare|cloudflared',container+' '+msg,re.I): return None
    if re.search(r'failed|error|unable|timeout|disconnected|connection closed',msg,re.I):
        if re.search(r'quic',msg,re.I): return 'Cloudflared: QUIC-verbindingsfout'
        if re.search(r'origin',msg,re.I): return 'Cloudflared: origin-verbindingsfout'
        return 'Cloudflared: verbindingsfout (hostjournal)'
    return None

class Network:
    def __init__(self,options):
        self.public=options.get('public_url','')
        self.local=options.get('local_url','http://homeassistant:8123/')
        self.supervisor=options.get('supervisor_probe',True)
    def collect(self):
        result={'public':probe(self.public),'local':probe(self.local)}
        token=os.getenv('SUPERVISOR_TOKEN')
        result['supervisor']=probe('http://supervisor/supervisor/info',token) if token and self.supervisor else {'state':'disabled'}
        result['core']=probe('http://supervisor/core/api/',token) if token and self.supervisor else {'state':'disabled'}
        return result

def supervisor_get(path,limit=262144):
    token=os.getenv('SUPERVISOR_TOKEN')
    if not token: raise RuntimeError('No Supervisor token')
    # Only callers below supply fixed internal GET paths; never follow redirects.
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({}))
    req=urllib.request.Request('http://supervisor'+path,headers={'Authorization':'Bearer '+token})
    with opener.open(req,timeout=4) as response:
        payload=response.read(limit+1)
        if len(payload)>limit: raise ValueError('Response too large')
        return payload

def supervisor_json(path):
    body=json.loads(supervisor_get(path))
    if body.get('result')!='ok': raise RuntimeError('Supervisor response error')
    return body['data']

def stats_delta(data,previous):
    cpu=data.get('cpu_percent')
    if cpu is None and previous:
        try:
            a=data['cpu_usage']-previous['cpu_usage']; b=data['cpu_system_usage']-previous['cpu_system_usage']
            if a>=0 and b>0: cpu=round(a/b*max(1,data.get('online_cpus') or 1)*100,2)
        except (KeyError,TypeError): pass
    return {'cpu_pct':cpu,'memory_mib':round(data['memory_usage']/1048576,2) if isinstance(data.get('memory_usage'),(int,float)) else None,'memory_pct':data.get('memory_percent')}

class Resources:
    def __init__(self):
        self.previous={}; self.tunnels=[]
    def collect(self,stop):
        listing=supervisor_json('/addons').get('addons',[])
        entries=[('core','Home Assistant Core','/core/stats?one_shot')]
        self.tunnels=[]
        for app in listing:
            slug=app.get('slug',''); name=str(app.get('name',''))[:100]
            if not re.fullmatch(r'[a-zA-Z0-9_-]{1,128}',slug): continue
            if re.search(r'cloudflare|cloudflared',slug+' '+name,re.I): self.tunnels.append(slug)
            if app.get('state')=='started': entries.append((slug,name,'/addons/'+slug+'/stats?one_shot'))
        result=[]; start=time.monotonic()
        for slug,name,path in entries[:40]:
            if stop.is_set() or time.monotonic()-start>35: break
            try:
                raw=supervisor_json(path)
                result.append({'slug':slug,'name':name,**stats_delta(raw,self.previous.get(slug))})
                self.previous[slug]=raw
            except Exception:
                result.append({'slug':slug,'name':name,'unavailable':True})
        return {'ts':int(time.time()),'items':result,'limited':len(result)<len(entries)}

def main():
    parser=argparse.ArgumentParser(description='Externe HA-monitor; draai op een andere continu ingeschakelde computer.')
    parser.add_argument('--public',required=True); parser.add_argument('--local',default='')
    parser.add_argument('--interval',type=int,default=30); parser.add_argument('--output',default='ha-external.jsonl')
    args=parser.parse_args()
    logger=logging.getLogger('external'); logger.setLevel(logging.INFO)
    h=RotatingFileHandler(args.output,maxBytes=5*1024*1024,backupCount=6,encoding='utf-8'); logger.addHandler(h)
    while True:
        logger.info(json.dumps({'ts':int(time.time()),'public':probe(args.public),'local':probe(args.local)},separators=(',',':')))
        time.sleep(max(15,args.interval))
if __name__=='__main__': main()
