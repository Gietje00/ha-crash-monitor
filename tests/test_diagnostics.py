import json
from contextlib import closing
import gzip
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ha_crash_monitor'))
import diagnostics as d
import monitor as m

class DiagnosticsTests(unittest.TestCase):
    def test_archive_migration(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'monitor.sqlite3'
            import sqlite3
            with closing(sqlite3.connect(path)) as c, c:
                c.execute('CREATE TABLE samples(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,payload TEXT NOT NULL)')
                c.execute('INSERT INTO samples(ts,payload) VALUES (?,?)',(3601,json.dumps({'ts':3601,'ram_pct':10})))
            s=m.Store(path); s.sample({'ts':3610,'ram_pct':90}); s.event(3610,'oom','test','fingerprint')
            s.prune(100000,1)
            self.assertIsNone(s.latest())
            self.assertEqual(s.aggregates(0,10000)[0]['ram_pct']['avg'],50)
            self.assertEqual(len(json.loads(gzip.decompress(s.archived(3600)))),2)
            self.assertEqual(len(s.events()),1)
            s.prune(100000,1)
            self.assertEqual(s.aggregates(0,10000)[0]['count'],2)
    def test_hardware(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); (p/'pressure').mkdir()
            (p/'pressure'/'memory').write_text('some avg10=1.5 avg60=0 avg300=0 total=1')
            (p/'stat').write_text('cpu 10 0 0 90 0 0 0 0')
            (p/'vmstat').write_text('pswpin 1\npswpout 2')
            (p/'diskstats').write_text('8 0 sda 1 0 10 2 1 0 20 3 0 5 6')
            h=d.Hardware(p,p); self.assertIsNone(h.collect(1)['iowait_pct'])
            (p/'stat').write_text('cpu 20 0 0 170 10 0 0 0')
            (p/'vmstat').write_text('pswpin 11\npswpout 2')
            (p/'diskstats').write_text('8 0 sda 3 0 30 12 1 0 20 3 0 15 16')
            r=h.collect(11); self.assertEqual(r['iowait_pct'],10); self.assertEqual(r['disk_read_await_ms'],5); self.assertEqual(r['memory_psi_avg10'],1.5)
    def test_cloudflare_http_error(self):
        import io
        import urllib.error
        from email.message import Message
        headers=Message(); headers['CF-Ray']='abc123-AMS'; headers['Server']='cloudflare'
        error=urllib.error.HTTPError('https://example.com',530,'error',headers,io.BytesIO(b'<h1>Error 1033</h1>'))
        with patch('urllib.request.OpenerDirector.open',side_effect=error):
            result=d.probe('https://example.com')
        self.assertEqual(result['cloudflare_code'],1033); self.assertEqual(result['ray_id'],'abc123-AMS')
        self.assertEqual(result['state'],'failure')
    def test_probe_invalid_and_disabled(self):
        self.assertEqual(d.probe('')['state'],'disabled')
        self.assertEqual(d.probe('https://secret:pass@example.com')['state'],'invalid_url')
        self.assertEqual(d.probe('https://example.com/?token=secret')['state'],'invalid_url')
    def test_tunnel_filter(self):
        self.assertIsNone(d.tunnel_category('unrelated error'))
        self.assertEqual(d.tunnel_category('cloudflared origin failed password=secret'),'Cloudflared: origin-verbindingsfout')
    def test_storage_reserve(self):
        with tempfile.TemporaryDirectory() as t:
            s=m.Store(Path(t)/'test.sqlite',reserve_mib=10**9)
            self.assertFalse(s.writable())
            self.assertGreater(s.storage()['physical_bytes'],0)

    def test_stats_delta(self):
        r=d.stats_delta({'cpu_usage':300,'cpu_system_usage':2000,'online_cpus':2,'memory_usage':1048576},{'cpu_usage':200,'cpu_system_usage':1000})
        self.assertEqual(r['cpu_pct'],20)
        self.assertEqual(r['memory_mib'],1)
    def test_supervisor_resource_bounds(self):
        import threading
        data={'addons':[{'slug':'bad/slug','name':'bad','state':'started'},{'slug':'abc_cloudflared','name':'Cloudflared','state':'started'}]}
        with patch.object(d,'supervisor_json',side_effect=[data,{'cpu_percent':12,'memory_usage':1048576},{'cpu_percent':5,'memory_usage':2097152}]) as api:
            r=d.Resources(); result=r.collect(threading.Event())
        self.assertEqual(r.tunnels,['abc_cloudflared'])
        self.assertEqual(len(result['items']),2)
        self.assertEqual(api.call_count,3)
