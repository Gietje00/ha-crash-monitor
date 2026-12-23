import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import threading
import urllib.request
import urllib.error

path=Path(__file__).resolve().parents[1]/'ha_crash_monitor'/'monitor.py'
spec=importlib.util.spec_from_file_location('monitor',path)
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)
        self.store=m.Store(self.path/'test.sqlite')
    def test_meminfo(self):
        (self.path/'meminfo').write_text('MemTotal: 4000 kB\nMemAvailable: 1000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n')
        s=m.meminfo(self.path); self.assertEqual(s['ram_pct'],75); self.assertIsNone(s['swap_pct'])
    def test_stat_parsing(self):
        v=['0']*22; v[0]='S'; v[11]='8'; v[12]='9'; v[19]='123'; v[21]='100'
        self.assertEqual(m.stat_fields('42 (name ) test) '+' '.join(v)),('name ) test',17,123,100*m.PAGE))
    def test_event_snapshot_survives_prune(self):
        for ts in (100,110,120): self.store.sample({'ts':ts,'ram_pct':95})
        self.assertTrue(self.store.event(120,'oom','test','same'))
        self.assertFalse(self.store.event(120,'oom','test','same'))
        self.store.prune(900000,1)
        e=self.store.events()[0]; report=json.loads(self.store.report(e['id']))
        self.assertEqual(report['sample_count'],3); self.assertIsNone(self.store.latest())
    def test_graph_keeps_max(self):
        for ts,ram in [(100,20),(101,95),(110,50)]: self.store.sample({'ts':ts,'ram_pct':ram})
        self.assertEqual(self.store.graph(90,120)[0]['ram_pct'],95)
    def test_sampler_live(self):
        sampler=m.Sampler(self.path); s=sampler.collect(); time.sleep(.05); s2=sampler.collect()
        self.assertGreater(s['ram_total'],0); self.assertGreater(s['process_count'],0); self.assertIsNotNone(s2['cpu_pct'])
        self.assertNotIn('cmdline',json.dumps(s))
    def test_threshold_hysteresis(self):
        monitor=m.Monitor(self.path,{})
        for ts,val in [(1,91),(2,95),(3,70),(4,95)]: monitor.threshold({'ts':ts},'ram_warning',val,90,'test')
        self.assertEqual(len(monitor.store.events()),2)
    def test_startup_boot_gap(self):
        monitor=m.Monitor(self.path,{})
        monitor.store.sample({'ts':100,'boot_id':'older'})
        with patch.object(m,'read',return_value='newer'): monitor.startup()
        event=monitor.store.events()[0]; self.assertEqual(event['kind'],'host_reboot')
        self.assertEqual(json.loads(monitor.store.report(event['id']))['window_end'],100)
    def test_http_and_ingress(self):
        server=m.Server(('127.0.0.1',0),m.Handler); server.monitor=m.Monitor(self.path,{})
        worker=threading.Thread(target=server.serve_forever,daemon=True); worker.start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        url=f'http://127.0.0.1:{server.server_port}/'
        with self.assertRaises(urllib.error.HTTPError) as err: urllib.request.urlopen(url+'api/status')
        self.assertEqual(err.exception.code,403)
        with self.assertRaises(urllib.error.HTTPError) as err: urllib.request.urlopen(url+'api/smart-history')
        self.assertEqual(err.exception.code,403)
        with patch.object(m,'INGRESS','127.0.0.1'):
            with urllib.request.urlopen(url+'api/status') as r: self.assertTrue(json.load(r)['stale'])
            with urllib.request.urlopen(url+'api/smart-history?hours=168') as r:
                data = json.load(r)
                self.assertEqual(data['hours'],168)
                self.assertEqual(data['drives'],[])
            with self.assertRaises(urllib.error.HTTPError) as err: urllib.request.urlopen(url+'api/smart-history?hours=169')
            self.assertEqual(err.exception.code,400)
            with urllib.request.urlopen(url) as r: self.assertIn(b'HA Crash Monitor',r.read())
            with urllib.request.urlopen(url+'api/export.csv') as r: self.assertIn(b'ram_pct',r.read())
            with self.assertRaises(urllib.error.HTTPError) as err: urllib.request.urlopen(url+'api/history?hours=oops')
            self.assertEqual(err.exception.code,400)

if __name__=='__main__': unittest.main()
