from contextlib import closing
from http.server import HTTPServer
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"ha_crash_monitor"))
import witness
import watch


class OutsideTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now=int(time.time())
        self.db=Path(tmp.name)/"local.sqlite3"
        self.key=bytes(range(32))
        self.rec=witness.Recorder(self.db,self.key)
        self.pair="192.168.10.10:"+self.key.hex()
        self.client=witness.Client(self.pair)
        self.payload=[self.now,self.now,1,self.now,0,0,0,0,1000,20]

    def serve(self):
        server=HTTPServer(("127.0.0.1",0),witness.Handler)
        server.host_ip="127.0.0.1"
        server.recorder=self.rec
        thread=threading.Thread(target=server.serve_forever,args=(.01,),daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        p=patch.object(witness,"PORT",server.server_port)
        p.start()
        self.addCleanup(p.stop)
        self.client.addr="127.0.0.1"
        return server

    def test_disconnect_resume_reboot_and_old_data(self):
        self.serve()
        before=[1,1,200,200,200]
        self.rec.record(self.now-700000,before)
        self.rec.record(self.now-500,before)
        self.client.sync(self.payload)
        self.assertEqual(len(self.client.history(self.now)),1)
        self.assertEqual(self.client.status()["state"],"stale")
        # No client running while the host is down.
        for t in range(90,20,-5):
            self.rec.record(self.now-t,[1,-1,-1,-1,-1])
        self.rec.record(self.now,before)
        restarted=witness.Client(self.pair)
        restarted.addr=self.client.addr
        self.assertFalse(restarted.sync(self.payload))
        self.assertEqual(restarted.status()["state"],"linked")
        rows=restarted.history(self.now)
        self.assertEqual(len(rows),16)
        self.assertIn("Router reageert",witness.describe(rows[1]))
        self.assertEqual(rows[-1][7:],self.payload)
        restarted.sync(self.payload)
        self.assertEqual(rows,restarted.history(self.now))
        self.assertNotIn(self.key.hex(),str(restarted.status()))
        self.assertNotIn("127.0.0.1",str(restarted.status()))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM checks").fetchone()[0],16)

    def test_invalid_key_or_client_denied(self):
        server=self.serve()
        self.client.key=bytes(range(1,33))
        with self.assertRaises(PermissionError):
            self.client.sync(self.payload)
        self.client.key=self.key
        server.host_ip="192.168.1.21"
        with self.assertRaises(PermissionError):
            self.client.sync(self.payload)
        self.assertIsNone(self.rec.pulse[0])

    def test_bound_and_ordered_backfill(self):
        self.serve()
        with patch.object(witness,"LIMIT",3):
            for i in range(7):
                self.rec.record(self.now-70+i*5,[1,1,200,200,None])
            self.assertTrue(self.client.sync(self.payload))
            self.assertTrue(self.client.sync(self.payload))
            self.assertFalse(self.client.sync(self.payload))
            self.assertEqual(self.client.status()["count"],7)
            self.assertFalse(self.client.status()["syncing"])

    def test_numeric_only_replay_and_clock_limits(self):
        def exchange(payload,ts):
            msg=json.dumps(dict(v=payload,ts=ts,since=0,nonce="f"*32)).encode()
            self.rec.exchange(msg,witness.signed(self.key,b"post:",msg))
        with self.assertRaises(ValueError):
            exchange(["secret"]*10,self.now)
        with self.assertRaises(ValueError):
            exchange(self.payload,self.now-300)
        exchange(self.payload,self.now)
        with self.assertRaises(ValueError):
            exchange(self.payload,self.now)
        self.assertEqual(self.rec.pulse[1:],self.payload)

    def test_addresses_and_opt_in(self):
        self.assertEqual(witness.Client("").state,"disabled")
        for value in ["127.0.0.1","224.1.1.1","169.254.169.254","8.8.8.8","10.0.0.1:8080","hostname","-f"]:
            self.assertEqual(witness.Client(value+":"+self.key.hex()).state,"invalid")
        for value in ["10.1.2.3","172.16.0.1","192.168.1.23"]:
            self.assertEqual(witness.private_ip(value),value)
        for value in ["http://example.test","https://u:p@example.test/","https://example.test/?secret=foo","https://example.test/private"]:
            with self.assertRaises(ValueError):
                witness.public_url(value)

    def test_checks_only_known_targets(self):
        with patch.object(witness,"ping",return_value=1) as ping,patch.object(witness,"http",return_value=200) as http:
            checks=witness.Checks("192.168.1.2","192.168.1.1","https://example.test/")
            self.assertEqual(checks.measure(),[1,1,200,200,200])
            self.assertEqual({call.args[0] for call in http.call_args_list},
                             {"http://192.168.1.2:4357/ping","http://192.168.1.2:8123/","https://example.test/"})
            self.assertEqual(ping.call_count,2)

    def test_independent_status_and_unknown(self):
        def classify(values):
            return witness.describe([self.now]+values+[None]*10)
        self.assertIn("beide lokale",classify([1,1,-1,-1,502]))
        self.assertIn("Routerping",classify([-1,-1,-1,-1,-1]))
        self.assertIn("publieke",classify([1,1,200,200,530]))
        self.assertIn("Observer",classify([1,1,200,-2,502]))
        self.assertIsNone(classify([None,None,None,None,None]))
        self.assertIsNone(classify([1,1,200,200,None]))
        self.assertIn("ontbreekt",witness.describe([self.now,1,1,200,200,200,self.now-20,*self.payload]))
        self.assertIn("opslag",witness.describe([self.now,1,1,200,200,200,self.now,1,1,0]+[None]*7))

    def test_packet_carries_storage_loss_and_no_raw_process_data(self):
        w=watch.Watch(10)
        w.start_write(dict(ts=self.now,process_age_s=0,blocked_processes=[{"name":"Private"}]))
        w.failed()
        values=witness.packet(w.snapshot(),[{"blocked_tasks":5,"disks":[{"stalled_s":20}],"flags":["live_kernel"]}])
        self.assertEqual(values[:7],[self.now,None,0,None,5,20,1])
        self.assertNotIn("Private",str(values))
