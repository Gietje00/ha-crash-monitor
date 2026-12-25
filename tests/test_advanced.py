import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ha_crash_monitor'))
import advanced as a
import monitor as m

class AdvancedTests(unittest.TestCase):
    def test_kernel_patterns(self):
        for msg,kind in [
            ('usb 2-1: USB disconnect, device number 2','usb_disconnect'),
            ('usb 2-1: reset SuperSpeed USB device','usb_reset'),
            ('usb 2-1: device descriptor read/64, error -110','usb_timeout'),
            ('uas_eh_abort_handler 0 uas-tag 1','uas_error'),
            ('EXT4-fs (sdb1): error count','filesystem_error'),
            ('Buffer I/O error on dev sdb1','disk_error'),
            ('Out of memory: Killed process 57023 (ffmpeg)','oom'),
            ('watchdog: BUG: soft lockup','kernel_warning')]:
            self.assertEqual(a.classify(msg),kind)
        self.assertIsNone(a.classify('Deactivated successfully'))
    def test_growth_pid_reuse(self):
        g=a.Growth(); p={'pid':1,'start_ticks':20,'rss_mib':100}
        g.collect([p],0)
        q={**p,'rss_mib':300}; g.collect([q],60)
        self.assertEqual(q['growth_window_mib'],200)
        r={'pid':1,'start_ticks':21,'rss_mib':400}; g.collect([r],70)
        self.assertEqual(r['growth_window_mib'],0)
    def test_inventory_changes(self):
        old={'state':'ok','devices':[{'device':'sdb','port':'2-1','speed_mbps':'5000'}]}
        new={'state':'ok','devices':[{'device':'sdc','port':'2-1','speed_mbps':'480'}]}
        self.assertEqual(a.storage_changes(old,new)[0][0],'usb_speed_drop')
        self.assertEqual(a.storage_changes(old,{'state':'ok','devices':[]})[0][0],'disk_missing')
        self.assertEqual(a.storage_changes(old,{'state':'unavailable'}),[])
    def test_smart_unavailable(self):
        with tempfile.TemporaryDirectory() as t:
            s=a.Storage(sys=t,dev=t,proc=t,smart_device='/dev/sdb')
            self.assertEqual(s.smart_once(0)['state'],'unavailable')
        self.assertEqual(a.Storage(smart_device='../bad').smart_once(0)['state'],'invalid_device')
    def test_guard_default_and_confirm(self):
        s={'host_pid_visible':True,'process_age_s':0,'ram_pct':95,'memory_psi_avg10':10,'ffmpeg':[{'pid':5,'start_ticks':2,'rss_mib':1500}]}
        self.assertIsNone(a.Guard({}).candidate(s,0))
        g=a.Guard({'protect_ffmpeg':True})
        self.assertIsNone(g.candidate(s,0))
        self.assertEqual(g.candidate(s,5)['pid'],5)
        self.assertIsNone(g.candidate({**s,'host_pid_visible':False},10))
    def test_guard_identity(self):
        g=a.Guard({'protect_ffmpeg':True})
        with patch.object(a.os,'pidfd_open',return_value=9),patch.object(a.os,'close'),patch.object(a.signal,'pidfd_send_signal') as kill:
            self.assertFalse(g.terminate({'pid':3,'start_ticks':1},0,lambda _:('python',0,1,2**31)))
            kill.assert_not_called()
    def test_external_queue(self):
        e=a.External({'external_event_url':'https://example.test'})
        e.enqueue(1,'oom','a');e.enqueue(1,'oom','a')
        self.assertEqual(len(e.queue),1)
        with patch.object(a,'send',return_value='ok') as send:
            e.tick({}, {}, 31)
            self.assertEqual(len(e.queue),0)
            self.assertEqual(send.call_args.args[1]['kind'],'oom')
    def test_no_insecure_external(self):
        self.assertEqual(a.send('http://example.test'),'invalid_url')
    def test_existing_database(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); old=m.Store(p/'monitor.sqlite3')
            old.sample({'ts':10,'ram_pct':50})
            new=m.Monitor(p,{})
            self.assertEqual(new.store.latest()['ram_pct'],50)
            self.assertEqual(new.guard.status,'disabled')

    def test_storage_event_counts(self):
        with tempfile.TemporaryDirectory() as t:
            store=m.Store(Path(t)/'monitor.sqlite3')
            store.event(100,'usb_reset','reset','a')
            store.event(101,'oom','oom','b')
            store.event(102,'usb_reset','reset','c')
            result=store.storage_events()
            self.assertEqual(result['counts'],{'usb_reset':2})
            self.assertEqual(len(result['events']),2)

    def test_external_disabled_after_first_real_sample(self):
        external = a.External({})
        import time
        external.tick({'ts': int(time.time())}, {}, 300)
        self.assertEqual(external.status['heartbeat'], 'disabled')
        self.assertEqual(external.status['events'], 'disabled')
        self.assertEqual(external.status['queued'], 0)

    def test_external_enabled_after_first_real_sample(self):
        import time
        cfg = {'heartbeat_url':'https://example.test/beat','external_event_url':'https://example.test/events'}
        external = a.External(cfg)
        current = int(time.time())
        sample = {'ts':current,'ram_pct':55.7}
        net = {'core': {'state':'reachable'}}
        external.enqueue(current,'smart_failure','sample')
        with patch.object(a,'send',return_value='ok') as send:
            external.tick(sample,net,0)
            self.assertEqual(external.status["heartbeat"],"pending")
            # Failed or unconfirmed storage must not suppress the separate event channel.
            self.assertEqual(send.call_count,1)
            self.assertEqual(send.call_args.args[1]["kind"],"smart_failure")
            send.reset_mock()
            external.enqueue(current,'smart_failure','sample-2')
            proof = dict(write_state="ok",committed_sample_ts=current,committed_at=current,commit_age_s=0)
            external.tick(sample,net,30,proof)
            self.assertEqual(send.call_count,2)
            self.assertEqual(send.call_args_list[0].args[0],cfg['heartbeat_url'])
            self.assertEqual(send.call_args_list[1].args[0],cfg['external_event_url'])
            self.assertEqual(send.call_args_list[1].args[1]['kind'],'smart_failure')
            self.assertEqual(external.status['queued'],0)
            external.tick(sample,net,35,proof)
            self.assertEqual(send.call_count,2)
            external.tick(sample,net,60,dict(proof,committed_sample_ts=current-100))
            self.assertEqual(external.status['heartbeat'],'stale_sample')
            self.assertEqual(send.call_count,2)
            external.tick(sample,net,90,proof)
            self.assertEqual(send.call_count,3)
