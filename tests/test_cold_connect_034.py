"""Cold direct one-click startup: mocked Windows/core only, no network changes."""
import copy,json,tempfile,pathlib,unittest,sys,threading
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import app,routing as r,tun_windows as tw
import test_tun_020 as legacy
import test_hybrid_tun_022 as hybrid
from test_one_click_qa_028 import make,connect,continuation,observation,soft,wait
class ColdDirectTests(unittest.TestCase):
    def cold(self,d,healthy=True,unselected=False):
        s,c=make(d,healthy=healthy);c.running=False;c.bridge.running=False;c.config=None;s.active=None
        _,safe,plain,_=legacy.prepared()
        for g in r.META:s.st['groups'][g].update(mode='direct' if g=='ru' else 'vpn',selected='' if unselected else 'DIRECT' if g=='ru' else safe['id'],pin='')
        return s,c,safe,plain
    def test_ready_exact_two_snapshots_no_isolated_and_actual_readback(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,safe,plain=self.cold(d);before=legacy.baseline();saved=copy.deepcopy(s.st['groups']);order=[]
            original=c.start_tun.side_effect
            def start(cfg):
                order.append('system_start');self.assertIsNone(s.active);self.assertFalse(c.running);original(cfg)
            c.start_tun.side_effect=start
            try:
                with patch.object(tw,'read_snapshot',side_effect=lambda *a:(order.append('snapshot'),before)[1]),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertTrue(s.tun['active'],s.result);self.assertEqual(order,['snapshot','snapshot','system_start']);c.start.assert_not_called();c.stop.assert_not_called();c.validate.assert_called_once();c.start_tun.assert_called_once();self.assertEqual(s.st['groups'],saved);self.assertEqual(s._tun_original['groups'],saved)
                    timing=next(e for e in s.store.diagnostic_rows() if e['action']=='tun_connect_timing');self.assertTrue(timing['cold_direct']);self.assertEqual(timing['snapshot_count'],2);self.assertNotIn('isolated_ms',timing);self.assertNotIn('isolated_stop_ms',timing)
            finally:
                with patch.object(tw,'wait_observation',return_value=True):s.close()
    def test_warning_scope_stale_saved_config_never_starts(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,*_=self.cold(d,healthy=False,unselected=True);before=soft()
            try:
                with patch.object(tw,'read_snapshot',return_value=before) as read,patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertEqual(s.tun['connect_phase'],'warning');self.assertTrue(s.tun['connect_cold_review']);self.assertFalse(c.running);self.assertIsNone(s.active);self.assertEqual(read.call_count,1);c.start.assert_not_called();c.stop.assert_not_called();c.probe_detail.assert_not_called()
                    s.st['groups']['discord']['mode']='block';continuation(s,s.tun['connect_attempt'],conflicts=True,routes=True)
                    self.assertNotEqual(s.tun['connect_phase'],'active');self.assertFalse(s.tun['connect_cold_review']);c.start_tun.assert_not_called();self.assertIsNone(s.active)
            finally:s.close()
    def test_warning_review_fresh_two_reads_no_start_until_consent(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,safe,_=self.cold(d,healthy=False,unselected=True);before=soft()
            try:
                c.probe_detail.return_value={'status':'ok','delay':3,'reason':'expected_http_status','http_code':200}
                with patch.object(tw,'read_snapshot',return_value=before) as read,patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                    connect(s);self.assertEqual(read.call_count,1);c.start_tun.assert_not_called()
                    continuation(s,s.tun['connect_attempt'],conflicts=True,routes=True);self.assertTrue(s.tun['active'],s.result);self.assertEqual(read.call_count,3);c.start.assert_not_called();c.stop.assert_not_called();c.start_tun.assert_called_once();self.assertFalse(s.tun['connect_cold_review']);self.assertEqual(s.routes()['default'],safe['id'])
                    if s._connect_probe_thread:wait(lambda:not s._connect_probe_thread.is_alive())
            finally:
                with patch.object(tw,'wait_observation',return_value=True):s.close()
    def test_fresh_change_and_actual_start_failure_do_not_restore_fiction(self):
        for failure in ('network','selector','start'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as d:
                s,c,*_=self.cold(d);before=legacy.baseline();fresh=copy.deepcopy(before)
                if failure=='network':fresh['proxy']=True
                if failure=='selector':
                    prior=c.start_tun.side_effect
                    def bad(cfg):prior(cfg);s.routes.return_value={g:'REJECT' for g in r.META}
                    c.start_tun.side_effect=bad
                elif failure=='start':c.start_tun.side_effect=RuntimeError('synthetic')
                try:
                    with patch.object(tw,'read_snapshot',side_effect=[before,fresh]),patch.object(tw,'wait_observation',side_effect=observation(s,c,before)):
                        connect(s);self.assertFalse(s.tun['active']);c.start.assert_not_called();self.assertIsNone(s.active)
                        if failure=='network':c.start_tun.assert_not_called();c.stop.assert_not_called();self.assertFalse(s._tun_marker.exists())
                        else:c.start_tun.assert_called_once();self.assertFalse(s.tun['start_error']['isolated_restored']);self.assertEqual(s.tun['cleanup'],'verified');self.assertFalse(s._tun_marker.exists())
                finally:s.close()
    def test_cold_hybrid_pins_once_and_bridge_required(self):
        with tempfile.TemporaryDirectory() as d:
            s,c,*_=self.cold(d);before=hybrid.baseline();node=hybrid.xnode();s.st['subs']=[{'nodes':[node]}]
            for g in r.META:
                if g!='ru':s.st['groups'][g]['selected']=node['id']
            c.bridge.installed=True;c.bridge.executable.return_value=pathlib.Path(d)/'fixture-xray.exe'
            original=c.start_tun.side_effect;stop=c.stop.side_effect
            def start(cfg):original(cfg);c.bridge.running=True
            def stop_both():result=stop();c.bridge.running=False;return result
            c.start_tun.side_effect=start;c.stop.side_effect=stop_both;c.probe_detail.return_value={'status':'ok','delay':3,'reason':'expected_http_status','http_code':200}
            try:
                with patch.object(tw,'read_snapshot',return_value=before) as read,patch.object(tw,'wait_observation',side_effect=observation(s,c,before)),patch.object(app.hybrid_tun,'resolve_nodes_report',return_value=({node['id']:'8.8.8.8'},{})) as resolve:
                    connect(s,hybrid=True);self.assertTrue(s.tun['active'],s.result);self.assertEqual(read.call_count,2);self.assertEqual(resolve.call_count,1);c.start.assert_not_called();c.stop.assert_not_called();self.assertEqual(c.start_tun.call_args.args[0]['_hybrid']['ips'],{node['id']:'8.8.8.8'})
                    if s._connect_probe_thread:wait(lambda:not s._connect_probe_thread.is_alive())
            finally:
                with patch.object(tw,'wait_observation',return_value=True):s.close()
if __name__=='__main__':unittest.main()
