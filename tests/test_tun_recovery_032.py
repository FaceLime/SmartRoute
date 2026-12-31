"""Synthetic local VM topology changes and stale marker recovery."""
import copy,json,tempfile,pathlib,unittest,sys
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import tun_windows as tw
from test_virtual_networks_031 import wsl,INDEX,ALIAS,GUID
import test_hybrid_tun_022 as hybrid
import test_tun_020 as legacy
class RecoveryTests(unittest.TestCase):
    def test_explicit_runtime_local_dns_review_only(self):
        before=hybrid.baseline();current=legacy.captured(wsl(before,dns=['172.23.192.2']))
        binding=tw.physical_binding(before)
        strict=tw.observation_report(current,before,legacy.DEVICE,binding);self.assertFalse(strict['ok']);self.assertEqual(strict['reason'],'new_virtual_adapter')
        reviewed=tw.observation_report(current,before,legacy.DEVICE,binding,allow_local_adapter_changes=True)
        self.assertTrue(reviewed['ok']);self.assertFalse(reviewed['soft_conflicts_unchanged']);self.assertEqual(reviewed['local_adapter_warning_count'],1)
        for mutate in (lambda s:s['dns'][-2].update(ServerAddresses=['8.8.8.8']),lambda s:s['routes'].append({'InterfaceIndex':INDEX,'DestinationPrefix':'0.0.0.0/1','NextHop':'0.0.0.0','RouteMetric':1}),lambda s:s.update(proxy=True),lambda s:s['interfaces'].pop(2)):
            bad=copy.deepcopy(current);mutate(bad);self.assertFalse(tw.observation_report(bad,before,legacy.DEVICE,binding,allow_local_adapter_changes=True)['ok'])
    def test_cleanup_independent_verified_local_topology_only(self):
        before=hybrid.baseline();after=wsl(before,dns=['172.23.192.2'])
        self.assertTrue(tw.observed_restored(after,before,legacy.DEVICE));self.assertTrue(tw.observed_restored(before,after,legacy.DEVICE))
        for mutate in (lambda s:s['dns'][-1].update(ServerAddresses=['8.8.8.8']),lambda s:s['routes'].append({'InterfaceIndex':INDEX,'DestinationPrefix':'0.0.0.0/0','NextHop':'172.23.192.2','RouteMetric':1}),lambda s:s['dns'][0].update(ServerAddresses=['10.10.10.10']),lambda s:s['interfaces'].pop(2),lambda s:s.update(proxy=True)):
            bad=copy.deepcopy(after);mutate(bad);self.assertFalse(tw.observed_restored(bad,before,legacy.DEVICE))
    def test_capture_dns_and_subnet_never_projected(self):
        before=hybrid.baseline();after=wsl(before,dns=['172.23.192.2'])
        after['addresses'].append({'InterfaceIndex':INDEX,'IPAddress':'fdfe:dcba:9876::1','PrefixLength':126,'AddressState':'Preferred'})
        after['routes'].append({'InterfaceIndex':INDEX,'DestinationPrefix':'fdfe:dcba:9876::/126','NextHop':'::','RouteMetric':256})
        after['dns'].append({'InterfaceIndex':INDEX,'AddressFamily':23,'ServerAddresses':['fdfe:dcba:9876::2']})
        self.assertTrue(tw.conflict_details(after)[2]);self.assertFalse(tw.observed_restored(after,before,legacy.DEVICE));self.assertFalse(tw.reboot_recovery_safe(after))
        self.assertFalse(tw.observation_report(legacy.captured(after),before,legacy.DEVICE,allow_local_adapter_changes=True)['ok'])
        current=wsl(before,dns=['172.23.192.2']);reviewed=tw.observation_report(legacy.captured(current),current,legacy.DEVICE)
        self.assertTrue(reviewed['ok']);self.assertEqual(reviewed['local_adapter_warning_count'],1);self.assertFalse(reviewed['local_adapter_changes_reviewed'])
    def test_reboot_soft_warning_marker_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            s,c=legacy.LifecycleTests().make_service(d)
            try:
                fresh=wsl(dns=['172.23.192.2']);fresh['boot']+=1
                fresh.update(vpn=True,processes=[{'name':'xray-fixture','pid':77,'started':'','can_close':False}]);self.assertTrue(tw.reboot_recovery_safe(fresh));checks,_,hard,soft,*_=tw.conflict_details(fresh);self.assertFalse(hard);self.assertEqual(len(soft),2);self.assertFalse(soft[-1]['can_close'])
                s.tun['cleanup']='uncertain';s._tun_marker.write_text(json.dumps({'boot':fresh['boot']-1}))
                with patch('tun_windows.read_snapshot',return_value=fresh):s._tun_preflight()
                self.assertFalse(s._tun_marker.exists());self.assertEqual(s.tun['cleanup'],'not_run');self.assertEqual(s.tun['status'],'warning')
                for bad in (dict(fresh,proxy=True),dict(fresh,admin=False),legacy.captured(fresh)):
                    self.assertFalse(tw.reboot_recovery_safe(bad))
                s._tun_marker.write_text(json.dumps({'boot':fresh['boot']}));s.tun['cleanup']='uncertain'
                with patch('tun_windows.read_snapshot',return_value=fresh):s._tun_preflight()
                self.assertTrue(s._tun_marker.exists());self.assertEqual(s.tun['status'],'blocked')
            finally:s.close();s.store.db.close()
    def test_elevation_preserves_marker_only_if_own_cores_stopped(self):
        import desktop
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as d:
            with desktop.LocalRuntime(pathlib.Path(d),dev=True) as runtime:
                s=runtime.service;s.tun['cleanup']='uncertain';s._tun_marker.write_text(json.dumps({'boot':100}));self.assertTrue(s._elevation_recovery_allowed());self.assertTrue(s.state()['elevation']['recovery_allowed'])
                s._tun_before=hybrid.baseline();self.assertFalse(s._elevation_recovery_allowed());s._tun_before=None
                ticket=Mock()
                with patch('desktop.ParentHandoff',return_value=ticket):runtime.request_elevation()
                self.assertTrue(s.shutdown.is_set());self.assertTrue(runtime.elevation_recovery);self.assertTrue(s._tun_marker.exists());self.assertEqual(s.tun['cleanup'],'uncertain');ticket.finish.assert_not_called()
    def test_monitor_warning_does_not_stop_and_default_stops_cleanly(self):
        for allow in (True,False):
            with tempfile.TemporaryDirectory() as d:
                s,c=legacy.LifecycleTests().make_service(d)
                try:
                    before=hybrid.baseline();after=wsl(before,dns=['172.23.192.2']);current=legacy.captured(after)
                    s._tun_before=before;s._tun_device=legacy.DEVICE;s.tun.update(active=True,status='active',local_adapter_changes_allowed=allow)
                    s._tun_last_observation=0;s._tun_marker.write_text(json.dumps({'boot':before['boot']}))
                    with patch('tun_windows.read_snapshot',side_effect=[current,after]):
                        self.assertEqual(s._observe_tun_once(),allow)
                    if allow:self.assertTrue(s.tun['local_adapter_warning']);self.assertTrue(s.tun['active']);c.stop.assert_not_called()
                    else:self.assertEqual(s.tun['cleanup'],'verified');self.assertFalse(s._tun_marker.exists())
                finally:
                    with patch('tun_windows.wait_observation',return_value=True):s.close()
                    s.store.db.close()
if __name__=='__main__':unittest.main()
