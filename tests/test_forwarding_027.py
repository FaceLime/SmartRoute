"""Independent synthetic Windows TUN forwarding/ownership regressions.

No subprocess, physical network, DNS request or real TUN activation is used.
All adapter/process identities and addresses below are fabricated fixtures.
"""
import copy,json,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import tun_windows as tw
import test_tun_020 as legacy
from routing import META

DEVICE='SmartRoute-deadbeef'
PHYSICAL='fixture-physical'
VIRTUAL='fixture-existing-virtual'
GUID='12345678-0000-4000-8000-000000000001'
OWN_GUID='12345678-0000-4000-8000-000000000009'
def adapter(i,name,hardware,guid,status='Up'):
    return {'Name':name,'Status':status,'HardwareInterface':hardware,'InterfaceIndex':i,'InterfaceGuid':guid,'InterfaceDescription':'Synthetic adapter'}
def iface(i,name,family,forwarding='Disabled',state='Connected'):
    return {'InterfaceIndex':i,'InterfaceAlias':name,'AddressFamily':family,'WeakHostSend':'Disabled','Forwarding':forwarding,'ConnectionState':state}
def route(i,prefix,hop,metric=0):
    return {'InterfaceIndex':i,'DestinationPrefix':prefix,'NextHop':hop,'RouteMetric':metric}
def dns(i,family,*servers):
    return {'InterfaceIndex':i,'AddressFamily':family,'ServerAddresses':list(servers)}
def baseline(*,virtual=False,v6=True):
    snap={'admin':True,'proxy':False,'vpn':False,'forwarding':False,'boot':123456,
          'adapters':[adapter(1,PHYSICAL,True,GUID)],'processes':[],
          'interfaces':[iface(1,PHYSICAL,'IPv4')]+([iface(1,PHYSICAL,'IPv6')] if v6 else []),
          'routes':[route(1,'0.0.0.0/0','192.0.2.1',10),route(1,'192.0.2.0/24','0.0.0.0',20)]+([route(1,'::/0','fe80::1',10)] if v6 else []),
          'dns':[dns(1,2,'192.0.2.53')],
          'addresses':[{'InterfaceIndex':1,'IPAddress':'192.0.2.10','PrefixLength':24,'AddressState':'Preferred'}]}
    if virtual:
        snap['adapters'].append(adapter(7,VIRTUAL,False,'12345678-0000-4000-8000-000000000007'))
        snap['interfaces'] += [iface(7,VIRTUAL,'IPv4'),iface(7,VIRTUAL,'IPv6')]
        snap['routes'].append(route(7,'192.168.56.0/24','0.0.0.0',20))
        snap['addresses'].append({'InterfaceIndex':7,'IPAddress':'192.168.56.1','PrefixLength':24,'AddressState':'Preferred'})
    return snap
def capture(before,device=DEVICE,*,ipv6=True,forwarding=True):
    snap=copy.deepcopy(before);snap['adapters'].append(adapter(9,device,False,OWN_GUID));snap['interfaces'].append(iface(9,device,'IPv4','Enabled' if forwarding else 'Disabled'))
    snap['routes'] += [route(9,'0.0.0.0/1','0.0.0.0'),route(9,'128.0.0.0/1','0.0.0.0')];snap['dns'].append(dns(9,2,'198.18.0.2'))
    if ipv6:
        snap['interfaces'].append(iface(9,device,'IPv6'));snap['routes'] += [route(9,'::/1','::'),route(9,'8000::/1','::')];snap['dns'].append(dns(9,23,'fdfe:dcba:9876::2'))
    snap['forwarding']=forwarding or before['forwarding']
    return snap
class OwnForwardingQA(unittest.TestCase):
    def test_exact_fresh_own_forwarding_is_not_external_conflict(self):
        for v6 in (True,False):
            before=baseline(v6=v6);snap=capture(before,ipv6=v6);binding=tw.physical_binding(before);self.assertIsNotNone(binding)
            for checked_binding in (None,binding):
                report=tw.observation_report(snap,before,DEVICE,checked_binding)
                self.assertTrue(report['ok'],report);self.assertTrue(report['own_identity_confirmed']);self.assertTrue(report['forwarding_evidence_valid']);self.assertTrue(report['own_forwarding']);self.assertFalse(report['outside_forwarding']);self.assertTrue(report['hard_conflicts_clear'])
                raw=json.dumps(report);self.assertNotIn(DEVICE,raw);self.assertNotIn(PHYSICAL,raw);self.assertNotIn(OWN_GUID,raw);self.assertNotIn('198.18.0.2',raw)
            self.assertTrue(tw.observed_active(snap,before,DEVICE));self.assertTrue(tw.observed_hybrid(snap,before,DEVICE,binding))
            # This exception is only for observation of the owned active adapter,
            # never preflight on an already forwarding machine.
            self.assertFalse(tw.conflict_details(snap)[0]['conflicts_clear'])
        # A proven IPv4-only uplink may still expose local IPv6 discovery
        # routes/addresses without an IPv6 IP-interface row in either snapshot.
        before=baseline(v6=False);before['routes'] += [route(1,'fe80::/64','::'),route(1,'ff00::/8','::')];before['addresses'].append({'InterfaceIndex':1,'IPAddress':'fe80::1','PrefixLength':64,'AddressState':'Preferred'});binding=tw.physical_binding(before);self.assertIsNotNone(binding)
        for own_v6 in (False,True):
            snap=capture(before,ipv6=own_v6);self.assertTrue(tw.observation_report(snap,before,DEVICE,binding)['ok']);bad=copy.deepcopy(snap);bad['routes'].append(route(1,'2001:4860::/32','fe80::2'));self.assertFalse(tw.observation_report(bad,before,DEVICE,binding)['ok'])
        # Unrelated dormant/no-IP evidence is not an invented missing family.
        before=baseline();before['adapters'].append(adapter(12,'dormant-fixture',False,'','Down'));snap=capture(before);snap['adapters'].append(adapter(13,'layer2-fixture',True,'12345678-0000-4000-8000-000000000013'));self.assertTrue(tw.observation_report(snap,before,DEVICE)['ok'])
    def test_external_physical_and_preexisting_virtual_forwarding_block(self):
        before=baseline(virtual=True);snap=capture(before)
        for index in (1,7):
            changed=copy.deepcopy(snap);next(r for r in changed['interfaces'] if r['InterfaceIndex']==index and r['AddressFamily']=='IPv4')['Forwarding']='Enabled'
            report=tw.observation_report(changed,before,DEVICE);self.assertFalse(report['ok'],report);self.assertTrue(report['own_forwarding']);self.assertTrue(report['outside_forwarding']);self.assertTrue(report['forwarding_evidence_valid']);self.assertFalse(report['hard_conflicts_clear']);self.assertGreaterEqual(report['hard_conflict_counts'].get('forwarding',0),1)
    def test_missing_unknown_duplicate_or_inconsistent_forwarding_evidence_denied(self):
        before=baseline();snap=capture(before)
        changes=[lambda s:s.pop('interfaces'),lambda s:s.update(interfaces=[]),lambda s:s.update(interfaces=[r for r in s['interfaces'] if not(r['InterfaceIndex']==9 and r['AddressFamily']=='IPv4')]),lambda s:s.update(interfaces=[r for r in s['interfaces'] if not(r['InterfaceIndex']==1 and r['AddressFamily']=='IPv4')]),lambda s:s.update(interfaces=[r for r in s['interfaces'] if not(r['InterfaceIndex']==1 and r['AddressFamily']=='IPv6')]),lambda s:s['interfaces'][0].update(InterfaceAlias='wrong external fixture'),lambda s:s['interfaces'].append(copy.deepcopy(s['interfaces'][0])),lambda s:s['interfaces'][0].update(Forwarding='Unknown'),lambda s:s['interfaces'][0].pop('ConnectionState'),lambda s:s['interfaces'][0].update(ConnectionState='Unknown'),lambda s:s['interfaces'][-2].update(InterfaceAlias='wrong fixture'),lambda s:s['interfaces'][-2].update(AddressFamily='Unknown'),lambda s:s.update(forwarding=False),lambda s:s['interfaces'][-2].update(Forwarding='Disabled')]
        for mutate in changes:
            bad=copy.deepcopy(snap);mutate(bad);result=tw.observation_report(bad,before,DEVICE);self.assertFalse(result['ok'],result)
        bad=capture(before,forwarding=False);bad['interfaces']=[];self.assertFalse(tw.observation_report(bad,before,DEVICE)['ok'])
        bad=copy.deepcopy(snap);bad['adapters'].append(adapter(8,'other-physical-fixture',True,'12345678-0000-4000-8000-000000000008'));bad['routes'].append(route(8,'198.51.100.0/24','0.0.0.0'));bad['addresses'].append({'InterfaceIndex':8,'IPAddress':'198.51.100.3','PrefixLength':24,'AddressState':'Preferred'});self.assertFalse(tw.observation_report(bad,before,DEVICE)['ok'])
    def test_false_or_reused_adapter_identity_denied(self):
        before=baseline();snap=capture(before)
        changes=[lambda s:s['adapters'][-1].update(HardwareInterface=True),lambda s:s['adapters'][-1].update(InterfaceGuid=''),lambda s:s['adapters'][-1].update(InterfaceGuid='00000000-0000-0000-0000-000000000000'),lambda s:s['adapters'][-1].update(InterfaceGuid=GUID),lambda s:s['adapters'].append(adapter(10,DEVICE.upper(),False,'12345678-0000-4000-8000-000000000010')),lambda s:s['adapters'].append(adapter(10,'other-fixture',False,OWN_GUID)),lambda s:s['adapters'].append(adapter(9,'other-fixture',False,'12345678-0000-4000-8000-000000000010'))]
        for mutate in changes:
            bad=copy.deepcopy(snap);mutate(bad);result=tw.observation_report(bad,before,DEVICE);self.assertFalse(result['ok'],result)
        for stale in (adapter(9,'old-fixture',False,'12345678-0000-4000-8000-000000000010','Down'),adapter(10,'old-fixture',False,OWN_GUID,'Down'),adapter(10,DEVICE,False,'12345678-0000-4000-8000-000000000010','Down')):
            old=copy.deepcopy(before);old['adapters'].append(stale);result=tw.observation_report(snap,old,DEVICE);self.assertFalse(result['ok'],result)
        for key,row in (('interfaces',iface(9,'stale-fixture','IPv4',state='Disconnected')),('routes',route(9,'192.168.58.0/24','0.0.0.0')),('dns',dns(9,2)),('addresses',{'InterfaceIndex':9,'IPAddress':'192.168.58.1','PrefixLength':24,'AddressState':'Preferred'})):
            old=copy.deepcopy(before);old[key].append(row);self.assertFalse(tw.observation_report(snap,old,DEVICE)['ok'])
        self.assertFalse(tw.observation_report(capture(before,'arbitrary-name'),before,'arbitrary-name')['ok'])
    def test_own_ipv6_forwarding_and_missing_actual_capture_denied(self):
        before=baseline();snap=capture(before)
        bad=copy.deepcopy(snap);bad['interfaces'][-1]['Forwarding']='Enabled';report=tw.observation_report(bad,before,DEVICE);self.assertFalse(report['ok']);self.assertTrue(report['own_ipv6_forwarding'])
        for change in (lambda s:s.update(routes=[r for r in s['routes'] if r['DestinationPrefix']!='128.0.0.0/1']),lambda s:s.update(dns=[r for r in s['dns'] if not(r['InterfaceIndex']==9 and r['AddressFamily']==2)]),lambda s:s.update(interfaces=[r for r in s['interfaces'] if not(r['InterfaceIndex']==9 and r['AddressFamily']=='IPv6')])):
            bad=copy.deepcopy(snap);change(bad);self.assertFalse(tw.observation_report(bad,before,DEVICE)['ok'])
    def test_foreign_routes_dns_proxy_and_cleanup_not_loosened(self):
        before=baseline(virtual=True);snap=capture(before)
        for change in (lambda s:s['routes'].append(route(7,'0.0.0.0/1','0.0.0.0')),lambda s:s['routes'].append(route(7,'198.51.100.0/24','0.0.0.0')),lambda s:s['dns'].append(dns(7,2,'192.168.56.1')),lambda s:s.update(proxy=True)):
            bad=copy.deepcopy(snap);change(bad);self.assertFalse(tw.observation_report(bad,before,DEVICE)['ok'])
        self.assertTrue(tw.observed_restored(before,before,DEVICE));self.assertFalse(tw.observed_restored(snap,before,DEVICE))
        changed=copy.deepcopy(before);changed['interfaces'][0]['Forwarding']='Enabled';changed['forwarding']=True;self.assertFalse(tw.observed_restored(changed,before,DEVICE))
        changed=copy.deepcopy(before);changed.pop('interfaces');self.assertFalse(tw.observed_restored(changed,before,DEVICE))
        changed=copy.deepcopy(before);changed['interfaces']=[row for row in changed['interfaces'] if not(row['InterfaceIndex']==1 and row['AddressFamily']=='IPv4')];self.assertFalse(tw.observed_restored(changed,before,DEVICE))
        down=copy.deepcopy(before);down['adapters'].append(adapter(9,DEVICE,False,OWN_GUID,'Down'));down['interfaces'].append(iface(9,DEVICE,'IPv4','Enabled','Disconnected'));down['dns'].append(dns(9,2));self.assertTrue(tw.observed_restored(down,before,DEVICE));spoof=copy.deepcopy(down);spoof['adapters'][-1]['HardwareInterface']=True;self.assertFalse(tw.observed_restored(spoof,before,DEVICE));down['interfaces'][-1]['ConnectionState']='Connected';down['forwarding']=True;self.assertFalse(tw.observed_restored(down,before,DEVICE))
    def test_mock_start_and_runtime_monitor_accept_own_but_stop_on_external(self):
        before=baseline();snap=capture(before)
        with tempfile.TemporaryDirectory() as d:
            s,c=legacy.LifecycleTests().make_service(d);c.stop.return_value=True
            def start(cfg):
                c.running=True;c.config=cfg;s.routes.return_value={p['name'][3:]:p['default-selected'] for p in cfg['proxy-groups'] if p['name'][3:] in META}
            c.start_tun.side_effect=start
            def observation(predicate,*a,**kw):
                return predicate(capture(before,s._tun_device)) if c.running else predicate(before)
            try:
                with patch.object(tw,'read_snapshot',return_value=before),patch.object(tw,'wait_observation',side_effect=observation):
                    s._tun_preflight_result(False,'quad9');self.assertEqual(s.tun['status'],'ready');s._start_tun('quad9');self.assertTrue(s.tun['active']);c.start_tun.assert_called_once()
                live=capture(before,s._tun_device);c.stop.reset_mock();s._tun_last_observation=0
                with patch.object(tw,'read_snapshot',return_value=live):self.assertTrue(s._observe_tun_once());c.stop.assert_not_called();self.assertTrue(s.tun['active'])
                live['interfaces'][0]['Forwarding']='Enabled';s._tun_last_observation=0
                with patch.object(tw,'read_snapshot',return_value=live),patch.object(tw,'wait_observation',side_effect=lambda predicate,*a,**kw:predicate(before)):
                    self.assertFalse(s._observe_tun_once());c.stop.assert_called_once();self.assertFalse(s.tun['active']);self.assertTrue(s.cancel_check.is_set());self.assertEqual(s.tun['cleanup'],'verified');self.assertTrue(s.tun['start_error']['observation']['outside_forwarding'])
            finally:s.close()
if __name__=='__main__':unittest.main()
