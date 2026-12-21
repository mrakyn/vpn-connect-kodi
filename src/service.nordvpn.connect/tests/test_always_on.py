import tempfile,unittest,sys
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from resources.lib.always_on import BootGuard,OPTIONS,UNIT,unit_text,is_libreelec
from resources.lib.protection import Firewall,ProtectionError
from resources.lib.storage import atomic_json
from test_protection import FakeNetfilter

class BootTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        base=Path(tmp.name)
        self.root=base/'data'; self.root.mkdir()
        self.boot=BootGuard(self.root,base/'boot',base/'units')
        self.boot.home.mkdir()
        self.target={'host':'cz206.nordvpn.com','protocol':'wireguard','country':'Czech Republic'}
        self.endpoints=[['217.138.199.11',51820,'udp']]
        self.lans=[['wlan0','192.168.1.0/24']]
        self.data={'target':self.target,'endpoints':self.endpoints,'lans':self.lans}
        self.fake=FakeNetfilter()
        exe=patch.object(Firewall,'executable',side_effect=lambda name:name)
        exe.start(); self.addCleanup(exe.stop)
        self.fw=Firewall(self.root,self.fake)

    def test_os_release_libreelec_id_variants(self):
        path=self.root/'os-release'
        for value in ('libreelec', '"libreelec"', "'libreelec'"):
            with self.subTest(value=value):
                path.write_text('NAME="LibreELEC"\nVERSION="11.0.6"\nID='+value+'\n')
                self.assertTrue(is_libreelec(path))

    def test_os_release_refuses_other_or_malformed_id(self):
        path=self.root/'os-release'
        self.assertFalse(is_libreelec(path))
        for value in ('ID_LIKE=libreelec','ID=libreelec-other','ID=other\n# ID=libreelec',
                      'ID="libreelec','ID=libreelec\nID=other','ID=other\nNAME="ID=libreelec"'):
            with self.subTest(value=value):
                path.write_text(value)
                self.assertFalse(is_libreelec(path))

    def test_clock_checkpoint_interval_and_no_backwards(self):
        stamp=1797797153
        with patch('resources.lib.always_on.time.time',return_value=stamp):
            self.assertEqual(self.boot.checkpoint_clock(),stamp)
        with patch('resources.lib.always_on.time.time',return_value=stamp+10):
            self.assertEqual(self.boot.checkpoint_clock(),stamp)
            self.assertEqual(self.boot.checkpoint_clock(force=True),stamp+10)
        with patch('resources.lib.always_on.time.time',return_value=stamp-10000):
            self.assertEqual(self.boot.checkpoint_clock(force=True),stamp+10)
        with patch('resources.lib.always_on.time.time',return_value=stamp+40):
            self.assertEqual(self.boot.checkpoint_clock(),stamp+40)
        self.assertEqual(self.boot.saved_clock(),stamp+40)

    def test_clock_rejects_missing_corrupt_and_wrong_type(self):
        self.assertIsNone(self.boot.saved_clock())
        for value in (True, '1797797153', 1, 99999999999, None, 1797797153.5):
            with self.subTest(value=value):
                atomic_json(self.boot.clock_file,{'last_utc':value})
                self.assertIsNone(self.boot.saved_clock())
                with patch('resources.lib.always_on.time.clock_settime') as setclock:
                    self.assertEqual(self.boot.restore_clock(),'missing')
                    setclock.assert_not_called()
        self.boot.clock_file.write_text('broken')
        self.assertIsNone(self.boot.saved_clock())

    def test_clock_restore_reported_rpi_rollback(self):
        stamp=1797797153
        atomic_json(self.boot.clock_file,{'last_utc':stamp})
        with patch('resources.lib.always_on.time.time',side_effect=[1757839964,stamp+1]):
            with patch('resources.lib.always_on.time.clock_settime') as setclock:
                self.assertEqual(self.boot.restore_clock(),'restored')
                import time
                setclock.assert_called_once_with(time.CLOCK_REALTIME,stamp+1)

    def test_clock_never_sets_backwards(self):
        stamp=1797797153
        atomic_json(self.boot.clock_file,{'last_utc':stamp})
        with patch('resources.lib.always_on.time.time',return_value=stamp+600):
            with patch('resources.lib.always_on.time.clock_settime') as setclock:
                self.assertEqual(self.boot.restore_clock(),'unchanged')
                setclock.assert_not_called()

    def test_clock_permission_failure_preserves_rules(self):
        atomic_json(self.boot.spec,self.data)
        self.boot.arm(self.fw)
        atomic_json(self.boot.clock_file,{'last_utc':1797797153})
        with patch('resources.lib.always_on.time.time',return_value=1757839964):
            with patch('resources.lib.always_on.time.clock_settime',side_effect=PermissionError):
                with self.assertRaises(PermissionError):
                    self.boot.restore_clock()
        self.assertTrue(self.fw.verify())
        self.assertTrue(self.boot.enabled)

    def test_clock_invalid_current_time_does_not_save(self):
        with patch('resources.lib.always_on.time.time',return_value=12345):
            with self.assertRaises(ValueError):
                self.boot.checkpoint_clock()
        self.assertFalse(self.boot.clock_file.exists())

    def test_unit_order(self):
        u=unit_text()
        self.assertIn('Before=network-pre.target connman.service kodi.service',u)
        self.assertIn('RequiredBy=connman.service',u)
        self.assertNotIn('ExecStop=',u)
        self.assertIn('/storage/.config/vpn-connect-boot/boot.py arm',u)

    def test_boot_arm_without_network_or_dns(self):
        atomic_json(self.boot.spec,self.data)
        with patch('socket.getaddrinfo',side_effect=AssertionError('unexpected DNS')):
            self.boot.arm(self.fw)
        self.assertTrue(self.fw.verify())
        out=self.fake.tables[('iptables','filter')]['VC110_OUT']
        self.assertIn('-o wlan0 -d 192.168.1.0/24 -j RETURN',out)
        self.assertIn('-d 217.138.199.11/32 -p udp --dport 51820 -j RETURN',out)
        self.assertEqual(out[-1],'-j DROP')
        self.assertEqual(self.fw.record['target'],self.target)
        # New kernel after reboot: no reliance on previous firewall state.
        self.fake=FakeNetfilter(); self.fw=Firewall(self.root,self.fake)
        self.boot.arm(self.fw)
        self.assertTrue(self.fw.verify())

    def test_missing_and_invalid_records_refuse_arm(self):
        with self.assertRaises(ProtectionError): self.boot.arm(self.fw)
        atomic_json(self.boot.spec,{**self.data,'endpoints':[['192.168.1.1',51820,'udp']]})
        with self.assertRaises(ProtectionError): self.boot.arm(self.fw)
        self.assertFalse(self.fake.calls)

    def test_install_copies_standalone_code_and_requires_order(self):
        self.fw.arm(OPTIONS,self.endpoints,self.lans,self.target,None)
        self.boot.platform_ok=Mock(return_value=True)
        self.boot.call=Mock(side_effect=lambda *a: UNIT if a[0]=='show' else '')
        self.boot.install(self.fw,self.lans)
        self.assertTrue(self.boot.enabled)
        self.assertTrue((self.boot.home/'boot.py').is_file())
        self.assertIsNotNone(self.boot.saved_clock())
        self.assertTrue((self.boot.home/'resources/lib/protection.py').is_file())
        self.boot.call.assert_any_call('enable',str(self.boot.unit))
        self.boot.call.assert_any_call('start',UNIT)
        self.boot.call.side_effect=lambda *a: ""
        self.boot.disable()
        self.assertFalse(self.boot.enabled)
        self.assertFalse(self.boot.clock_file.exists())
        self.assertTrue(self.fw.verify()) # explicit session cleanup is separate

    def test_partial_install_retains_guard_on_order_failure(self):
        self.fw.arm(OPTIONS,self.endpoints,self.lans,self.target,None)
        self.boot.platform_ok=Mock(return_value=True)
        self.boot.call=Mock(return_value='')
        with self.assertRaises(ProtectionError): self.boot.install(self.fw,self.lans)
        self.assertTrue(self.boot.enabled)
        self.assertTrue(self.fw.verify())
        self.boot.call.assert_any_call('show','-p','Requires','--value','connman.service')

    def test_refresh_lan_on_changed_uplink(self):
        atomic_json(self.boot.spec,self.data)
        lans=[('eth0','10.20.30.0/24')]
        with patch('resources.lib.always_on.local_networks',return_value=lans):
            self.boot.arm(self.fw,discover=True)
        self.assertEqual(self.boot.record()['lans'],[list(lans[0])])
        self.assertIn('-o eth0 -d 10.20.30.0/24 -j RETURN',self.fake.tables[('iptables','filter')]['VC110_OUT'])

if __name__=='__main__': unittest.main()
