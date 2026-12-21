"""Offline regression tests for 2.0.1 security fixes."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock, MagicMock
from resources.lib.protection import Firewall, ProtectionError, effective, canonical_rule
from resources.lib.profile import prepare
from resources.lib.storage import atomic_json, credential_pair, private_dir
from resources.lib.metrics import tunnel_reachable
from test_core import PROFILE
from test_protection import FakeNetfilter
import test_service

class Hardening(unittest.TestCase):
    def test_normalized_kernel_output(self):
        self.assertEqual(canonical_rule("-o wgvpnconn -d 1.1.1.1/32 -p udp --dport 53 -j RETURN"),
                         canonical_rule("-d 1.1.1.1/32 -o wgvpnconn -p udp -m udp --dport 53 -j RETURN"))
        self.assertNotEqual(canonical_rule("! -o wgvpnconn -j DROP"),canonical_rule("-o wgvpnconn -j DROP"))
        for bad in ("-j ACCEPT -j DROP","-p udp -m tcp --dport 53 -j DROP","-m comment --comment bad -j DROP"):
            with self.assertRaises(ValueError):
                canonical_rule(bad)

    def test_install_rejects_tampered_kernel(self):
        class Tamper(FakeNetfilter):
            def __call__(self,args,input=None,**kw):
                result=super().__call__(args,input=input,**kw)
                if input and input.startswith("*filter") and args[0]=="iptables-restore":
                    self.tables[("iptables","filter")]["VC110_OUT"]=["-j RETURN"]
                return result
        with tempfile.TemporaryDirectory() as d,patch.object(Firewall,"executable",side_effect=lambda n:n):
            fw=Firewall(d,Tamper())
            with self.assertRaises(ProtectionError):
                fw.arm(effective({"kill_switch":True}),[],[],{"protocol":"wireguard"},None)
            self.assertTrue(fw.active)
            self.assertFalse(fw.verify())
            self.assertFalse(fw.repair())

    def test_drift_repaired_and_duplicate_hook_rejected(self):
        with tempfile.TemporaryDirectory() as d,patch.object(Firewall,"executable",side_effect=lambda n:n):
            fake=FakeNetfilter()
            fw=Firewall(d,fake)
            fw.arm(effective({"kill_switch":True}),[],[],{"protocol":"wireguard"},None)
            t=fake.tables[("iptables","filter")]
            t["VC110_OUT"]=["-j RETURN"]
            self.assertFalse(fw.verify())
            self.assertTrue(fw.repair())
            t["OUTPUT"].append("-j VC110_OUT")
            self.assertFalse(fw.verify())
            self.assertTrue(fw.repair())
            self.assertEqual(t["VC110_OUT"][-1],"-j DROP")

    def test_exact_tls_policy(self):
        host="de123.nordvpn.com"
        raw=PROFILE.replace("verify-x509-name CN="+host,"")
        out=prepare(raw,host,"udp")
        self.assertIn("verify-x509-name "+host+" name\n",out)
        self.assertIn("tls-version-min 1.2\n",out)
        self.assertIn("tls-version-min 1.3\n",prepare(raw+"\ntls-version-min 1.3",host,"udp"))
        for extra in ("tls-version-min 1.0","tls-version-min 1.1","verify-x509-name "+host+" name-prefix","verify-x509-name CN="+host+" name"):
            with self.assertRaises(ValueError):
                prepare(raw+"\n"+extra,host,"udp")

    def test_private_secret_symlinks_and_modes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            secret=root/"secret"
            atomic_json(secret,{"username":"fake","password":"fake"})
            cred=root/"credentials.json"
            cred.symlink_to(secret)
            with self.assertRaises(ValueError):
                credential_pair(root)
            cred.unlink()
            atomic_json(cred,{"username":"fake","password":"fake"})
            cred.chmod(0o644)
            with self.assertRaises(ValueError):
                credential_pair(root)
            directory=root/"link"
            directory.symlink_to(root,target_is_directory=True)
            with self.assertRaises(OSError):
                private_dir(directory)

    def test_probe_binds_before_network_and_uses_fallback(self):
        factory=MagicMock()
        sock=factory.return_value.__enter__.return_value
        sock.connect.side_effect=[OSError(),None]
        self.assertTrue(tunnel_reachable("10.5.0.2","wgvpnconn",factory))
        self.assertEqual(sock.connect.call_count,2)
        self.assertEqual(sock.bind.call_count,2)
        self.assertEqual(sock.setsockopt.call_count,2)
        sock.setsockopt.side_effect=OSError()
        sock.connect.reset_mock()
        self.assertFalse(tunnel_reachable("10.5.0.2","wgvpnconn",factory))
        sock.connect.assert_not_called()

    def test_service_repairs_before_teardown(self):
        fixture=test_service.ServiceTests()
        fixture.setUp()
        try:
            s=fixture.arm_failover()
            s.guard.verify.return_value=False
            s.guard.repair.return_value=True
            events=[]
            s.guard.repair.side_effect=lambda:events.append("repair") or True
            s.vpn.stop.side_effect=lambda:events.append("stop")
            s.protection_failure()
            self.assertEqual(events,["repair","stop"])
            self.assertTrue(s.guard_verified)
            s.guard.release.assert_not_called()
        finally:
            fixture.doCleanups()

    def test_service_no_teardown_when_repair_unverified(self):
        fixture=test_service.ServiceTests()
        fixture.setUp()
        try:
            s=fixture.arm_failover()
            s.guard.repair.return_value=False
            s.protection_failure()
            s.vpn.stop.assert_not_called()
            s.guard.release.assert_not_called()
            self.assertFalse(s.state["protection_verified"])
            self.assertEqual(s.state["state"],"error")
        finally:
            fixture.doCleanups()

    def test_auth_retry_once_only_after_success(self):
        fixture=test_service.ServiceTests()
        fixture.setUp()
        try:
            s=fixture.arm_failover()
            s.authenticated_host=s.request["host"]
            s.vpn.proc=Mock()
            s.vpn.auth_failed.return_value=True
            s.fail("auth_failed")
            self.assertEqual(s.state["state"],"retry_wait")
            s.fail("auth_failed")
            self.assertEqual(s.state["state"],"error")
            s.guard.release.assert_not_called()
        finally:
            fixture.doCleanups()

    def test_health_probe_threshold_and_stale_results(self):
        fixture=test_service.ServiceTests()
        fixture.setUp()
        try:
            s=fixture.arm_failover()
            s.health_at=100
            s.fail=Mock()
            s.health_result=(s.generation-1,False)
            s.check_health(100)
            self.assertEqual(s.health_failures,0)
            for _ in range(3):
                s.health_result=(s.generation,False)
                s.check_health(100)
            s.fail.assert_called_once_with("connection_timeout")
        finally:
            fixture.doCleanups()
