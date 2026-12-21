"""Simulate Kodi and OpenVPN, exercise service state transitions."""
import importlib.util
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT_CODE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT_CODE))
from resources.lib.storage import atomic_json, patch_settings, send

class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        xbmc=Mock(); xbmc.Monitor.return_value.abortRequested.return_value=False
        addon=Mock(); addon.Addon.return_value.getAddonInfo.return_value=str(self.root)
        vfs=Mock(); vfs.translatePath.side_effect=lambda x:x
        spec=importlib.util.spec_from_file_location("test_service_module",ROOT_CODE/"service.py")
        module=importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"xbmc":xbmc, "xbmcaddon":addon, "xbmcvfs":vfs}):
            spec.loader.exec_module(module)
        self.module=module
        self.link=patch.object(module,"uplink",return_value=(True,"eth0"))
        self.link_mock=self.link.start()
        self.addCleanup(self.link.stop)
        self.s=module.Service()
        self.s.vpn=Mock()
        self.s.vpn.proc=None
        self.s.vpn.auth_failed.return_value=False
        self.s.check_ip=Mock()
        atomic_json(self.root/"credentials.json", {"username":"dummy", "password":"dummy"})

    def arm_failover(self,proto="udp"):
        patch_settings(self.root,failover=True,reconnect=True,kill_switch=True)
        s=self.s
        s.guard=Mock()
        s.guard.active=True
        s.guard.options={"kill":True,"dns":True,"ipv6":True}
        s.guard.verify.return_value=True
        s.guard_verified=True
        s.guard.record={"target":{"host":"de123.nordvpn.com","protocol":proto,"country":"Germany"},
                        "endpoints":[("8.8.8.8",51820 if proto=="wireguard" else 1231,"udp" if proto=="wireguard" else proto)]}
        s.request=dict(s.guard.record["target"])
        s.target=dict(s.request)
        s.retries=2
        s.state.update(state="retry_wait",last_failure="connection_timeout")
        s.backup_at=time.monotonic()
        return s

    def test_failover_openvpn_cached_only(self):
        import hashlib
        from test_core import PROFILE
        s=self.arm_failover()
        raw=PROFILE.replace("203.0.113.20","1.1.1.1").replace("de123.nordvpn.com","de456.nordvpn.com")
        (self.root/"de456.nordvpn.com.udp.ovpn").write_text(raw)
        b={"target":{"host":"de456.nordvpn.com","country":"Germany","protocol":"udp"},
           "endpoints":[("1.1.1.1",1194,"udp")],"digest":hashlib.sha256(raw.encode()).hexdigest()}
        s.backups=[b]
        self.assertIs(s.next_backup(time.monotonic()),b)
        with patch.object(self.module.nord,"profile") as fetch,patch.object(self.module,"local_networks",return_value=[]):
            s.connect(dict(b["target"]),retry=True,backup=b)
        fetch.assert_not_called()
        s.guard.release.assert_not_called()
        s.guard.arm.assert_called_once()
        s.vpn.start.assert_called_once()
        self.assertEqual(s.request["host"],"de456.nordvpn.com")
        self.assertEqual(s.state["state"],"connecting")

    def test_failover_wireguard_cached_only(self):
        import hashlib
        from test_live_best import profile,Q
        from resources.lib.wireguard import import_profile,profile_dir
        s=self.arm_failover("wireguard")
        s.wireguard=s.vpn
        name="de456.nordvpn.com"
        import_profile(self.root,name,profile(name,public=Q,endpoint="1.1.1.1"))
        b={"target":{"host":name,"country":"Germany","protocol":"wireguard"},"endpoints":[("1.1.1.1",51820,"udp")],
           "digest":hashlib.sha256((profile_dir(self.root)/(name+".conf")).read_bytes()).hexdigest()}
        s.backups=[b]
        self.assertIs(s.next_backup(time.monotonic()),b)
        with patch.object(self.module,"local_networks",return_value=[]):
            s.connect(dict(b["target"]),retry=True,backup=b)
        s.guard.release.assert_not_called()
        s.guard.arm.assert_called_once()
        s.vpn.start.assert_called_once()
        self.assertEqual(s.request["host"],name)
        self.assertEqual(s.state["state"],"connecting")

    def test_failover_locked_or_auth_or_expired(self):
        s=self.arm_failover()
        s.backups=[{"target":{"host":"de456.nordvpn.com","protocol":"udp"},"endpoints":[]}]
        with patch.object(type(s.boot),"enabled",new_callable=__import__("unittest").mock.PropertyMock,return_value=True):
            self.assertIsNone(s.next_backup(time.monotonic()))
        s.state["last_failure"]="auth_failed"
        self.assertIsNone(s.next_backup(time.monotonic()))
        s.state["last_failure"]="connection_timeout"
        s.backup_at=time.monotonic()-3600
        self.assertIsNone(s.next_backup(time.monotonic()))
        self.assertEqual(len(s.backups),1)
        s.guard.release.assert_not_called()

    def test_failover_guard_verification_failure_never_releases(self):
        s=self.arm_failover()
        s.guard.verify.return_value=False
        s.backups=[{"target":{"host":"de456.nordvpn.com","protocol":"udp"},"endpoints":[]}]
        self.assertIsNone(s.next_backup(time.monotonic()))
        self.assertEqual(s.state["state"],"error")
        self.assertFalse(s.guard_verified)
        s.guard.release.assert_not_called()
        s.guard.arm.assert_not_called()

    def test_failover_disabled_without_kill_switch(self):
        s=self.arm_failover()
        patch_settings(self.root,kill_switch=False)
        self.assertFalse(s.failover_allowed())
        self.assertIsNone(s.next_backup(time.monotonic()))

    def test_retry_tick_rotates_only_after_second_failure(self):
        s=self.arm_failover()
        backup={"target":{"host":"de456.nordvpn.com","protocol":"udp","country":"Germany"},"endpoints":[]}
        s.backups=[backup]
        s.retry_at=time.monotonic()-1
        s.last_guard_check=time.monotonic()
        s.retries=1
        s.connect=Mock()
        s.tick()
        s.connect.assert_called_once_with(s.request,retry=True)
        s.connect.reset_mock()
        s.retries=2
        s.tick()
        s.connect.assert_called_once_with(backup["target"],retry=True,backup=backup)

    def test_no_catalog_on_disconnected_preparation_cancel(self):
        with patch.object(self.module.failover.catalog,"country_for_host") as fetch:
            self.assertEqual(self.module.failover.prepare(self.root,{},lambda:True),[])
        fetch.assert_not_called()

    def test_graph_history_and_disconnect(self):
        self.s.graph.sample({"rx_bps":1000,"tx_bps":500},time.monotonic())
        self.s.state["live_graph"]=self.s.graph.snapshot()
        self.s.state["state"]="connected"
        self.s.publish(state="reconnecting")
        self.assertEqual(self.s.state["live_graph"],[])
        self.assertEqual(self.s.graph.snapshot(),[])

    def test_failure_retained_on_retry(self):
        self.s.request={"protocol":"udp","host":"de123.nordvpn.com"}
        self.s.fail("connection_timeout")
        self.assertEqual(self.s.state["state"],"retry_wait")
        self.s.publish(state="connecting",message="getting_profile")
        self.assertEqual(self.s.state["last_failure"],"connection_timeout")

    def test_request_connect_and_state(self):
        with patch.object(self.module.nord,"profile",return_value="fake profile"):
            send(self.root,"connect",host="de123",protocol="udp")
            self.s.commands()
        self.s.vpn.start.assert_called_once()
        self.assertEqual(self.s.state["state"], "connecting")
        self.s.vpn.proc=Mock()
        self.s.vpn.running.return_value=True
        self.s.vpn.status.return_value={"state":"CONNECTED","detail":"SUCCESS","tunnel_ip":"10.8.0.2"}
        self.s.tick()
        self.assertEqual(self.s.state["state"], "connected")
        self.assertEqual(self.s.state["tunnel_ip"], "10.8.0.2")
        self.assertEqual(self.s.state["uplink"], "eth0")
        self.s.vpn.status.return_value=None
        self.s.tick()
        self.assertEqual(self.s.state["state"], "reconnecting")
        send(self.root,"disconnect")
        self.s.vpn.proc=None
        self.s.tick()
        self.assertEqual(self.s.state["state"], "disconnected")
        self.assertIsNone(self.s.request)

    def test_cable_unplug_and_same_server_reconnect(self):
        with patch.object(self.module.nord,"profile",return_value="fake profile"):
            self.s.connect({"host":"de123","country":"Germany","protocol":"udp"})
        self.s.vpn.proc=Mock()
        self.s.vpn.running.return_value=True
        self.s.vpn.status.return_value={"state":"CONNECTED","detail":"SUCCESS","tunnel_ip":"10.8.0.2"}
        self.s.tick()
        self.s.publish(public_ip="198.51.100.10")
        self.link_mock.return_value=(False,"")
        self.s.tick()
        self.assertEqual(self.s.state["state"],"network_wait")
        self.assertEqual(self.s.state["public_ip"],"")
        self.assertEqual(self.s.state["tunnel_ip"],"")
        self.assertEqual(self.s.state["connected_at"],0)
        self.assertEqual(self.s.request["host"],"de123.nordvpn.com")
        self.assertEqual(self.s.retry_at,0)
        calls=self.s.vpn.start.call_count
        self.s.tick()
        self.assertEqual(self.s.vpn.start.call_count,calls)
        self.link_mock.return_value=(True,"eth0")
        with patch.object(self.module.nord,"profile",return_value="fake profile") as download:
            self.s.tick()
            download.assert_called_once_with(self.root,"de123.nordvpn.com","udp")
        self.assertEqual(self.s.state["state"],"connecting")
        self.assertEqual(self.s.vpn.start.call_count,calls+1)

    def test_no_reconnect_when_disabled(self):
        self.s.request={"protocol":"udp","host":"de123.nordvpn.com"}
        self.s.state["state"]="connected"
        patch_settings(self.root,reconnect=False)
        self.link_mock.return_value=(False,"")
        self.s.tick()
        self.assertEqual(self.s.state["state"],"disconnected")
        self.assertIsNone(self.s.request)

    def test_offline_start_waits_for_network(self):
        self.link_mock.return_value=(False,"")
        with patch.object(self.module.nord,"profile") as download:
            self.s.connect({"host":"de123","protocol":"udp"})
            download.assert_not_called()
        self.assertEqual(self.s.state["state"],"network_wait")
        self.s.vpn.start.assert_not_called()

    def test_switch_to_wifi_reconnects(self):
        self.s.request={"protocol":"udp","host":"de123.nordvpn.com"}
        self.s.state["state"]="connected"
        self.s.uplink_iface="eth0"
        self.s.vpn.proc=Mock()
        self.link_mock.return_value=(True,"wlan0")
        self.s.tick()
        self.assertEqual(self.s.state["state"],"network_wait")
        self.assertEqual(self.s.state["message"],"network_changed")

    def test_protection_arms_before_openvpn_and_failure_keeps_guard(self):
        patch_settings(self.root,kill_switch=True)
        guard=Mock()
        guard.active=False
        guard.options={"kill":True,"dns":True,"ipv6":True}
        events=[]
        def arm(*args):
            events.append("armed")
            guard.active=True
        guard.arm.side_effect=arm
        self.s.guard=guard
        self.s.vpn.start.side_effect=lambda *a,**kw:events.append("vpn_started")
        with patch.object(self.module.nord,"profile",return_value="raw"), patch.object(self.module,"pin_config",return_value=("pinned",[("217.138.199.11",1231,"udp")])):
            self.s.connect({"host":"de123","protocol":"udp"})
        self.assertEqual(events,["armed","vpn_started"])
        self.assertTrue(self.s.guard_verified)
        self.s.fail("connection_timeout")
        guard.release.assert_not_called()
        self.assertTrue(self.s.state["protection_active"])
        self.s.stop()
        guard.release.assert_called_once()

    def test_protection_failure_refuses_vpn(self):
        patch_settings(self.root,kill_switch=True)
        guard=Mock()
        guard.active=False
        guard.options={"kill":True,"dns":True,"ipv6":True}
        guard.arm.side_effect=self.module.ProtectionError("iptables error")
        self.s.guard=guard
        with patch.object(self.module.nord,"profile",return_value="raw"), patch.object(self.module,"pin_config",return_value=("pinned",[("217.138.199.11",1231,"udp")])):
            self.s.connect({"host":"de123","protocol":"udp"})
        self.s.vpn.start.assert_not_called()
        guard.release.assert_called_once()
        self.assertEqual(self.s.state["state"],"error")

    def test_protected_reconnect_uses_cache_and_never_api(self):
        patch_settings(self.root,kill_switch=True)
        guard=Mock(); guard.active=True
        guard.options={"kill":True,"dns":True,"ipv6":True}
        guard.record={"target":{"host":"de123.nordvpn.com","protocol":"udp","country":"Germany"},"endpoints":[["217.138.199.11",1231,"udp"]]}
        self.s.guard=guard
        (self.root/"de123.nordvpn.com.udp.ovpn").write_text("cached")
        with patch.object(self.module.nord,"profile") as fetch, patch.object(self.module,"pin_config",return_value=("pinned",[("217.138.199.11",1231,"udp")])) as pin:
            self.s.connect({"host":"de123","protocol":"udp"},retry=True)
        fetch.assert_not_called()
        self.assertEqual(pin.call_args.args[0],"cached")
        self.s.vpn.start.assert_called_once()

    def test_auth_failure_does_not_retry(self):
        self.s.request={"protocol":"udp"}
        self.s.vpn.proc=Mock()
        self.s.vpn.auth_failed.return_value=True
        self.s.fail("auth_failed")
        self.assertEqual(self.s.state["state"],"error")
        self.assertEqual(self.s.state["message"],"auth_failed")
        self.assertEqual(self.s.retry_at,0)

    def test_invalid_profile_does_not_retry(self):
        with patch.object(self.module.nord,"profile",side_effect=ValueError("Invalid remote port")):
            self.s.connect({"protocol":"udp","host":"de123"})
        self.s.vpn.start.assert_not_called()
        self.assertEqual(self.s.state["state"],"error")
        self.assertEqual(self.s.retry_at,0)

    def test_retry_then_disable(self):
        self.s.request={"protocol":"udp"}
        self.s.fail("connection_timeout")
        self.assertEqual(self.s.state["state"],"retry_wait")
        self.assertGreater(self.s.retry_at,time.monotonic())
        self.s.retry_at=time.monotonic()-1
        patch_settings(self.root,reconnect=False)
        self.s.tick()
        self.assertEqual(self.s.state["state"],"disconnected")

    def test_wireguard_connect_without_openvpn_credentials_and_reconnect(self):
        from test_wireguard import PROFILE
        from resources.lib.wireguard import import_profile
        (self.root/"credentials.json").unlink()
        import_profile(self.root,"cz206",PROFILE)
        patch_settings(self.root,protocol="wireguard",wg_host="cz206.nordvpn.com",kill_switch=True)
        self.s.vpn.running.return_value=False
        wg=Mock();wg.proc=None;wg.auth_failed.return_value=False;wg.log_tail.return_value=""
        self.s.wireguard=wg
        guard=Mock();guard.active=False
        guard.options={"kill":True,"dns":True,"ipv6":True}
        events=[]
        def arm(opts,endpoints,lans,target,config):
            events.append("armed")
            guard.active=True
            guard.record={"target":target,"endpoints":endpoints}
        guard.arm.side_effect=arm
        self.s.guard=guard
        def start(*args):
            events.append("started")
            wg.proc=True
            wg.running.return_value=True
        wg.start.side_effect=start
        with patch.object(self.module.nord,"profile") as fetch:
            self.s.connect({"protocol":"wireguard","host":"cz206"})
            fetch.assert_not_called()
        self.assertEqual(events,["armed","started"])
        self.assertEqual(self.s.state["protocol"],"wireguard")
        wg.running.return_value=True
        wg.status.return_value={"state":"CONNECTED","detail":"SUCCESS","tunnel_ip":"10.5.0.2"}
        self.s.tick()
        self.assertEqual(self.s.state["state"],"connected")
        wg.running.return_value=False
        self.s.tick()
        self.assertEqual(self.s.state["state"],"retry_wait")
        guard.release.assert_not_called()
        self.s.retry_at=time.monotonic()-1
        self.s.tick()
        self.assertTrue(wg.start.call_count>=2)
        self.assertEqual(events[:4],["armed","started","armed","started"])
        self.s.stop()
        guard.release.assert_called_once()

    def test_wireguard_profile_required(self):
        self.s.vpn.running.return_value=False
        wg=Mock();wg.proc=None
        self.s.wireguard=wg
        self.s.connect({"protocol":"wireguard","host":"cz206"})
        self.assertEqual(self.s.state["message"],"wg_missing")
        wg.start.assert_not_called()

    def test_stats_failure_does_not_change_connection_state(self):
        self.s.history.begin=Mock(side_effect=OSError("disk full"))
        self.s.publish(state="connected",host="cz206.nordvpn.com",protocol="wireguard",tunnel_ip="10.5.0.2")
        self.assertEqual(self.s.state["state"],"connected")
        self.assertTrue(self.s.state["history_error"])
        self.s.publish(state="disconnected")
        self.assertEqual(self.s.state["state"],"disconnected")

    def test_session_history_on_state_transition(self):
        from resources.lib.history import read_history
        self.s.publish(state="connected",host="cz206.nordvpn.com",protocol="wireguard",tunnel_ip="10.5.0.2")
        self.s.history_event("sample",(100,200))
        self.s.history_event("sample",(500,700))
        self.s.publish(state="reconnecting",message="monitor_wait")
        data=read_history(self.root)
        self.assertIsNone(data["active"])
        self.assertEqual(data["sessions"][0]["rx_bytes"],400)
        self.assertEqual(data["sessions"][0]["reason"],"monitor_wait")
        self.s.publish(state="connected",host="cz206.nordvpn.com",protocol="wireguard",tunnel_ip="10.5.0.2")
        self.assertIsNotNone(read_history(self.root)["active"])

    def test_measurement_requires_active_tunnel(self):
        self.s.start_speed("speed_series")
        self.assertIsNone(self.s.speed_job)
        self.assertEqual(self.s.state["speed"]["error"],"speed_not_connected")
        self.s.start_speed("latency")
        self.assertIsNone(self.s.speed_job)
        self.assertEqual(self.s.state["latency"]["error"],"speed_not_connected")

    def test_stale_measurement_ignored(self):
        self.s.publish(state="connected",host="cz206.nordvpn.com",protocol="wireguard",tunnel_ip="10.5.0.2")
        self.s.speed_result=(self.s.generation-1,"speed",{"download":100,"upload":20})
        self.s.tick()
        self.assertNotIn("download",self.s.state.get("speed",{}))
        self.assertEqual(self.s.history.data["measurements"],[])

    def test_always_on_disconnect_keeps_guard(self):
        self.s.boot=Mock(); self.s.boot.enabled=True
        self.s.guard=Mock(); self.s.guard.active=True
        self.s.guard.options={"kill":True,"dns":True,"ipv6":True}
        self.s.stop()
        self.s.guard.release.assert_not_called()
        self.assertEqual(self.s.state["state"],"disconnected")
        self.assertTrue(self.s.state["always_on"])

    def test_always_on_rejects_other_server(self):
        self.s.boot=Mock(); self.s.boot.enabled=True
        self.s.boot_verified=True
        self.s.boot.record.return_value={"target":{"host":"cz206.nordvpn.com","protocol":"wireguard"}}
        self.s.connect({"host":"cz199","protocol":"udp"})
        self.s.vpn.start.assert_not_called()
        self.assertEqual(self.s.state["message"],"always_on_locked")

    def test_always_on_disable_releases(self):
        self.s.boot=Mock(); self.s.boot.enabled=True
        self.s.boot.disable.side_effect=lambda: setattr(self.s.boot,"enabled",False)
        self.s.guard=Mock(); self.s.guard.active=False
        send(self.root,"always_on_disable")
        self.s.commands()
        self.s.guard.release.assert_called_once()
        self.assertFalse(self.s.state["always_on"])

    def test_checkpoint_only_when_connected_and_verified(self):
        self.s.boot=Mock(); self.s.boot.enabled=True
        self.s.boot.checkpoint_clock.return_value=1797797153
        self.s.boot_verified=True
        self.s.guard_verified=True
        self.s.checkpoint_clock(force=True)
        self.s.boot.checkpoint_clock.assert_not_called()
        self.s.state["state"]="connected"
        self.s.checkpoint_clock(force=True)
        self.s.boot.checkpoint_clock.assert_called_once_with(force=True)
        self.s.checkpoint_clock()
        self.assertEqual(self.s.boot.checkpoint_clock.call_count,1)
        self.s.guard_verified=False
        self.s.checkpoint_clock(force=True)
        self.assertEqual(self.s.boot.checkpoint_clock.call_count,1)

    def test_clock_restore_error_is_nonfatal(self):
        self.s.boot=Mock(); self.s.boot.enabled=True
        self.s.boot.restore_clock.side_effect=PermissionError
        self.s.restore_clock()
        self.assertEqual(self.s.state["boot_clock_error"],"restore_failed")

    def test_clock_checkpoint_error_is_nonfatal(self):
        self.s.boot=Mock(); self.s.boot.enabled=True
        self.s.boot.checkpoint_clock.side_effect=OSError
        self.s.boot_verified=True
        self.s.guard_verified=True
        self.s.state["state"]="connected"
        self.s.checkpoint_clock(force=True)
        self.assertEqual(self.s.state["boot_clock_error"],"checkpoint_failed")
        self.assertEqual(self.s.state["state"],"connected")

    def test_missing_credentials(self):
        (self.root/"credentials.json").unlink()
        self.s.connect({"protocol":"udp","host":"de123"})
        self.s.vpn.start.assert_not_called()
        self.assertEqual(self.s.state["message"],"credentials_missing")

if __name__=="__main__":
    unittest.main()
