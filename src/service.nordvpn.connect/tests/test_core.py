"""Offline regression tests: no real NordVPN account or network changes."""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from resources.lib import nord
from resources.lib.profile import prepare
from resources.lib.storage import atomic_json, credential_pair, send, settings, patch_settings
from resources.lib.controller import management_state, Controller

PROFILE = """client
dev tun
proto udp
remote 203.0.113.20 1194
resolv-retry infinite
remote-random
nobind
tun-mtu 1500
tun-mtu-extra 32
mssfix 1450
persist-key
persist-tun
ping 15
ping-restart 0
ping-timer-rem
reneg-sec 0
comp-lzo no
verify-x509-name CN=de123.nordvpn.com
remote-cert-tls server
auth-user-pass
verb 3
pull
fast-io
cipher AES-256-CBC
auth SHA512
<ca>
-----BEGIN CERTIFICATE-----
FAKE_FOR_PARSER_TEST
-----END CERTIFICATE-----
</ca>
key-direction 1
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
FAKE_FOR_PARSER_TEST
-----END OpenVPN Static key V1-----
</tls-auth>
"""

class Core(unittest.TestCase):
    def test_udp_profile(self):
        out = prepare(PROFILE, "de123.nordvpn.com", "udp")
        self.assertIn("redirect-gateway def1", out)
        self.assertIn("proto udp4", out)
        self.assertIn("remote-cert-tls server", out)
        self.assertIn("allow-compression no", out)
        self.assertNotIn("auth-user-pass", out)
        self.assertNotIn("ping-restart 0", out)
        self.assertNotIn("comp-lzo", out)

    def test_tcp_profile(self):
        raw = PROFILE.replace("proto udp", "proto tcp").replace("1194", "443")
        self.assertIn("proto tcp4-client", prepare(raw, "de123.nordvpn.com", "tcp"))

    def test_nordvpn_multiport_profile(self):
        for proto in ("udp", "tcp"):
            with self.subTest(proto=proto):
                raw = PROFILE.replace("proto udp", f"proto {proto}").replace(
                    "remote 203.0.113.20 1194",
                    "\n".join(f"remote 203.0.113.20 {port}" for port in range(1231, 1235)))
                out = prepare(raw, "de123.nordvpn.com", proto)
                for port in range(1231, 1235):
                    self.assertIn(f"remote 203.0.113.20 {port}\n", out)
                self.assertIn("verify-x509-name de123.nordvpn.com name", out)
                self.assertIn("remote-cert-tls server", out)

    def test_new_provider_port_preserved(self):
        out = prepare(PROFILE.replace("1194", "12345"), "de123.nordvpn.com", "udp")
        self.assertIn("remote 203.0.113.20 12345", out)

    def test_invalid_remote_port(self):
        for port in ("0", "65536", "bad", "-1", "12.5"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                prepare(PROFILE.replace("1194", port), "de123.nordvpn.com", "udp")

    def test_remote_protocol_must_match(self):
        for line in ("proto tcp", "proto udp6"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                prepare(PROFILE.replace("proto udp", line), "de123.nordvpn.com", "udp")
        for remote_proto in ("tcp-client", "udp6"):
            with self.subTest(remote_proto=remote_proto), self.assertRaises(ValueError):
                prepare(PROFILE.replace("1194", "1194 " + remote_proto), "de123.nordvpn.com", "udp")
        out = prepare(PROFILE.replace("1194", "1194 udp4"), "de123.nordvpn.com", "udp")
        self.assertIn("remote 203.0.113.20 1194", out)

    def test_reject_unsafe(self):
        for suffix in ["\nup /tmp/evil", "\nplugin /tmp/evil", "\nmanagement 0.0.0.0 1234",
                       "\nca /etc/evil", "\nroute 192.168.1.0 255.255.255.0",
                       "\nconfig /tmp/evil", "\nremote evil.com 1194", "\ncompress lz4"]:
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                prepare(PROFILE + suffix, "de123.nordvpn.com", "udp")

    def test_reject_bad_tls(self):
        with self.assertRaises(ValueError):
            prepare(PROFILE.replace("remote-cert-tls server", ""), "de123.nordvpn.com", "udp")
        with self.assertRaises(ValueError):
            prepare(PROFILE, "pl123.nordvpn.com", "udp")

    def test_hostname(self):
        self.assertEqual(nord.hostname(" DE123 "), "de123.nordvpn.com")
        for host in ["de123.nordvpn.com.evil.com", "../de123", "https://de123.nordvpn.com", "de123\n"]:
            if host == "de123\n":
                continue  # surrounding whitespace is deliberately normalized
            with self.assertRaises(nord.NordError):
                nord.hostname(host)

    def test_country_filter(self):
        def item(country, host, technology="openvpn_udp"):
            return {"hostname": host, "status": "online", "load": 17,
                    "locations": [{"country": {"id": country, "name": "Test"}}],
                    "technologies": [{"identifier": technology, "status": "online"}]}
        with patch.object(nord, "fetch_json", return_value=[
            item(81, "de123.nordvpn.com"), item(82, "pl999.nordvpn.com"),
            item(81, "de567.nordvpn.com", "openvpn_tcp")]) as fetch:
            result = nord.recommendations("udp", 81)
            self.assertEqual([x["host"] for x in result], ["de123.nordvpn.com"])
            self.assertIn("filters%5Bcountry_id%5D=81", fetch.call_args.args[0])

    def test_cache(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with patch.object(nord, "fetch", return_value=PROFILE.encode()):
                self.assertEqual(nord.profile(root, "de123", "udp"), PROFILE)
            with patch.object(nord, "fetch", side_effect=nord.NordError("offline")):
                self.assertEqual(nord.profile(root, "de123", "udp"), PROFILE)

    def test_private_storage(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            atomic_json(root/"credentials.json", {"username":"test", "password":"dummy"})
            self.assertEqual(credential_pair(root), ("test", "dummy"))
            self.assertEqual((root/"credentials.json").stat().st_mode & 0o777, 0o600)
            patch_settings(root, protocol="tcp")
            self.assertEqual(settings(root)["protocol"], "tcp")
            self.assertFalse(settings(root)["autostart"])
            ident = send(root, "connect", protocol="tcp", host="de123.nordvpn.com")
            cmd = json.loads((root/"commands"/(ident+".json")).read_text())
            self.assertNotIn("password", cmd)
            self.assertEqual(cmd["id"], ident)

    def test_management_unix(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"socket"
            try:
                server = socket.socket(socket.AF_UNIX)
            except PermissionError:
                self.skipTest("Sandbox prohibits AF_UNIX sockets")
            server.bind(str(path)); server.listen(1)
            received = []
            def handler():
                with server:
                    conn, _ = server.accept()
                    with conn:
                        received.append(conn.recv(4096))
                        conn.sendall(b">INFO:OpenVPN Management Interface\r\n123456,CONNECTED,SUCCESS,10.8.0.2,203.0.113.20,1194\r\nEND\r\n")
            t=threading.Thread(target=handler);t.start()
            self.assertEqual(management_state(path)["tunnel_ip"], "10.8.0.2")
            t.join(2)
            self.assertEqual(received, [b"state\n"])
        self.assertIsNone(management_state(path, timeout=0.1))

    def test_management_mock(self):
        conn = Mock()
        conn.recv.side_effect = [b">INFO:OpenVPN management\r\n", b"123456,CONNECTED,SUCCESS,10.8.0.2,203.0.113.20,1194\r\nEND\r\n"]
        context = Mock()
        context.__enter__ = Mock(return_value=conn)
        context.__exit__ = Mock(return_value=False)
        with patch("resources.lib.controller.socket.socket", return_value=context):
            self.assertEqual(management_state("/tmp/m.sock")["state"], "CONNECTED")
            conn.sendall.assert_called_once_with(b"state\n")

    def test_process_stop(self):
        with tempfile.TemporaryDirectory() as d:
            c=Controller(Path(d)); c.proc=Mock(); c.proc.poll.return_value=None
            proc=c.proc; c.stop()
            proc.terminate.assert_called_once()
            proc.wait.assert_called_once_with(timeout=8)
            self.assertIsNone(c.proc)

    def test_process_start_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            c=Controller(Path(d))
            with patch("resources.lib.controller.os.path.isfile",return_value=True), patch("resources.lib.controller.other_openvpn",return_value=False), patch("resources.lib.controller.subprocess.Popen") as popen:
                c.start(PROFILE, {"host":"de123.nordvpn.com","protocol":"udp"}, ("user","secret"))
                args=popen.call_args.args[0]
                self.assertIn("unix", args)
                self.assertNotIn("secret", args)
                self.assertNotIn("user", args)
                self.assertEqual(c.auth.stat().st_mode & 0o777,0o600)

if __name__ == "__main__":
    unittest.main()
