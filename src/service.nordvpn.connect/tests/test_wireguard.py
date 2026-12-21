import base64
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from resources.lib.wireguard import (parse, import_profile, load_profile, profile_names,
    pin_endpoint, WireGuardController, WG, ALIAS)
from resources.lib.protection import plans, effective

PRIVATE=base64.b64encode(b"a"*32).decode()
PUBLIC=base64.b64encode(b"b"*32).decode()
PROFILE=f"""[Interface]
PrivateKey = {PRIVATE}
Address = 10.5.0.2/32
DNS = 103.86.96.100, 103.86.99.100

[Peer]
PublicKey = {PUBLIC}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 187.14.122.1:51820
PersistentKeepalive = 25
"""

class FakeKernel:
    def __init__(self,net):
        self.net=net
        self.calls=[]
        self.routes=set()
        self.fail=None
        self.handshake=0
        self.setconf=None
    def __call__(self,args,**kwargs):
        self.calls.append(args)
        ret=0;out=""
        a=args[1:]
        if self.fail and a[:len(self.fail)]==self.fail:
            ret=1
        elif a[:3]==["-4","route","get"]:
            out=a[3]+" via 192.168.1.1 dev eth0 src 192.168.1.176"
        elif a[:4]==["-4","route","show","exact"]:
            out="\n".join(" ".join(x) for x in self.routes if x[0]==a[4])
        elif a[:3]==["-4","route","add"]:
            self.routes.add(tuple(a[3:]))
        elif a[:3]==["-4","route","del"]:
            self.routes.remove(tuple(a[3:]))
        elif a[:2]==["link","add"]:
            (self.net/WG).mkdir()
            (self.net/WG/"ifalias").write_text("")
        elif a[:4]==["link","set","dev",WG] and a[4]=="alias":
            (self.net/WG/"ifalias").write_text(a[5])
        elif a[:2]==["link","del"]:
            (self.net/WG/"ifalias").unlink(missing_ok=True)
            (self.net/WG).rmdir()
            self.routes={x for x in self.routes if WG not in x}
        elif a[0]=="setconf":
            p=Path(a[2])
            self.setconf=p.read_text()
            assert p.stat().st_mode & 0o777==0o600
        elif a==["show",WG,"latest-handshakes"]:
            out=f"{PUBLIC}\t{self.handshake}\n"
        return SimpleNamespace(returncode=ret,stdout=out,stderr="potentially secret diagnostic")

class WireGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.net=self.root/"net";self.net.mkdir()
        self.kernel=FakeKernel(self.net)
        self.wg=WireGuardController(self.root,self.kernel,self.net)

    def test_import_private_and_validated(self):
        name=import_profile(self.root,"cz206",PROFILE)
        self.assertEqual(name,"cz206.nordvpn.com")
        self.assertEqual(profile_names(self.root),[name])
        self.assertEqual(load_profile(self.root,name)["address"],"10.5.0.2/32")
        self.assertEqual((self.root/"wireguard"/(name+".conf")).stat().st_mode & 0o777,0o600)

    def test_reject_unsafe_and_invalid(self):
        for bad in (PROFILE.replace("[Peer]","PostUp = rm -rf /\n[Peer]"),
                    PROFILE.replace("0.0.0.0/0, ::/0","10.0.0.0/8"),
                    PROFILE.replace(PRIVATE,"bad"),
                    PROFILE.replace("187.14.122.1","192.168.1.1"),
                    PROFILE+"\n[Peer]\nPublicKey = "+PUBLIC):
            with self.subTest(bad=bad[:20]), self.assertRaises(ValueError):
                parse(bad)

    def test_cached_endpoint_without_dns(self):
        cfg=parse(PROFILE.replace("187.14.122.1","cz206.nordvpn.com"))
        with patch("resources.lib.wireguard.socket.getaddrinfo") as resolve:
            self.assertEqual(pin_endpoint(cfg,[["187.14.122.1",51820,"udp"]]),"187.14.122.1")
            resolve.assert_not_called()
        with self.assertRaises(ValueError):
            pin_endpoint(parse(PROFILE),[["187.14.122.2",51820,"udp"]])

    def test_full_lifecycle_handshake_and_routes(self):
        self.wg.start(parse(PROFILE),"187.14.122.1","eth0")
        self.assertTrue(self.wg.running())
        self.assertEqual(len(self.kernel.routes),3)
        self.assertIn("AllowedIPs = 0.0.0.0/0",self.kernel.setconf)
        self.assertNotIn("::/0",self.kernel.setconf)
        self.assertNotIn(PRIVATE,str(self.kernel.calls))
        self.assertFalse((self.root/"wireguard-active.conf").exists())
        self.assertIsNone(self.wg.status())
        self.kernel.handshake=int(time.time())
        self.assertEqual(self.wg.status()["tunnel_ip"],"10.5.0.2")
        self.kernel.handshake=int(time.time())-200
        self.assertIsNone(self.wg.status())
        self.wg.stop()
        self.assertFalse(self.wg.running())
        self.assertFalse(self.kernel.routes)
        self.assertFalse(self.wg.marker.exists())

    def test_busybox_ip_without_alias_support(self):
        self.kernel.fail=["link","set","dev",WG,"alias"]
        self.wg.start(parse(PROFILE),"187.14.122.1","eth0")
        self.assertEqual((self.net/WG/"ifalias").read_text().strip(),ALIAS)
        self.assertTrue(self.wg.running())
        self.assertFalse(any("alias" in call for call in self.kernel.calls))
        self.wg.stop()
        self.assertFalse(self.kernel.routes)

    def test_sysfs_unavailable_falls_back_to_ip_alias(self):
        original=Path.write_text
        def write(path,data,*args,**kw):
            if path.name=="ifalias" and data==ALIAS+"\n":
                raise OSError("read only")
            return original(path,data,*args,**kw)
        with patch.object(Path,"write_text",write):
            self.wg.start(parse(PROFILE),"187.14.122.1","eth0")
        self.assertTrue(self.wg.owns())
        self.assertTrue(any("alias" in call for call in self.kernel.calls))
        self.wg.stop()

    def test_both_alias_methods_fail_and_cleanup(self):
        original=Path.write_text
        def write(path,data,*args,**kw):
            if path.name=="ifalias" and data==ALIAS+"\n":
                raise OSError("read only")
            return original(path,data,*args,**kw)
        self.kernel.fail=["link","set","dev",WG,"alias"]
        with patch.object(Path,"write_text",write), self.assertRaises(RuntimeError):
            self.wg.start(parse(PROFILE),"187.14.122.1","eth0")
        self.assertFalse((self.net/WG).exists())
        self.assertFalse(self.kernel.routes)
        self.assertFalse(self.wg.marker.exists())

    def test_partial_failure_cleans_own_routes(self):
        self.kernel.fail=["setconf"]
        with self.assertRaisesRegex(RuntimeError,"WireGuard wg setconf failed"):
            self.wg.start(parse(PROFILE),"187.14.122.1","eth0")
        self.assertFalse(self.kernel.routes)
        self.assertFalse((self.net/WG).exists())
        self.assertFalse((self.root/"wireguard-active.conf").exists())

    def test_foreign_interface_not_deleted(self):
        (self.net/WG).mkdir()
        (self.net/WG/"ifalias").write_text("foreign")
        with self.assertRaises(RuntimeError):
            self.wg.recover()
        self.assertTrue((self.net/WG).exists())
        self.assertFalse(self.kernel.calls)

    def test_recover_after_service_restart(self):
        self.wg.start(parse(PROFILE),"187.14.122.1","eth0")
        other=WireGuardController(self.root,self.kernel,self.net)
        other.recover()
        self.assertFalse(self.kernel.routes)
        self.assertFalse((self.net/WG).exists())

    def test_rules_use_only_selected_interface(self):
        p=plans(effective({"kill_switch":True}),[("187.14.122.1",51820,"udp")],[("wlan0","192.168.1.0/24")],WG)
        allrules=str(p)
        self.assertIn("wgvpnconn",allrules)
        self.assertNotIn("tunvpnconn",allrules)
        self.assertIn("-d 187.14.122.1/32 -p udp --dport 51820 -j RETURN",allrules)
        self.assertIn("-o wlan0 -d 192.168.1.0/24 -j RETURN",allrules)
        self.assertIn("DROP",allrules)
        self.assertIn("MASQUERADE",allrules)
