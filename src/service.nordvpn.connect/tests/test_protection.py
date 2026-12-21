import sys,tempfile,unittest,shlex
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from resources.lib.protection import Firewall,ProtectionError,effective,plans,local_networks,pin_config,TUN,DNS
from resources.lib.metrics import Traffic,speed_test,DOWN,UP
from test_core import PROFILE

class FakeNetfilter:
    def __init__(self):
        self.tables={}
        self.calls=[]
        self.fail_table=None
        self.fail_delete_table=None
    def __call__(self,args,input=None,**kwargs):
        self.calls.append((args,input))
        tool=args[0].removesuffix("-restore")
        if args[0].endswith("-restore"):
            assert "--noflush" in args
            table=input.splitlines()[0][1:]
            if self.fail_table==(tool,table):
                return SimpleNamespace(returncode=1,stdout="",stderr="simulated failure")
            chains=self.tables.setdefault((tool,table),{})
            for line in input.splitlines()[1:]:
                if line.startswith(":"):
                    name=line.split()[0][1:]
                    chains[name]=[]
                elif line.startswith("-"):
                    op,chain,*rule=shlex.split(line)
                    entries=chains.setdefault(chain,[])
                    if op=="-I":
                        assert rule.pop(0)=="1"
                        entries.insert(0," ".join(rule))
                    elif op=="-A":
                        entries.append(" ".join(rule))
                    elif op=="-D":
                        entries.remove(" ".join(rule))
            return SimpleNamespace(returncode=0,stdout="",stderr="")
        table=args[args.index("-t")+1]
        chains=self.tables.setdefault((tool,table),{})
        op,chain,*rule=args[args.index("-t")+2:]
        if op=="-S":
            if chain not in chains and chain not in ("OUTPUT","FORWARD","POSTROUTING"):
                return SimpleNamespace(returncode=1,stdout="",stderr="missing chain")
            return SimpleNamespace(returncode=0,stdout="\n".join(f"-A {chain} {x}" for x in chains.get(chain,[])),stderr="")
        if op=="-D":
            if self.fail_delete_table==(tool,table):
                return SimpleNamespace(returncode=1,stdout="",stderr="simulated deletion failure")
            chains[chain].remove(" ".join(rule))
        elif op=="-F":
            chains[chain]=[]
        elif op=="-X":
            del chains[chain]
        return SimpleNamespace(returncode=0,stdout="",stderr="")

class ProtectionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.fake=FakeNetfilter()
        self.exe=patch.object(Firewall,"executable",side_effect=lambda name:name)
        self.exe.start(); self.addCleanup(self.exe.stop)
        self.fw=Firewall(self.root,self.fake)
        self.opts=effective({"kill_switch":True})
        self.endpoints=[("217.138.199.11",1231,"udp")]
        self.lans=[("eth0","192.168.1.0/24"),("docker0","172.17.0.0/16")]

    def test_dependencies(self):
        self.assertEqual(effective({}),{"kill":False,"dns":False,"ipv6":False})
        self.assertEqual(self.opts,{"kill":True,"dns":True,"ipv6":True})
        self.assertEqual(effective({"dns_protection":True}),{"kill":False,"dns":True,"ipv6":True})

    def test_rules_lan_and_dns_order(self):
        p=plans(self.opts,self.endpoints,self.lans)
        out=p[("iptables","filter")]["VC110_OUT"]
        self.assertIn("-d 217.138.199.11/32 -p udp --dport 1231 -j RETURN",out)
        self.assertIn("-o eth0 -d 192.168.1.0/24 -j RETURN",out)
        self.assertIn("-o docker0 -d 172.17.0.0/16 -j RETURN",out)
        self.assertLess(out.index("-p udp --dport 53 -j DROP"),out.index("-o eth0 -d 192.168.1.0/24 -j RETURN"))
        self.assertEqual(out[-1],"-j DROP")
        self.assertNotIn("--ctstate ESTABLISHED",str(out))
        self.assertEqual(p[("ip6tables","filter")]["VC1106_OUT"][-1],"-j DROP")
        self.assertIn("DNAT",str(p[("iptables","nat")]))
        self.assertIn("MASQUERADE",str(p[("iptables","nat")]))

    def test_dns_final_egress_guard_and_order(self):
        p=plans(self.opts,self.endpoints,self.lans)
        keys=list(p)
        self.assertLess(keys.index(("iptables","mangle")),keys.index(("iptables","filter")))
        self.assertLess(keys.index(("iptables","filter")),keys.index(("iptables","nat")))
        out=p[("iptables","filter")]["VC110_OUT"]
        fwd=p[("iptables","filter")]["VC110_FWD"]
        guard=p[("iptables","mangle")]["VC110_DNS_EGRESS"]
        for proto in ("udp","tcp"):
            drop=f"-p {proto} --dport 53 -j DROP"
            for server in DNS:
                allow=f"-d {server}/32 -p {proto} --dport 53 -j RETURN"
                strict=f"-o {TUN} "+allow
                self.assertLess(out.index(allow),out.index(drop))
                self.assertLess(fwd.index(strict),fwd.index(drop))
                self.assertLess(guard.index(strict),guard.index(drop))
                self.assertNotIn(allow,guard)
            self.assertIn(f"! -o {TUN} -p {proto} --dport 853 -j DROP",guard)
        self.assertEqual(guard[0],"-o lo -j RETURN")
        self.assertEqual(guard[-1],"-j RETURN")

    def test_guard_lifecycle_and_cleanup_failure(self):
        self.fw.arm(self.opts,self.endpoints,self.lans,{"host":"de123"},"cfg")
        installs=[payload.splitlines()[0] for _,payload in self.fake.calls if payload]
        self.assertEqual(installs,["*filter","*mangle","*filter","*nat"])
        guard=self.fake.tables[("iptables","mangle")]
        self.assertEqual(guard["POSTROUTING"],["-j VC110_DNS_EGRESS"])
        self.fake.fail_delete_table=("iptables","filter")
        with self.assertRaises(ProtectionError):
            self.fw.release()
        self.assertEqual(guard["POSTROUTING"],["-j VC110_DNS_EGRESS"])
        self.assertTrue(self.fw.marker.exists())
        self.fake.fail_delete_table=None
        self.fw.release()
        self.assertEqual(guard["POSTROUTING"],[])
        self.assertFalse(self.fw.marker.exists())

    def test_dns_only_does_not_drop_other_ipv4(self):
        p=plans(effective({"dns_protection":True}),[],[])
        self.assertEqual(p[("iptables","filter")]["VC110_OUT"][-1],"-j RETURN")

    def test_ipv6_only(self):
        self.assertEqual(set(plans(effective({"ipv6_protection":True}),[],[])),{("ip6tables","filter")})

    def test_local_routes_no_default_or_routed_networks(self):
        route=self.root/"route"
        route.write_text("Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
          "eth0 0001A8C0 00000000 0001 0 0 0 00FFFFFF\n"
          "docker0 000011AC 00000000 0001 0 0 0 0000FFFF\n"
          "eth0 00000000 0101A8C0 0003 0 0 0 00000000\n"
          "eth0 0000020A 0101A8C0 0003 0 0 0 00FFFFFF\n"
          "tunvpnconn 0000640A 00000000 0001 0 0 0 00FFFFFF\n")
        self.assertEqual(local_networks(route),self.lans[::-1])

    def test_profile_pin_ports_and_cached_host(self):
        raw=PROFILE.replace("203.0.113.20","217.138.199.11").replace("1194","1231")
        config,ep=pin_config(raw,"de123.nordvpn.com","udp")
        self.assertEqual(ep,self.endpoints)
        self.assertIn(f"dev {TUN}",config)
        hostraw=raw.replace("217.138.199.11","de123.nordvpn.com")
        with patch("resources.lib.protection.socket.getaddrinfo") as lookup:
            config,ep=pin_config(hostraw,"de123.nordvpn.com","udp",self.endpoints)
            lookup.assert_not_called()
        self.assertIn("remote 217.138.199.11 1231",config)

    def test_firewall_apply_rearm_cleanup_keeps_other_rules(self):
        chains=self.fake.tables.setdefault(("iptables","filter"),{})
        chains["OUTPUT"]=["-j EXISTING"]
        chains["EXISTING"]=["-j RETURN"]
        self.fw.arm(self.opts,self.endpoints,self.lans,{"host":"de123"},"config")
        self.assertTrue(self.fw.verify())
        self.fw.arm(self.opts,self.endpoints,self.lans,{"host":"de123"},"config")
        self.assertEqual(chains["OUTPUT"],["-j VC110_OUT","-j EXISTING"])
        self.assertTrue(self.fw.verify())
        self.fw.release()
        self.assertEqual(chains["OUTPUT"],["-j EXISTING"])
        self.assertEqual(chains["EXISTING"],["-j RETURN"])
        self.assertFalse(self.fw.marker.exists())

    def test_firewall_verification_fails_on_changed_hook(self):
        self.fw.arm(self.opts,self.endpoints,self.lans,{"host":"de123"},"cfg")
        self.fake.tables[("iptables","filter")]["OUTPUT"].insert(0,"-j ACCEPT")
        self.assertFalse(self.fw.verify())

    def test_partial_apply_can_be_released(self):
        self.fake.fail_table=("iptables","nat")
        with self.assertRaises(ProtectionError):
            self.fw.arm(self.opts,self.endpoints,self.lans,{"host":"de123"},"cfg")
        self.assertTrue(self.fw.marker.exists())
        self.fw.release()
        self.assertFalse(self.fw.marker.exists())

class TrafficTests(unittest.TestCase):
    def test_rates_and_reset(self):
        t=Traffic()
        self.assertEqual(t.sample((100,200),10)["rx_bytes"],0)
        data=t.sample((1100,2200),12)
        self.assertEqual(data["rx_bytes"],1000)
        self.assertEqual(data["tx_bps"],8000)
        self.assertEqual(t.sample((1,1),13)["rx_bytes"],0)
        t.reset()
        self.assertEqual(t.sample((900,900),14)["rx_bytes"],0)

    def test_speed_bounded_bytes_and_result(self):
        class Response:
            status=200
            def __init__(self,n):self.n=n
            def read(self,size):
                amount=min(self.n,size);self.n-=amount
                return b"x"*amount
        class Connection:
            def __init__(self,address):self.address=address
            def request(self,method,path,body=None,headers=None):
                self.n=DOWN if method=="GET" else 0
                if method=="POST": assert len(body)==UP
            def getresponse(self):return Response(self.n)
            def close(self):pass
        result=speed_test("10.100.0.2",connection=Connection)
        self.assertGreater(result["download"],0)
        self.assertGreater(result["upload"],0)

if __name__=="__main__":unittest.main()
