import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree as ET
from resources.lib import bestserver, nord
from resources.lib.livegraph import LiveGraph, slots, chart_scale
from resources.lib.wireguard import import_profile

DE = {"id": 81, "code": "DE", "name": "Germany"}
CZ = {"id": 56, "code": "CZ", "name": "Czech Republic"}
K = base64.b64encode(b"a"*32).decode()
P = base64.b64encode(b"b"*32).decode()
Q = base64.b64encode(b"c"*32).decode()

def profile(host, public=P, endpoint=None):
    return f"[Interface]\nPrivateKey = {K}\nAddress = 10.5.0.2/16\n[Peer]\nPublicKey = {public}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint or host}:51820\n"

def server(host, load=10, public=P, station="1.1.1.1", group="legacy_standard", status="online", country=DE):
    return {"hostname":host,"station":station,"status":status,"load":load,
            "locations":[{"country":country}],
            "groups":[{"identifier":group}],
            "technologies":[{"identifier":"wireguard_udp","status":"online","metadata":[{"name":"public_key","value":public}]}]}

class BestServerTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)

    def test_imported_rank_and_reject_wrong_keys_and_special(self):
        for h in ["de1","de2","de3","de4","de5","de6"]:
            host=h+".nordvpn.com"
            import_profile(self.root,host,profile(host,endpoint="8.8.8.8" if h=="de6" else None))
        records=[server("de1.nordvpn.com",20),server("de2.nordvpn.com",8),
                 server("de3.nordvpn.com",0,public=Q),
                 server("de4.nordvpn.com",0,group="legacy_dedicated_ip"),
                 server("de5.nordvpn.com",0,status="offline"),
                 server("de6.nordvpn.com",0),server("de999.nordvpn.com",0)]
        with patch.object(nord,"fetch",return_value=json.dumps(records).encode()) as fetch:
            result=bestserver.candidates(self.root,[DE])
        self.assertEqual([x["host"] for x in result],["de2.nordvpn.com","de1.nordvpn.com"])
        self.assertIn("legacy_standard",fetch.call_args.args[0])
        self.assertNotIn(K,str(result))
        self.assertNotIn(P,str(result))

    def test_rank_cross_country(self):
        for host in ("de1.nordvpn.com","cz1.nordvpn.com"):
            import_profile(self.root,host,profile(host))
        rows=[[server("de1.nordvpn.com",15)], [server("cz1.nordvpn.com",3,country=CZ)]]
        with patch.object(nord,"fetch",side_effect=[json.dumps(x).encode() for x in rows]):
            result=bestserver.candidates(self.root,[DE,CZ])
        self.assertEqual(result[0]["host"],"cz1.nordvpn.com")

    def test_require_country_and_limit(self):
        for countries in ([],[DE]*9):
            with self.assertRaises(nord.NordError):
                bestserver.candidates(self.root,countries)

    def test_no_match_does_not_create_new_profile(self):
        with patch.object(nord,"fetch",return_value=json.dumps([server("de1.nordvpn.com")]).encode()):
            self.assertEqual(bestserver.candidates(self.root,[DE]),[])
        self.assertEqual(list((self.root/"wireguard").glob("*.conf")),[])

    def test_openvpn_standard_filter_preserves_provider_order(self):
        data=[server("de1.nordvpn.com",15),server("de2.nordvpn.com",3),server("de3.nordvpn.com",0,group="other")]
        for s in data:
            s["technologies"]=[{"identifier":"openvpn_udp","status":"online"}]
        with patch.object(nord,"fetch_json",return_value=data) as fetch:
            out=nord.recommendations("udp",81,20,standard=True)
        self.assertEqual([x["host"] for x in out],["de1.nordvpn.com","de2.nordvpn.com"])
        self.assertIn("legacy_standard",fetch.call_args.args[0])

class GraphTests(unittest.TestCase):
    def test_time_alignment_and_gap(self):
        g=LiveGraph()
        g.sample({"rx_bps":1000000,"tx_bps":100},100)
        g.sample({},101)
        g.sample({"rx_bps":2000000,"tx_bps":0},102)
        a=slots(g.snapshot(),102)
        self.assertEqual(len(a),60)
        self.assertEqual(a[-3:],[(1000000,100),None,(2000000,0)])
        self.assertEqual(chart_scale(a),2000000)
        self.assertEqual(slots(g.snapshot(),163),[None]*60)

    def test_bounded_and_reset(self):
        g=LiveGraph()
        for i in range(1000):
            g.sample({"rx_bps":i,"tx_bps":2*i},i)
        self.assertEqual(len(g.snapshot()),60)
        g.sample({"rx_bps":3,"tx_bps":4},999.1)
        self.assertEqual(len(g.snapshot()),60)
        self.assertEqual(g.snapshot()[-1],[999,3,4])
        g.reset()
        self.assertEqual(g.snapshot(),[])

    def test_no_nan_or_negative(self):
        g=LiveGraph()
        for v in (float("nan"),float("inf"),-1):
            g.sample({"rx_bps":v,"tx_bps":0},20)
        self.assertEqual(g.snapshot(),[])
        self.assertEqual(chart_scale([]),1000000)

    def test_xml_ids_and_geometry(self):
        root=ET.parse(Path(__file__).resolve().parents[1]/"resources/skins/Default/720p/traffic.xml")
        controls={int(c.get("id")):c for c in root.findall(".//control") if c.get("id")}
        for i in range(60):
            self.assertEqual(int(controls[300+i].findtext("posx")),152+i*17)
            self.assertEqual(int(controls[400+i].findtext("posx")),159+i*17)
        self.assertIn(209,controls)
