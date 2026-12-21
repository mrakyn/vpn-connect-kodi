import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from resources.lib.network import uplink, diagnostic_lines

class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.route=self.root/"route"
        self.sys=self.root/"sys"
        self.sys.mkdir()

    def routes(self, rows):
        self.route.write_text("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"+"\n".join(rows))

    def iface(self,name,carrier):
        folder=self.sys/name
        folder.mkdir(exist_ok=True)
        (folder/"carrier").write_text(str(carrier))

    def test_ethernet_up_with_def1_routes(self):
        self.iface("eth0",1)
        self.routes(["eth0 00000000 0101A8C0 0003 0 0 0 00000000 0 0 0",
                     "tun0 00000000 00000000 0001 0 0 0 00000080 0 0 0"])
        self.assertEqual(uplink(self.route,self.sys),(True,"eth0"))

    def test_cable_down_even_if_default_remains(self):
        self.iface("eth0",0)
        self.routes(["eth0 00000000 0101A8C0 0003 0 0 0 00000000 0 0 0"])
        self.assertEqual(uplink(self.route,self.sys),(False,""))

    def test_wifi_when_ethernet_down(self):
        self.iface("eth0",0)
        self.iface("wlan0",1)
        self.routes(["eth0 00000000 0101A8C0 0003 0 0 0 00000000 0 0 0",
                     "wlan0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0"])
        self.assertEqual(uplink(self.route,self.sys),(True,"wlan0"))

    def test_no_default_even_with_carrier(self):
        self.iface("eth0",1)
        self.routes(["eth0 0001A8C0 00000000 0001 0 0 0 00FFFFFF 0 0 0"])
        self.assertEqual(uplink(self.route,self.sys),(False,""))

    def test_unavailable_probe(self):
        self.assertEqual(uplink(self.route,self.sys),(None,""))

    def test_log_filter(self):
        sample="MANAGEMENT: CMD 'state'\nMANAGEMENT: Client connected from x\nInitialization Sequence Completed\nMANAGEMENT: Client disconnected\nAUTH_FAILED"
        self.assertEqual(diagnostic_lines(sample),"Initialization Sequence Completed\nAUTH_FAILED")

if __name__=="__main__":
    unittest.main()
