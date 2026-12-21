"""Integration test: run ONLY inside a newly created network namespace."""
import os
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch
if os.geteuid()!=0 or os.stat("/proc/self/ns/net").st_ino==os.stat("/proc/1/ns/net").st_ino:
    raise SystemExit("Requires root in isolated network namespace: sudo unshare -n ...")
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/service.nordvpn.connect"))
from resources.lib.protection import Firewall, effective

def legacy(name):
    exe=shutil.which(name.replace("tables","tables-legacy"))
    if not exe:
        raise RuntimeError("Legacy netfilter tool missing: "+name)
    return exe

with tempfile.TemporaryDirectory() as root,patch.object(Firewall,"executable",side_effect=legacy):
    fw=Firewall(root)
    opts=effective({"kill_switch":True})
    fw.arm(opts,[("1.1.1.1",51820,"udp")],[("eth0","192.168.1.0/24")],{"protocol":"wireguard"},None)
    assert fw.verify()
    fw.invoke("iptables",["-t","filter","-I","VC110_OUT","1","-j","RETURN"])
    assert not fw.verify()
    assert fw.repair()
    fw.invoke("iptables",["-t","filter","-I","OUTPUT","1","-j","ACCEPT"])
    assert not fw.verify()
    assert fw.repair()
    fw.release()
    assert fw.invoke("iptables",["-t","filter","-S","VC110_OUT"],allow_failure=True).returncode
    assert "-A OUTPUT -j ACCEPT" in fw.rules("iptables","filter","OUTPUT")
print("PASS real isolated legacy netfilter install, drift detection, repair and cleanup")
