"""Emergency local/SSH recovery: stop Kodi first, then execute this script."""
import sys
from pathlib import Path
from resources.lib.protection import Firewall, ProtectionError
from resources.lib.storage import patch_settings
from resources.lib.wireguard import WireGuardController
from resources.lib.always_on import BootGuard

if __name__=="__main__":
    if len(sys.argv)!=2:
        print("Usage: python3 recover_firewall.py /storage/.kodi/userdata/addon_data/service.nordvpn.connect")
        raise SystemExit(2)
    root=Path(sys.argv[1])
    if not root.is_dir():
        print("Add-on data directory not found.")
        raise SystemExit(2)
    try:
        BootGuard(root).disable()
        WireGuardController(root).recover()
        Firewall(root).release()
        patch_settings(root,kill_switch=False,dns_protection=False,ipv6_protection=False,autostart=False)
    except (ProtectionError,RuntimeError) as exc:
        print("Cleanup incomplete:",exc)
        raise SystemExit(1)
    print("Own protection rules released. Protection and automatic connect disabled.")
