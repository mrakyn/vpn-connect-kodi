"""Standalone copy is installed under /storage/.config/vpn-connect-boot."""
import sys
from resources.lib.always_on import BootGuard,DATA,OPTIONS
from resources.lib.protection import Firewall,CHAINS
from resources.lib.storage import private_dir,atomic_json

if __name__=='__main__':
    root=private_dir(DATA)
    boot=BootGuard(root)
    try:
        if sys.argv[1:]==['arm']:
            boot.arm(Firewall(root))
            # Firewall first. A clock problem must never release the guard.
            try:
                result=boot.restore_clock()
                print('VPN Connect boot clock:',result)
            except Exception as exc:
                print('VPN Connect boot clock: restoration failed:',str(exc)[:160],file=sys.stderr)
        elif sys.argv[1:]==['disable']:
            # Emergency recovery requires Kodi stopped first. Reconstruct our
            # chain ownership even if the add-on data marker was lost.
            boot.disable()
            atomic_json(root/'protection.json',{'options':OPTIONS,'tables':list(CHAINS)})
            Firewall(root).release()
            from resources.lib.storage import patch_settings
            patch_settings(root,autostart=False)
        else:
            raise RuntimeError('Use arm or disable')
    except Exception as exc:
        print('VPN Connect boot guard:',str(exc)[:240],file=sys.stderr)
        sys.exit(1)
