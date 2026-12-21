"""Opt-in LibreELEC pre-network guard; independent of Kodi add-on files at boot."""
import subprocess
import shlex
import time
import math
from pathlib import Path
from .storage import atomic_bytes, atomic_json, private_dir, read_json
from .protection import Firewall, ProtectionError, plans, local_networks
from .nord import hostname

HOME=Path('/storage/.config/vpn-connect-boot')
UNITS=Path('/storage/.config/system.d')
UNIT='vpn-connect-guard.service'
DATA=Path('/storage/.kodi/userdata/addon_data/service.nordvpn.connect')
OPTIONS={'kill':True,'dns':True,'ipv6':True}
CLOCK_INTERVAL=30
# An offline hint, not a trusted UTC service. Bounds reject corrupt values.
CLOCK_MIN=1577836800  # 2020-01-01 UTC
CLOCK_MAX=4102444800  # 2100-01-01 UTC

def clock_value(value):
    return value if type(value) is int and CLOCK_MIN<=value<CLOCK_MAX else None



def is_libreelec(path=Path('/etc/os-release')):
    """Parse only the ID assignment, without sourcing or executing the file."""
    try:
        ids = []
        for line in path.read_text(encoding='utf-8').splitlines():
            line = line.strip()
            if line.startswith('ID='):
                fields = shlex.split(line, comments=True, posix=True)
                if len(fields) != 1:
                    return False
                ids.append(fields[0][3:])
        return ids == ['libreelec']
    except (OSError, UnicodeError, ValueError):
        return False


def unit_text(home=HOME):
    return f'''[Unit]
Description=VPN Connect early firewall (opt-in)
DefaultDependencies=no
RequiresMountsFor=/storage
After=local-fs.target
Before=network-pre.target connman.service kodi.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 {home}/boot.py arm
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
RequiredBy=connman.service
'''


class BootGuard:
    def __init__(self,root,home=HOME,units=UNITS,runner=subprocess.run):
        self.root=Path(root); self.home=Path(home); self.units=Path(units); self.runner=runner
        self.spec=self.home/'guard.json'
        self.clock_file=self.home/'clock.json'
        self.unit=self.units/UNIT

    @property
    def enabled(self):
        # A partial installation must also prevent automatic release.
        return self.spec.exists() or self.unit.exists()

    def call(self,*args):
        try:
            r=self.runner(['systemctl',*args],capture_output=True,text=True,timeout=140,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise ProtectionError('Always-on: systemctl unavailable') from exc
        if r.returncode:
            raise ProtectionError('Always-on: systemctl '+args[0]+' failed: '+r.stderr.strip()[:120])
        return r.stdout.strip()

    def record(self):
        data=read_json(self.spec,None)
        if not isinstance(data,dict):
            raise ProtectionError('Always-on: missing boot configuration')
        try:
            target=data['target']; endpoints=data['endpoints']; lans=data['lans']
            proto=target['protocol']; host=target['host']
            if hostname(host)!=host or proto not in ('wireguard','udp','tcp') or not endpoints or len(endpoints)>32:
                raise ValueError('target')
            if any(row[2]!=('udp' if proto=='wireguard' else proto) for row in endpoints):
                raise ValueError('endpoint protocol')
            plans(OPTIONS,endpoints,lans,'wgvpnconn' if proto=='wireguard' else 'tunvpnconn')
        except (KeyError,TypeError,ValueError,IndexError) as exc:
            raise ProtectionError('Always-on: invalid boot configuration') from exc
        return data

    def platform_ok(self):
        return (self.root==DATA and Path('/usr/bin/python3').is_file()
                and is_libreelec())

    def saved_clock(self):
        data=read_json(self.clock_file,None)
        return clock_value(data.get('last_utc')) if isinstance(data,dict) else None

    def checkpoint_clock(self,force=False):
        """Call only from a verified live session or its orderly stop."""
        now=time.time()
        if not math.isfinite(now):
            raise ValueError('Invalid system time')
        current=clock_value(int(now))
        if current is None:
            raise ValueError('System time outside supported range')
        previous=self.saved_clock()
        if previous is not None and (current<=previous or (not force and current-previous<CLOCK_INTERVAL)):
            return previous
        atomic_json(self.clock_file,{'last_utc':current})
        return current

    def restore_clock(self):
        """Never move time backwards or add an estimate of powered-off time."""
        saved=self.saved_clock()
        if saved is None:
            return 'missing'
        now=time.time()
        if now>=saved:
            return 'unchanged'
        # +1s avoids reusing the last saved whole-second timestamp.
        time.clock_settime(time.CLOCK_REALTIME,saved+1)
        if time.time()<saved:
            raise RuntimeError('System clock restoration could not be verified')
        return 'restored'

    def install(self,guard,lans):
        if self.enabled:
            raise ProtectionError('Always-on already configured; disable first')
        if not self.platform_ok():
            raise ProtectionError('Always-on supported only on LibreELEC standard installation')
        if not guard.active or guard.options!=OPTIONS or not guard.verify():
            raise ProtectionError('Always-on requires verified Kill Switch and connected VPN')
        if not lans:
            raise ProtectionError('Always-on: no local network detected')
        target=guard.record['target']; endpoints=guard.record['endpoints']
        private_dir(self.home)
        self.checkpoint_clock(force=True)
        pkg=private_dir(self.home/'resources'/'lib')
        source=Path(__file__).parent
        for name in ('__init__.py','always_on.py','protection.py','profile.py','storage.py','nord.py'):
            atomic_bytes(pkg/name,(source/name).read_bytes())
        atomic_bytes(self.home/'resources'/'__init__.py',b'')
        atomic_bytes(self.home/'boot.py',(source.parents[1]/'boot_guard.py').read_bytes())
        atomic_json(self.spec,{'target':target,'endpoints':endpoints,'lans':lans})
        self.record()
        self.units.mkdir(parents=True,exist_ok=True)
        atomic_bytes(self.unit,unit_text(self.home).encode())
        self.unit.chmod(0o644)
        self.call('daemon-reload')
        self.call('enable',str(self.unit))
        # Refuse to claim success unless systemd sees the actual hard dependency.
        self.check_order()
        self.call('start',UNIT)
        self.call('is-active',UNIT)

    def check_order(self):
        self.call('is-enabled',UNIT)
        for prop in ('Requires','After'):
            if UNIT not in self.call('show','-p',prop,'--value','connman.service').split():
                raise ProtectionError('Always-on: ConnMan boot dependency not verified')

    def arm(self,guard,discover=False):
        data=self.record()
        lans=(local_networks() if discover else []) or data['lans']
        guard.arm(OPTIONS,data['endpoints'],lans,data['target'],None)
        if discover and lans!=data['lans']:
            atomic_json(self.spec,{**data,'lans':lans})

    def update_lans(self,lans):
        if lans:
            data=self.record()
            if data['lans']!=[list(x) for x in lans]:
                atomic_json(self.spec,{**data,'lans':lans})

    def disable(self):
        if not self.enabled:
            return
        if self.unit.exists():
            self.call('disable',UNIT)
            # Remove the hard dependency before stopping our unit. Otherwise
            # systemd can propagate its stop to ConnMan and sever SSH.
            self.call('daemon-reload')
            if UNIT in self.call('show','-p','Requires','--value','connman.service').split():
                raise ProtectionError('Always-on: ConnMan dependency still present')
            self.call('stop',UNIT) # no ExecStop: rules stay until explicit release
            self.unit.unlink()
            self.call('daemon-reload')
        self.spec.unlink(missing_ok=True)
        self.clock_file.unlink(missing_ok=True)
