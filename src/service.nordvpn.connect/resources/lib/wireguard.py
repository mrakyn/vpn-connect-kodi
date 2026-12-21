"""Private imported IPv4 WireGuard profiles and own-interface controller.

Never execute hooks from a config. Never expose private keys in argv or status.
"""
import base64
import ipaddress
import re
import socket
import subprocess
import time
from pathlib import Path
from .nord import hostname, NordError
from .storage import private_bytes, atomic_bytes, atomic_json, private_dir, read_json

WG = "wgvpnconn"
ALIAS = "vpn-connect-owned"
ROUTE_PROTO = "242"
ROUTE_METRIC = "42761"
MAX_FILE = 32768
IFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}\Z")
HOST_IN_FILENAME = re.compile(r"(?<![a-z0-9])([a-z]{2}[0-9]{1,6})(?:\.nordvpn\.com)?(?=[_.-]|$)", re.I)


def key(value):
    try:
        if len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError()
    except (ValueError, TypeError):
        raise ValueError("Invalid WireGuard key") from None
    return value


def parse(raw):
    """Allow only documented one-peer full-tunnel fields; never shell hooks."""
    if isinstance(raw, bytes):
        if len(raw) > MAX_FILE:
            raise ValueError("WireGuard profile too large")
        try:
            raw = raw.decode("utf-8-sig")
        except UnicodeError:
            raise ValueError("Invalid WireGuard profile encoding") from None
    if len(raw) > MAX_FILE or "\0" in raw:
        raise ValueError("Invalid WireGuard profile")
    sections = {}
    current = None
    allowed = {"interface": {"privatekey","address","dns","mtu","listenport"},
               "peer": {"publickey","presharedkey","allowedips","endpoint","persistentkeepalive"}}
    for line in raw.splitlines():
        line = line.split("#",1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].lower()
            if current not in allowed or current in sections:
                raise ValueError("Unsupported WireGuard section or multiple peers")
            sections[current] = {}
            continue
        name, sep, value = line.partition("=")
        name, value = name.strip().lower(), value.strip()
        if not sep or current is None or name not in allowed[current] or name in sections[current] or not value:
            raise ValueError("Unsupported or duplicate WireGuard option (hooks are not allowed)")
        sections[current][name] = value
    try:
        i, p = sections["interface"], sections["peer"]
        private, public = key(i["privatekey"]), key(p["publickey"])
        addresses = [ipaddress.ip_interface(x.strip()) for x in i["address"].split(",")]
        v4 = [x for x in addresses if x.version == 4]
        if len(v4) != 1 or not any(v4[0].ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")) or v4[0].network.prefixlen < 16:
            raise ValueError()
        allowed_ips = {str(ipaddress.ip_network(x.strip(), strict=True)) for x in p["allowedips"].split(",")}
        if "0.0.0.0/0" not in allowed_ips or allowed_ips - {"0.0.0.0/0","::/0"}:
            raise ValueError()
        endpoint, port = p["endpoint"].rsplit(":",1)
        try:
            addr = ipaddress.IPv4Address(endpoint)
            if not addr.is_global:
                raise ValueError()
            endpoint = str(addr)
        except ipaddress.AddressValueError:
            endpoint = hostname(endpoint)
        port = int(port)
        mtu = int(i.get("mtu","1420"))
        keepalive = int(p.get("persistentkeepalive","25")) or 25
        listen = int(i.get("listenport","0"))
        if not 1<=port<=65535 or not 1280<=mtu<=1500 or not 1<=keepalive<=120 or not 0<=listen<=65535:
            raise ValueError()
        psk = key(p["presharedkey"]) if "presharedkey" in p else None
    except (KeyError, ValueError, NordError, TypeError):
        raise ValueError("Invalid or unsupported WireGuard profile (one IPv4 full-tunnel peer required)") from None
    return dict(address=str(v4[0]), private=private, public=public, endpoint=endpoint, port=port,
                mtu=mtu, keepalive=keepalive, listen=listen, psk=psk)


def profile_dir(root):
    return private_dir(Path(root)/"wireguard")


def profile_names(root):
    names=[]
    for p in profile_dir(root).glob("*.conf"):
        try:
            name=hostname(p.stem)
            if name==p.stem:
                names.append(name)
        except NordError:
            continue
    return sorted(names)


def import_profile(root, name, raw):
    name=hostname(name)
    cfg=parse(raw)
    if cfg["endpoint"].endswith(".nordvpn.com"):  # DNS endpoint must agree with selected server.
        if cfg["endpoint"] != name:
            raise ValueError("WireGuard endpoint does not match server name")
    # Keep original content private, but only the parsed allow-list ever reaches wg.
    atomic_bytes(profile_dir(root)/(name+".conf"),raw if isinstance(raw,bytes) else raw.encode())
    return name


def load_profile(root, name):
    return parse(private_bytes(profile_dir(root)/(hostname(name)+".conf"),65536))


def pin_endpoint(cfg, cached=None):
    if cached is not None:
        if len(cached)!=1 or int(cached[0][1])!=cfg["port"] or cached[0][2]!="udp":
            raise ValueError("WireGuard endpoint cache mismatch")
        address=str(ipaddress.IPv4Address(cached[0][0]))
        try:
            literal=str(ipaddress.IPv4Address(cfg["endpoint"]))
        except ipaddress.AddressValueError:
            literal=None
        if literal is not None and address!=literal:
            raise ValueError("WireGuard endpoint cache mismatch")
    else:
        try:
            address=str(ipaddress.IPv4Address(cfg["endpoint"]))
        except ipaddress.AddressValueError:
            results=socket.getaddrinfo(cfg["endpoint"],cfg["port"],socket.AF_INET,socket.SOCK_DGRAM)
            address=next((str(ipaddress.IPv4Address(r[4][0])) for r in results
                          if ipaddress.IPv4Address(r[4][0]).is_global),None)
    if not address or not ipaddress.IPv4Address(address).is_global:
        raise ValueError("Invalid WireGuard endpoint")
    return address


class WireGuardController:
    def __init__(self,root,runner=subprocess.run,net=Path("/sys/class/net")):
        self.root=Path(root)
        self.runner=runner
        self.net=net
        self.marker=self.root/"wireguard-route.json"
        self.proc=None  # service uses this as an active-session sentinel
        self.cfg=None
        self.started=0
        self.detail="No WireGuard session"

    def run(self,tool,*args,allow=False):
        path={"ip":"/usr/sbin/ip","wg":"/usr/bin/wg"}[tool]
        try:
            result=self.runner([path,*args],capture_output=True,text=True,timeout=5,check=False)
        except (OSError,subprocess.TimeoutExpired):
            raise RuntimeError("WireGuard "+tool+" unavailable") from None
        if result.returncode and not allow:
            # wg setconf errors can echo key values: never include its stderr.
            if tool=="ip":
                words=list(args[1:] if args[0]=="-4" else args)
                action=" ".join(words[:2])
                detail=" ".join(result.stderr.split())[:140]
                raise RuntimeError("WireGuard ip "+action+" failed"+(": "+detail if detail else ""))
            raise RuntimeError("WireGuard "+tool+" "+args[0]+" failed")
        return result

    def owns(self):
        try:
            return (self.net/WG/"ifalias").read_text().strip()==ALIAS
        except OSError:
            return False

    def mark_owned(self):
        # LibreELEC 11 ships BusyBox ip, which cannot set an interface alias.
        # The kernel exposes the same attribute via sysfs. Verify it before
        # configuration so recovery never relies just on the interface name.
        try:
            (self.net/WG/"ifalias").write_text(ALIAS+"\n")
        except OSError:
            # Fallback for distributions with read-only sysfs and full iproute2.
            self.run("ip","link","set","dev",WG,"alias",ALIAS)
        if not self.owns():
            raise RuntimeError("WireGuard ownership alias could not be verified")

    def route_args(self,record):
        try:
            ip=str(ipaddress.IPv4Address(record["endpoint"]))
            dev=record["iface"]
            gw=record.get("gateway")
            if not ipaddress.IPv4Address(ip).is_global or not IFACE.fullmatch(dev) or dev.startswith(("wg","tun","tap","lo")):
                raise ValueError()
            via=["via",str(ipaddress.IPv4Address(gw))] if gw else []
            return [ip+"/32",*via,"dev",dev,"proto",ROUTE_PROTO,"metric",ROUTE_METRIC]
        except (ValueError,KeyError,TypeError):
            raise RuntimeError("Invalid WireGuard route recovery marker") from None

    def recover(self):
        if (self.net/WG).exists():
            if not self.owns():
                raise RuntimeError("WireGuard interface name already in use")
            self.run("ip","link","del","dev",WG)
        record=read_json(self.marker,None)
        if record:
            args=self.route_args(record)
            found=self.run("ip","-4","route","show","exact",args[0],"proto",ROUTE_PROTO).stdout
            if found.strip():
                self.run("ip","-4","route","del",*args)
            self.marker.unlink(missing_ok=True)
        (self.root/"wireguard-active.conf").unlink(missing_ok=True)
        self.proc=None
        self.cfg=None

    def stop(self):
        if self.proc is not None or self.marker.exists() or self.owns():
            self.recover()

    def start(self,cfg,endpoint,iface):
        self.stop()
        if (self.net/WG).exists() or (self.net/"tunvpnconn").exists():
            raise RuntimeError("Another VPN interface exists")
        if not iface or not IFACE.fullmatch(iface):
            raise RuntimeError("No IPv4 uplink for WireGuard")
        route=self.run("ip","-4","route","get",endpoint).stdout.split()
        if "dev" not in route or route[route.index("dev")+1]!=iface:
            raise RuntimeError("WireGuard endpoint is not routed via the active uplink")
        gateway=route[route.index("via")+1] if "via" in route else None
        # Never replace an existing host route, even if it is ours but untracked.
        if self.run("ip","-4","route","show","exact",endpoint+"/32").stdout.strip():
            raise RuntimeError("Existing route to WireGuard endpoint; disconnect other VPN first")
        if any(self.run("ip","-4","route","show","exact",prefix).stdout.strip() for prefix in ("0.0.0.0/1","128.0.0.0/1")):
            raise RuntimeError("Another split-default VPN route exists")
        record={"endpoint":endpoint,"iface":iface,"gateway":gateway}
        args=self.route_args(record)
        atomic_json(self.marker,record)
        created=False
        try:
            self.run("ip","-4","route","add",*args)
            self.run("ip","link","add","dev",WG,"type","wireguard")
            created=True
            self.mark_owned()
            lines=["[Interface]","PrivateKey = "+cfg["private"]]
            if cfg["listen"]:
                lines.append("ListenPort = "+str(cfg["listen"]))
            lines+=["[Peer]","PublicKey = "+cfg["public"]]
            if cfg["psk"]:
                lines.append("PresharedKey = "+cfg["psk"])
            lines+=["AllowedIPs = 0.0.0.0/0",f"Endpoint = {endpoint}:{cfg['port']}",
                    "PersistentKeepalive = "+str(cfg["keepalive"])]
            tmp=self.root/"wireguard-active.conf"
            atomic_bytes(tmp,("\n".join(lines)+"\n").encode())
            try:
                self.run("wg","setconf",WG,str(tmp))
            finally:
                tmp.unlink(missing_ok=True)
            self.run("ip","-4","addr","add",cfg["address"],"dev",WG)
            self.run("ip","link","set","dev",WG,"mtu",str(cfg["mtu"]),"up")
            for prefix in ("0.0.0.0/1","128.0.0.0/1"):
                self.run("ip","-4","route","add",prefix,"dev",WG)
            self.cfg=cfg
            self.started=int(time.time())
            self.proc=True
            self.detail="Waiting for WireGuard handshake"
        except Exception:
            if created and not self.owns():
                # This exact link was created by this invocation, before alias was set.
                self.run("ip","link","del","dev",WG)
            self.recover()
            raise

    def running(self):
        return self.proc is not None and self.owns()

    def status(self):
        if not self.running():
            return None
        result=self.run("wg","show",WG,"latest-handshakes",allow=True)
        if result.returncode:
            return None
        for line in result.stdout.splitlines():
            cols=line.split()
            if len(cols)==2 and cols[0]==self.cfg["public"]:
                try:
                    ts=int(cols[1])
                except ValueError:
                    continue
                age=int(time.time())-ts
                if ts and ts>=self.started-1 and 0<=age<=180:
                    self.detail="WireGuard latest handshake: "+str(age)+" s ago"
                    return {"state":"CONNECTED","detail":"SUCCESS","tunnel_ip":self.cfg["address"].split("/")[0]}
        self.detail="Waiting for fresh WireGuard handshake"
        return None

    def log_tail(self):
        return self.detail

    def auth_failed(self):
        return False
