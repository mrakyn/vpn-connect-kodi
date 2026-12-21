"""Session-scoped netfilter protection. Only private chains, no global flush.
Rules are generated from validated numeric addresses and applied without a shell.
"""
import ipaddress
import re
import shutil
import shlex
import socket
import subprocess
from pathlib import Path
from .profile import prepare
from .storage import atomic_json, read_json

TUN = "tunvpnconn"
DNS = ("103.86.96.100", "103.86.99.100")
CHAINS = {
    ("ip6tables", "filter"): (("OUTPUT", "VC1106_OUT"), ("FORWARD", "VC1106_FWD")),
    ("iptables", "mangle"): (("POSTROUTING", "VC110_DNS_EGRESS"),),
    ("iptables", "filter"): (("OUTPUT", "VC110_OUT"), ("FORWARD", "VC110_FWD")),
    ("iptables", "nat"): (("OUTPUT", "VC110_DNS"), ("POSTROUTING", "VC110_SNAT")),
}
IFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}\Z")
LAN_RANGES = tuple(ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16"))


class ProtectionError(RuntimeError):
    pass


def effective(prefs):
    kill = bool(prefs.get("kill_switch"))
    dns = bool(prefs.get("dns_protection")) or kill
    return {"kill": kill, "dns": dns, "ipv6": bool(prefs.get("ipv6_protection")) or dns}


def local_networks(route_file=Path("/proc/net/route")):
    """Discover only directly attached private IPv4 networks, not routed Internet."""
    result = set()
    try:
        lines = route_file.read_text().splitlines()[1:]
    except OSError:
        return []
    for line in lines:
        cols = line.split()
        if len(cols) < 8:
            continue
        iface = cols[0]
        if not IFACE.fullmatch(iface) or iface.startswith(("tun","tap","wg","veth")) or iface == "lo":
            continue
        try:
            if int(cols[3], 16) & 1 == 0 or int(cols[3], 16) & 0x200 or cols[2] != "00000000":
                continue
            if cols[7] == "00000000":
                continue
            dest = str(ipaddress.IPv4Address(bytes.fromhex(cols[1])[::-1]))
            mask = str(ipaddress.IPv4Address(bytes.fromhex(cols[7])[::-1]))
            network = ipaddress.IPv4Network((dest, mask), strict=False)
            if not any(network.subnet_of(block) for block in LAN_RANGES):
                continue
            result.add((iface, str(network)))
        except (ValueError, TypeError):
            continue
    return sorted(result)


def pin_config(raw, host, proto, cached_endpoints=None):
    """Sanitize a provider config, resolve its own remotes before arming.
    No plaintext DNS bootstrap is permitted after protection is armed.
    """
    output = []
    endpoints = set()
    for line in prepare(raw, host, proto).splitlines():
        if not line.startswith("remote "):
            output.append(line)
            continue
        _, server, port = line.split()
        try:
            addresses = [str(ipaddress.IPv4Address(server))]
        except ValueError:
            if cached_endpoints is not None:
                addresses=sorted({str(ipaddress.IPv4Address(row[0])) for row in cached_endpoints
                                  if len(row)==3 and int(row[1])==int(port) and row[2]==proto})
                if not addresses:
                    raise ProtectionError("Cached VPN endpoint missing; disconnect to refresh")
            else:
                try:
                    addresses = sorted({str(ipaddress.IPv4Address(row[4][0]))
                                        for row in socket.getaddrinfo(server,int(port),socket.AF_INET,
                                        socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)})
                except OSError as exc:
                    raise ProtectionError("VPN endpoint DNS resolution failed") from exc
        for address in addresses:
            ip = ipaddress.IPv4Address(address)
            if not ip.is_global:
                raise ProtectionError("VPN endpoint must be a public IPv4 address")
            endpoints.add((address,int(port),proto))
            output.append(f"remote {address} {int(port)}")
    if not endpoints or len(endpoints)>32:
        raise ProtectionError("Invalid VPN endpoint list")
    return "\n".join(output)+"\n", sorted(endpoints)


def plans(opts, endpoints, lans, tunnel=TUN):
    if tunnel not in (TUN, "wgvpnconn"):
        raise ProtectionError("Invalid VPN tunnel interface")
    result = {}
    if opts["ipv6"]:
        result[("ip6tables","filter")] = {
            "VC1106_OUT": ["-o lo -j RETURN", "-j DROP"],
            "VC1106_FWD": ["-j DROP"],
        }
    if opts["dns"]:
        # OUTPUT may still expose the pre-DNAT output interface. Enforce
        # the actual egress after rerouting, before source NAT.
        egress = ["-o lo -j RETURN"]
        for proto in ("udp", "tcp"):
            for server in DNS:
                egress.append(f"-o {tunnel} -d {server}/32 -p {proto} --dport 53 -j RETURN")
            egress.extend([f"-p {proto} --dport 53 -j DROP",
                           f"! -o {tunnel} -p {proto} --dport 853 -j DROP"])
        egress.append("-j RETURN")
        result[("iptables", "mangle")] = {"VC110_DNS_EGRESS": egress}
    if opts["kill"] or opts["dns"]:
        out = ["-o lo -j RETURN"]
        forward = []
        if opts["dns"]:
            for rules in (out, forward):
                # Only host OUTPUT needs a pre-reroute exception. The
                # POSTROUTING guard is installed before this rule.
                iface = "" if rules is out else f"-o {tunnel} "
                for proto in ("udp","tcp"):
                    for server in DNS:
                        rules.append(f"{iface}-d {server}/32 -p {proto} --dport 53 -j RETURN")
                    rules += [f"-p {proto} --dport 53 -j DROP",
                              f"! -o {tunnel} -p {proto} --dport 853 -j DROP"]
        if opts["kill"]:
            out += [f"-o {tunnel} -j RETURN", "-p udp --sport 68 --dport 67 -j RETURN"]
            forward += [f"-o {tunnel} -j RETURN",f"-i {tunnel} -j RETURN"]
            for address, port, proto in endpoints:
                addr = str(ipaddress.IPv4Address(address))
                if not ipaddress.IPv4Address(addr).is_global or proto not in ("udp","tcp") or not 1<=int(port)<=65535:
                    raise ProtectionError("Invalid endpoint")
                out.append(f"-d {addr}/32 -p {proto} --dport {int(port)} -j RETURN")
            for iface, network in lans:
                net = ipaddress.IPv4Network(network)
                if not IFACE.fullmatch(iface) or not any(net.subnet_of(n) for n in LAN_RANGES):
                    raise ProtectionError("Invalid local network")
                rule=f"-o {iface} -d {net} -j RETURN"
                out.append(rule)
                forward.append(rule)
                if iface.startswith(("eth","en","wl","br","bond","usb")):
                    for m in ("224.0.0.251/32","239.255.255.250/32"):
                        out.append(f"-o {iface} -d {m} -p udp -j RETURN")
            out.append("-j DROP")
            forward.append("-j DROP")
        else:
            out.append("-j RETURN")
            forward.append("-j RETURN")
        result[("iptables","filter")] = {"VC110_OUT":out,"VC110_FWD":forward}
    if opts["dns"]:
        # Rewrite conventional host DNS without changing ConnMan or resolv.conf.
        # Loopback resolver queries remain local; its outbound queries are rewritten.
        dnat=[]; snat=[]
        for proto in ("udp","tcp"):
            for server in DNS:
                dnat.append(f"-d {server}/32 -p {proto} --dport 53 -j RETURN")
                snat.append(f"-o {tunnel} -d {server}/32 -p {proto} --dport 53 -j MASQUERADE")
            dnat.append(f"! -d 127.0.0.0/8 -p {proto} --dport 53 -j DNAT --to-destination {DNS[0]}:53")
        result[("iptables","nat")] = {"VC110_DNS":dnat,"VC110_SNAT":snat}
    return result


def canonical_rule(rule):
    """Compare only our simple rule grammar, independently of iptables -S
    option ordering and its implicit tcp/udp match module. Unknown options
    and duplicate fields never compare equal to our generated rules.
    """
    args=shlex.split(rule)
    fields={}
    negate=False
    while args:
        token=args.pop(0)
        if token=="!":
            if negate:
                raise ValueError("duplicate negation")
            negate=True
            continue
        if token not in ("-o","-i","-d","-p","-m","--sport","--dport","-j","--to-destination") or not args or token in fields:
            raise ValueError("unsupported or duplicate firewall field")
        value=args.pop(0)
        if token=="-d":
            value=str(ipaddress.ip_network(value,strict=False))
        fields[token]=(negate,value)
        negate=False
    if negate:
        raise ValueError("dangling negation")
    if "-m" in fields:
        if fields["-m"]!=fields.get("-p") or fields["-m"][1] not in ("tcp","udp"):
            raise ValueError("unexpected match module")
        del fields["-m"]
    return fields


class Firewall:
    def __init__(self,root,runner=subprocess.run):
        self.root=Path(root)
        self.marker=self.root/"protection.json"
        self.runner=runner
        self.record=read_json(self.marker,{}) or {}
        self.snapshot={}
        self.wanted={}
        self.options=self.record.get("options",{"kill":False,"dns":False,"ipv6":False})
        self.active=bool(self.record)

    @staticmethod
    def executable(name):
        for path in (shutil.which(name), "/usr/sbin/"+name,"/sbin/"+name,"/usr/bin/"+name):
            if path and Path(path).is_file():
                return path
        raise ProtectionError("Missing "+name)

    def invoke(self,name,args,data=None,allow_failure=False):
        try:
            result=self.runner([self.executable(name),"-w","3",*args],input=data,
                               text=True,capture_output=True,timeout=8,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise ProtectionError(name+" unavailable") from exc
        if result.returncode and not allow_failure:
            raise ProtectionError(name+" rejected firewall rules: "+result.stderr.strip()[:160])
        return result

    def rules(self,tool,table,chain):
        return self.invoke(tool,["-t",table,"-S",chain]).stdout.splitlines()

    def install(self,tool,table,rules):
        lines=["*"+table]
        for chain in rules:
            lines.append(":"+chain+" - [0:0]")
        for base,chain in CHAINS[(tool,table)]:
            if chain not in rules:
                continue
            existing=self.rules(tool,table,base)
            # Remove exact old jumps atomically, reinsert at first position.
            for line in existing:
                if line==f"-A {base} -j {chain}":
                    lines.append(f"-D {base} -j {chain}")
            lines.append(f"-I {base} 1 -j {chain}")
            lines.extend(f"-A {chain} {rule}" for rule in rules[chain])
        lines.append("COMMIT")
        self.invoke(tool+"-restore",["--noflush"],"\n".join(lines)+"\n")
        for base,chain in CHAINS[(tool,table)]:
            if chain in rules:
                actual=[x for x in self.rules(tool,table,base) if x.startswith("-A ")]
                if not actual or actual[0]!=f"-A {base} -j {chain}":
                    raise ProtectionError("Firewall hook not first: "+base)
                # The expected state is the generated plan, never the observed rules.
                self.snapshot[(tool,table,chain)] = list(rules[chain])

    def arm(self,opts,endpoints,lans,target,config):
        if not any(opts.values()):
            return
        wanted=plans(opts,endpoints,lans,"wgvpnconn" if target.get("protocol")=="wireguard" else TUN)
        self.wanted=wanted
        # Preflight every required tool before any changes.
        for tool,table in wanted:
            self.executable(tool);self.executable(tool+"-restore")
            for base,_ in CHAINS[(tool,table)]:
                self.rules(tool,table,base)
        previous=self.record.get("tables",[])
        atomic_json(self.marker,{"options":opts,"tables":[key for key in CHAINS if key in {tuple(t) for t in previous}|set(wanted)],
                                 "target":target,"endpoints":endpoints})
        self.record=read_json(self.marker,{})
        self.active=True
        self.options=opts
        self.snapshot={}
        # IPv6 first, final DNS egress guard before IPv4 filter, NAT last.
        # Release in reverse order. Never flush unrelated chains.
        for (tool,table),rules in wanted.items():
            self.install(tool,table,rules)
        if not self.verify():
            raise ProtectionError("Firewall verification failed")

    def verify(self):
        if not self.active or not self.wanted:
            return False
        for (tool,table),rules in self.wanted.items():
            for base,chain in CHAINS[(tool,table)]:
                if chain not in rules:
                    continue
                actual=[x for x in self.rules(tool,table,base) if x.startswith("-A ")]
                hook=f"-A {base} -j {chain}"
                if not actual or actual[0]!=hook or actual.count(hook)!=1:
                    return False
                prefix=f"-A {chain} "
                observed=self.rules(tool,table,chain)
                if observed and observed[0]==f"-N {chain}":
                    observed=observed[1:]
                try:
                    if any(not x.startswith(prefix) for x in observed):
                        return False
                    if [canonical_rule(x[len(prefix):]) for x in observed]!=[canonical_rule(x) for x in rules[chain]]:
                        return False
                except ValueError:
                    return False
        return True

    def repair(self):
        """Reapply the original desired plan without releasing any protection."""
        if not self.active or not self.wanted:
            return False
        try:
            for (tool,table),rules in self.wanted.items():
                self.install(tool,table,rules)
            if self.verify():
                return True
            raise ProtectionError("Firewall repair differs from intended rules")
        except ProtectionError:
            # Best-effort independent IPv4/IPv6 repair if another table fails.
            # Do not advertise a verified guard unless the entire plan matched.
            for (tool,table),rules in self.wanted.items():
                if table!="filter":
                    continue
                try:
                    fallback={c:list(rows) for c,rows in rules.items()}
                    if tool=="iptables":
                        tunnel="wgvpnconn" if self.record.get("target",{}).get("protocol")=="wireguard" else TUN
                        fallback["VC110_OUT"]=[f"-o {tunnel} "+row if row.startswith("-d ") and "--dport 53 -j RETURN" in row else row for row in fallback["VC110_OUT"]]
                    self.install(tool,table,fallback)
                except ProtectionError:
                    pass
            return False

    def release(self):
        if not self.active and not self.marker.exists():
            return
        tables=self.record.get("tables",[])
        failures=[]
        for item in reversed(tables):
            key=tuple(item)
            if key not in CHAINS:
                failures.append("unknown chain");break
            tool,table=key
            for base,chain in CHAINS[key]:
                try:
                    for line in self.rules(tool,table,base):
                        if line==f"-A {base} -j {chain}":
                            self.invoke(tool,["-t",table,"-D",base,"-j",chain])
                    existing=self.invoke(tool,["-t",table,"-S",chain],allow_failure=True)
                    if existing.returncode==0:
                        self.invoke(tool,["-t",table,"-F",chain])
                        self.invoke(tool,["-t",table,"-X",chain])
                except ProtectionError as exc:
                    failures.append(str(exc))
            # Do not remove the egress guard if filter cleanup failed.
            if failures:
                break
        if failures:
            raise ProtectionError("Firewall cleanup incomplete: "+failures[0])
        self.marker.unlink(missing_ok=True)
        self.active=False;self.record={};self.snapshot={};self.wanted={}
        self.options={"kill":False,"dns":False,"ipv6":False}
