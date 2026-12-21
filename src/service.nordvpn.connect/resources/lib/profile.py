"""Restrict a downloaded Nord profile to a small, auditable set of directives.
Never pass downloaded script/plugin/management/file-loading options to root OpenVPN.
"""
import ipaddress
import re
import shlex

ALLOWED = {
    "client", "pull", "nobind", "remote-random", "persist-key", "persist-tun",
    "tun-mtu", "tun-mtu-extra", "mssfix", "fast-io", "reneg-sec", "ping-timer-rem",
    "remote-cert-tls", "verify-x509-name", "auth", "cipher", "data-ciphers",
    "data-ciphers-fallback", "key-direction", "tls-version-min", "tls-cipher",
    "tls-ciphersuites", "auth-nocache", "explicit-exit-notify", "tls-client",
    "remote-cert-ku", "remote-cert-eku", "auth-retry", "mute-replay-warnings",
}
DROP = {"dev", "dev-type", "auth-user-pass", "verb", "mute", "resolv-retry",
        "ping", "ping-restart", "ping-exit", "connect-retry", "connect-retry-max",
        "connect-timeout", "redirect-gateway", "comp-lzo", "compress", "allow-compression"}
BLOCKS = {"ca", "tls-auth", "tls-crypt"}
SAFE_VALUE = re.compile(r"[A-Za-z0-9_.,:/=+@!%*-]+\Z")


def prepare(raw, host, proto):
    if len(raw) > 100_000 or "\x00" in raw:
        raise ValueError("Invalid profile size")
    if proto not in ("udp", "tcp"):
        raise ValueError("Invalid selected protocol")
    if not re.fullmatch(r"[a-z]{2}[0-9]{1,6}\.nordvpn\.com",host):
        raise ValueError("Invalid NordVPN hostname")
    compatible = {"udp", "udp4"} if proto == "udp" else {"tcp", "tcp4", "tcp-client", "tcp4-client"}
    result, block, seen, remotes, remote_tls = [], None, set(), 0, False
    declared_proto = False
    for original in raw.splitlines():
        line = original.strip()
        if block:
            if line == f"</{block}>":
                result.append(line)
                block = None
            else:
                if line.startswith("<") or len(line) > 4096:
                    raise ValueError("Invalid inline certificate/key")
                result.append(line)
            continue
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("<"):
            tag = line[1:-1]
            if line != f"<{tag}>" or tag not in BLOCKS or tag in seen:
                raise ValueError("Unsupported profile block")
            seen.add(tag)
            block = tag
            result.append(line)
            continue
        tokens = shlex.split(line, comments=True, posix=True)
        if not tokens:
            continue
        key, args = tokens[0], tokens[1:]
        if key == "proto":
            if len(args) != 1 or args[0] not in compatible:
                raise ValueError("Invalid profile protocol: must match " + proto.upper())
            declared_proto = True
            continue
        if key in DROP:
            if key in {"comp-lzo", "compress"} and args not in ([], ["no"], ["stub-v2"], ["stub"]):
                raise ValueError("Compression requested; refused")
            continue
        if key == "remote":
            if len(args) not in (2, 3):
                raise ValueError("Invalid remote")
            server, port = args[:2]
            try:
                ipaddress.IPv4Address(server)
            except ValueError:
                if server.lower() != host:
                    raise ValueError("Remote does not match NordVPN hostname")
            # Port assignments are made by NordVPN and can change. Keep the ports
            # from the HTTPS-authenticated profile; do not assume 1194/443.
            if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
                raise ValueError("Invalid remote port")
            if len(args) == 3 and args[2] not in compatible:
                raise ValueError("Invalid remote protocol: must match " + proto.upper())
            result.append(f"remote {server} {int(port)}")
            remotes += 1
            continue
        if key not in ALLOWED or any(not SAFE_VALUE.fullmatch(a) for a in args):
            raise ValueError("Unsupported OpenVPN directive: " + key[:60])
        if key == "remote-cert-tls":
            if args != ["server"]:
                raise ValueError("Server TLS verification required")
            remote_tls = True
        if key == "verify-x509-name":
            # Nord legacy profiles use default subject mode CN=host. Normalize
            # to the exact common name, never allow a prefix or arbitrary subject.
            if args not in ([host,"name"], ["CN="+host], ["CN="+host,"subject"]):
                raise ValueError("Unexpected server certificate name")
            continue
        if key == "tls-version-min":
            if args not in (["1.2"],["1.3"]):
                raise ValueError("Unsupported TLS minimum")
            if args==["1.3"]:
                seen.add("tls13")
            continue
        if key == "auth-retry":
            continue
        if key in ("remote-cert-ku","remote-cert-eku"):
            # Do not let a downloaded profile override remote-cert-tls server.
            raise ValueError("Custom certificate-use policy is unsupported")
        if key == "auth" and args not in (["SHA256"],["SHA384"],["SHA512"]):
            raise ValueError("Unsupported authentication digest")
        # TLS and data cipher policies intentionally avoid obsolete algorithms.
        if key in ("cipher", "data-ciphers", "data-ciphers-fallback"):
            if not args or any(c not in {"AES-256-CBC", "AES-128-CBC", "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"} for c in args[0].split(":")):
                raise ValueError("Unsupported cipher")
            continue
        result.append(" ".join([key] + args))
    if block or not remotes or not declared_proto or not remote_tls or "ca" not in seen or not ({"tls-auth", "tls-crypt"} & seen):
        raise ValueError("Incomplete NordVPN profile")
    result += [
        "client", "dev tunvpnconn", "proto " + ("udp4" if proto == "udp" else "tcp4-client"),
        "auth-nocache", "auth-retry none", "resolv-retry 10",
        "verify-x509-name "+host+" name", "tls-version-min "+("1.3" if "tls13" in seen else "1.2"),
        "connect-retry 3 10", "connect-retry-max 3", "connect-timeout 15",
        "ping 10", "ping-restart 25", 'pull-filter ignore "ping-restart"',
        'pull-filter ignore "ping-exit"', "redirect-gateway def1", 'pull-filter ignore "redirect-gateway"', 
        "data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC",
        "data-ciphers-fallback AES-256-CBC", "allow-compression no",
        "verb 2", "script-security 1",
    ]
    return "\n".join(result) + "\n"
