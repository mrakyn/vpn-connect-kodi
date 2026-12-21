"""Read-only IPv4 uplink monitor for Linux/LibreELEC; no routing changes."""
from pathlib import Path


def uplink(route_file=Path("/proc/net/route"), sys_net=Path("/sys/class/net")):
    """Return (True/False/None, interface). None means probe unavailable.
    A carrier and usable default route mean local network is ready, not
    that the Internet or VPN is reachable.
    """
    try:
        lines = route_file.read_text().splitlines()[1:]
    except OSError:
        return None, ""
    candidates = []
    for line in lines:
        cols = line.split()
        if len(cols) < 8:
            continue
        iface = cols[0]
        if iface == "lo" or iface.startswith(("tun", "tap", "wg", "docker", "veth")):
            continue
        try:
            if cols[1] != "00000000" or cols[7] != "00000000":
                continue
            flags = int(cols[3], 16)
            if not flags & 1 or flags & 0x200:
                continue
            metric = int(cols[6])
        except ValueError:
            continue
        candidates.append((metric, iface))
    unknown = ""
    for _, iface in sorted(candidates):
        try:
            carrier = (sys_net / iface / "carrier").read_text().strip()
        except OSError:
            try:
                oper = (sys_net / iface / "operstate").read_text().strip()
            except OSError:
                oper = "unknown"
            if oper in ("down", "lowerlayerdown", "notpresent"):
                continue
            if oper == "up":
                return True, iface
            unknown = unknown or iface
        else:
            if carrier == "1":
                return True, iface
            if carrier != "0":
                unknown = unknown or iface
    return (None, unknown) if unknown else (False, "")


def diagnostic_lines(log):
    """Hide routine poll traffic, keep actual errors and tunnel events."""
    return "\n".join(line for line in log.splitlines() if not any(
        item in line for item in ("MANAGEMENT: CMD 'state'", "MANAGEMENT: Client connected from",
                                  "MANAGEMENT: Client disconnected")))
