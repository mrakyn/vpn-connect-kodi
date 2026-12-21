"""NordVPN public recommendation API and official HTTPS configuration download."""
import ipaddress
import json
import re
import ssl
import urllib.parse
import urllib.request
from .storage import atomic_bytes, atomic_json, read_json
import time

API = "https://api.nordvpn.com/v1"
CDN = "https://downloads.nordcdn.com/configs/files"
HOST_RE = re.compile(r"[a-z]{2}[0-9]{1,6}\.nordvpn\.com\Z", re.ASCII)


class NordError(Exception):
    pass


def hostname(value):
    if not isinstance(value, str):
        raise NordError("Invalid server hostname")
    value = value.strip().lower()
    if re.fullmatch(r"[a-z]{2}[0-9]{1,6}", value):
        value += ".nordvpn.com"
    if not HOST_RE.fullmatch(value):
        raise NordError("Use a NordVPN hostname, e.g. de123.nordvpn.com")
    return value


def protocol(value):
    if value not in ("udp", "tcp"):
        raise NordError("Invalid protocol")
    return value


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        if new.scheme != "https" or new.hostname != old.hostname or new.port not in (None, 443):
            raise NordError("Unexpected HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, max_bytes=2_000_000, timeout=7):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), SafeRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={"User-Agent": "Kodi-VPN-Connect/1.0", "Accept": "*/*"})
    try:
        with opener.open(req, timeout=timeout) as response:
            data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise NordError("Response too large")
        return data
    except (OSError, ValueError) as exc:
        raise NordError("HTTPS request failed: " + type(exc).__name__) from exc


def fetch_json(url):
    try:
        return json.loads(fetch(url))
    except (ValueError, UnicodeError) as exc:
        raise NordError("Unexpected JSON response") from exc


def countries(root, force=False):
    cache = root / "countries.json"
    old = read_json(cache, {})
    if not force and old.get("data") and time.time() - old.get("time", 0) < 86400:
        return old["data"]
    try:
        data = fetch_json(API + "/servers/countries")
        if not isinstance(data, list):
            raise NordError("Unexpected country response")
        result = [{"id": int(c["id"]), "code": str(c["code"]).upper(), "name": str(c["name"])}
                  for c in data if isinstance(c, dict) and all(k in c for k in ("id", "code", "name"))]
        if not result:
            raise NordError("No countries returned")
        result.sort(key=lambda c: c["name"])
        atomic_json(cache, {"time": time.time(), "data": result})
        return result
    except (NordError, ValueError, TypeError, KeyError):
        if old.get("data"):
            return old["data"]
        raise NordError("Country list unavailable. Try manual server entry.")


def recommendations(proto, country_id=None, limit=30, standard=False):
    proto = protocol(proto)
    params = {"filters[servers_technologies][identifier]": "openvpn_" + proto,
              "limit": min(50, max(1, int(limit)))}
    if standard:
        params["filters[servers_groups][identifier]"] = "legacy_standard"
    if country_id is not None:
        params["filters[country_id]"] = int(country_id)
    data = fetch_json(API + "/servers/recommendations?" + urllib.parse.urlencode(params))
    if not isinstance(data, list):
        raise NordError("Unexpected server response")
    found = []
    for item in data:
        try:
            host = hostname(item["hostname"])
            locations = [l.get("country", {}) for l in item.get("locations", [])]
            if country_id is not None and not any(c.get("id") == int(country_id) for c in locations):
                continue
            country = locations[0] if locations else {}
            if standard and not any(g.get("identifier") == "legacy_standard" for g in item.get("groups", [])):
                continue
            status = item.get("status", "online")
            if status != "online":
                continue
            tech = item.get("technologies", [])
            if tech and not any(t.get("identifier") == "openvpn_" + proto and t.get("status", "online") == "online" for t in tech):
                continue
            found.append({"host": host, "country": country.get("name", ""),
                          "name": item.get("name", host), "load": item.get("load"), "protocol": proto})
        except (KeyError, TypeError, ValueError, NordError, AttributeError):
            continue
    if not found:
        raise NordError("No matching online servers. Try another location or manual server.")
    return found


def profile(root, host, proto):
    host, proto = hostname(host), protocol(proto)
    path = root / (host + "." + proto + ".ovpn")
    url = f"{CDN}/ovpn_{proto}/servers/{host}.{proto}.ovpn"
    try:
        raw = fetch(url, max_bytes=100_000)
        # Validate before caching; no fallback to invalid or untrusted profiles.
        from .profile import prepare
        prepare(raw.decode("utf-8-sig"), host, proto)
        atomic_bytes(path, raw)
    except NordError:
        if not path.exists():
            raise
    return path.read_text(encoding="utf-8-sig")


def public_ip():
    value = fetch_json("https://api.ipify.org?format=json")
    return str(ipaddress.IPv4Address(value["ip"]))
