"""Rank imported WireGuard profiles without changing profiles or firewall state."""
import ipaddress
import json
import urllib.parse
from . import nord
from .wireguard import load_profile, profile_names, key

MAX_COUNTRIES = 8

def imported_countries(root):
    codes = {name[:2].upper() for name in profile_names(root)}
    return [c for c in nord.countries(root) if c["code"] in codes]

def candidates(root, countries):
    """Only choose verified online standard servers matching an imported peer.

    Rank by advertised load (not measured latency). Never generate/overwrite credentials.
    """
    if not countries or len(countries) > MAX_COUNTRIES:
        raise nord.NordError("best_choose_country")
    profiles = {}
    codes = {c["code"].lower() for c in countries}
    for name in profile_names(root):
        if name[:2] in codes:
            try:
                profiles[name] = load_profile(root, name)
            except (OSError, ValueError):
                continue
    ranked = {}
    for country in countries:
        params = {"filters[country_id]": int(country["id"]),
                  "filters[servers_technologies][identifier]": "wireguard_udp",
                  "filters[servers_groups][identifier]": "legacy_standard",
                  "limit": 500}
        url = nord.API + "/servers?" + urllib.parse.urlencode(params)
        try:
            data = json.loads(nord.fetch(url, max_bytes=8*1024*1024, timeout=15))
        except (ValueError, UnicodeError) as exc:
            raise nord.NordError("Unexpected server response") from exc
        if not isinstance(data, list):
            raise nord.NordError("Unexpected server response")
        for item in data:
            try:
                host = nord.hostname(item["hostname"])
                cfg = profiles[host]
                if host[:2] != country["code"].lower() or item.get("status") != "online":
                    continue
                if not any(g.get("identifier") == "legacy_standard" for g in item.get("groups", [])):
                    continue
                locations = [l.get("country", {}) for l in item.get("locations", [])]
                if not any(c.get("id") == country["id"] for c in locations):
                    continue
                endpoint = ipaddress.IPv4Address(item["station"])
                if not endpoint.is_global:
                    continue
                if cfg["endpoint"] not in (host, str(endpoint)):
                    continue
                if cfg["port"] != 51820:
                    continue
                public = next(key(m["value"]) for t in item["technologies"]
                              if t.get("identifier") == "wireguard_udp" and t.get("status", "online") == "online"
                              for m in t.get("metadata", []) if m.get("name") == "public_key")
                if public != cfg["public"]:
                    continue
                load = item["load"]
                if type(load) is not int or not 0 <= load <= 100:
                    continue
                ranked[host] = dict(host=host, country=country["name"], protocol="wireguard", load=load)
            except (KeyError, ValueError, TypeError, StopIteration, AttributeError, nord.NordError):
                continue
    return sorted(ranked.values(), key=lambda c: (c["load"], c["host"]))
