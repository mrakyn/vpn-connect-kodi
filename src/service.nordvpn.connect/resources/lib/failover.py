"""Prepare same-country, same-protocol backups while VPN is healthy."""
import hashlib
from . import catalog,nord
from .protection import pin_config
from .wireguard import load_profile,pin_endpoint,profile_dir

COUNT=3
ROTATE_REASONS={"connection_timeout","wg_exited","openvpn_exited"}
MAX_AGE=1800

def prepare(root,target,cancelled=lambda:False):
    if cancelled():
        return []
    country=catalog.country_for_host(root,target["host"])
    selected=str(target.get("country","")).casefold()
    if country and selected and selected not in (country["name"].casefold(),country["code"].casefold()):
        # Prefer explicit catalog location; never silently rotate to another country.
        country=next((c for c in nord.countries(root) if c["name"].casefold()==selected or c["code"].casefold()==selected),None)
    if not country or cancelled():
        return []
    proto=target["protocol"]
    rows=catalog.recommendations(proto,country["id"],12)
    out=[]
    for row in rows:
        if cancelled() or len(out)>=COUNT:
            break
        host=row["host"]
        if host==target["host"]:
            continue
        try:
            if proto=="wireguard":
                catalog.generated_profile(root,target["host"],row)
                cfg=load_profile(root,host)
                endpoint=pin_endpoint(cfg,[(row["station"],51820,"udp")])
                endpoints=[(endpoint,51820,"udp")]
                digest=hashlib.sha256((profile_dir(root)/(host+".conf")).read_bytes()).hexdigest()
            else:
                raw=nord.profile(root,host,proto)
                _,endpoints=pin_config(raw,host,proto)
                digest=hashlib.sha256(raw.encode()).hexdigest()
            out.append({"target":{"host":host,"country":row["country"],"protocol":proto},"endpoints":endpoints,"digest":digest})
        except Exception:
            # No credentials or raw provider configs in errors or IPC.
            continue
    return [] if cancelled() else out
