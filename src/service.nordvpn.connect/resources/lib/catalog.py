"""Public NordVPN catalog and single-profile WireGuard generation."""
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.parse
from . import nord
from .storage import atomic_json, private_dir, read_json
from .wireguard import key, parse, profile_dir, load_profile

PAGE=500
MAX_PAGES=20
TTL=600
MAX_CACHE_AGE=86400

def tech(proto):
    return "wireguard_udp" if proto=="wireguard" else "openvpn_"+nord.protocol(proto)

def entry(item, proto, country_id=None):
    """Only online standard servers with validated metadata."""
    host=nord.hostname(item["hostname"])
    if item.get("status")!="online" or not any(g.get("identifier")=="legacy_standard" for g in item.get("groups",[])):
        raise ValueError("not a standard online server")
    countries=[l.get("country",{}) for l in item.get("locations",[])]
    country=next(c for c in countries if country_id is None or c.get("id")==country_id)
    cid=country["id"]
    if type(cid) is not int or cid<=0:
        raise ValueError("country")
    t=next(t for t in item["technologies"] if t.get("identifier")==tech(proto) and t.get("status","online")=="online")
    load=item.get("load")
    if type(load) is not int or not 0<=load<=100:
        load=None
    result=dict(host=host,protocol=proto,country=str(country.get("name",""))[:100],
                country_id=cid,load=load)
    if proto=="wireguard":
        addr=ipaddress.IPv4Address(item["station"])
        if not addr.is_global:
            raise ValueError("not public endpoint")
        result["station"]=str(addr)
        result["public"]=next(key(m["value"]) for m in t.get("metadata",[]) if m.get("name")=="public_key")
    return result

def safe_entry(item,proto,country_id=None):
    try:
        return entry(item,proto,country_id)
    except (ValueError,TypeError,KeyError,AttributeError,StopIteration,nord.NordError):
        return None

def request(proto,country_id,limit,offset=None,recommended=False):
    params={"filters[servers_technologies][identifier]":tech(proto),
            "filters[servers_groups][identifier]":"legacy_standard","limit":limit}
    if country_id is not None:
        params["filters[country_id]"]=int(country_id)
    if offset is not None:
        params["offset"]=offset
    path="/servers/recommendations" if recommended else "/servers"
    url=nord.API+path+"?"+urllib.parse.urlencode(params)
    try:
        data=json.loads(nord.fetch(url,max_bytes=24*1024*1024,timeout=15))
    except (ValueError,UnicodeError) as exc:
        raise nord.NordError("Unexpected server response") from exc
    if not isinstance(data,list):
        raise nord.NordError("Unexpected server response")
    return data

def cached_rows(rows,proto,cid):
    out=[]
    for r in rows if isinstance(rows,list) else []:
        try:
            if r["protocol"]!=proto or r["country_id"]!=cid or nord.hostname(r["host"])!=r["host"]:
                continue
            if proto=="wireguard":
                if not ipaddress.IPv4Address(r["station"]).is_global:
                    continue
                key(r["public"])
            out.append(r)
        except (ValueError,KeyError,TypeError,nord.NordError):
            continue
    return out

def country_servers(root,proto,country_id,force=False,cancelled=lambda:False):
    tech(proto)
    cid=int(country_id)
    if cid<=0: raise ValueError("country")
    path=private_dir(root/"server-catalog")/(proto+"-"+str(cid)+".json")
    old=read_json(path,{}) or {}
    if not isinstance(old,dict) or type(old.get("time")) not in (int,float):
        old={}
    age=time.time()-old.get("time",0)
    cached=cached_rows(old.get("rows"),proto,cid)
    if not force and cached and 0<=age<TTL:
        return cached,bool(old.get("complete")),False
    try:
        seen=set(); found={}; complete=False
        for page in range(MAX_PAGES):
            if cancelled():
                raise nord.NordError("catalog_cancelled")
            try:
                data=request(proto,cid,PAGE,page*PAGE)
            except nord.NordError:
                if not page:
                    raise
                break
            if not data:
                complete=True
                break
            # Detect an ignored offset or partially overlapping page; never claim completeness.
            hosts={str(r.get("hostname","")) for r in data if isinstance(r,dict)}
            if page and hosts & seen:
                # Some deployments ignore offset. Try larger bounded limit from the start.
                for limit in (1000,2000,4000):
                    if cancelled():
                        raise nord.NordError("catalog_cancelled")
                    try:
                        expanded=request(proto,cid,limit)
                    except nord.NordError:
                        break
                    expanded_hosts={str(r.get("hostname","")) for r in expanded if isinstance(r,dict)}
                    if not seen.issubset(expanded_hosts) or len(expanded_hosts)<=len(seen):
                        break
                    seen=expanded_hosts
                    for raw in expanded:
                        row=safe_entry(raw,proto,cid)
                        if row:
                            found[row["host"]]=row
                    if len(expanded)<limit:
                        complete=True
                        break
                break
            seen.update(hosts)
            for item in data:
                r=safe_entry(item,proto,cid)
                if r:
                    found[r["host"]]=r
            if len(data)<PAGE:
                complete=True
                break
        rows=sorted(found.values(),key=lambda r:(r["load"] is None,r["load"] or 0,r["host"]))
        if not rows and cached:
            raise nord.NordError("No matching online servers")
        atomic_json(path,dict(time=time.time(),rows=rows,complete=complete))
        return rows,complete,False
    except (nord.NordError,OSError):
        if cancelled():
            raise
        if cached and 0<=age<MAX_CACHE_AGE:
            return cached,bool(old.get("complete")),True
        raise

def recommendations(proto,cid=None,limit=30):
    rows=request(proto,cid,min(50,max(1,int(limit))),recommended=True)
    found={}
    for item in rows:
        r=safe_entry(item,proto,cid)
        if r and r["host"] not in found:
            found[r["host"]]=r
    if not found:
        raise nord.NordError("No matching online standard servers")
    return list(found.values())

def country_for_host(root,host):
    code=nord.hostname(host)[:2].upper()
    if code=="UK": code="GB"
    return next((c for c in nord.countries(root) if c["code"]==code or (code=="GB" and c["code"]=="UK")),None)

def generated_profile(root,seed,server):
    """Create exactly one profile, keep the imported private key local; no overwrite."""
    host=nord.hostname(server["host"])
    seed=nord.hostname(seed)
    if server.get("protocol")!="wireguard":
        raise ValueError("wg_profile_error")
    addr=ipaddress.IPv4Address(server["station"])
    if not addr.is_global: raise ValueError("wg_profile_error")
    public=key(server["public"])
    raw=(profile_dir(root)/(seed+".conf")).read_bytes()
    source=parse(raw)
    if source["psk"] or source["port"]!=51820:
        raise ValueError("wg_seed_unsupported")
    target=profile_dir(root)/(host+".conf")
    def existing():
        cfg=load_profile(root,host)
        if (cfg["private"]!=source["private"] or cfg["address"]!=source["address"] or
                cfg["psk"] or cfg["port"]!=51820 or cfg["public"]!=public or
                cfg["endpoint"] not in (host,str(addr))):
            raise ValueError("wg_existing_conflict")
        return host
    if target.exists():
        return existing()
    text=raw.decode("utf-8-sig")
    text=re.sub(r"(?im)^[ \t]*PublicKey[ \t]*=.*$",lambda _: "PublicKey = "+public,text)
    text=re.sub(r"(?im)^[ \t]*Endpoint[ \t]*=.*$",lambda _: f"Endpoint = {addr}:51820",text)
    cfg=parse(text)
    if cfg["public"]!=public or cfg["endpoint"]!=str(addr) or any(cfg[k]!=source[k] for k in cfg if k not in ("endpoint","public")):
        raise ValueError("wg_profile_error")
    # Atomic no-overwrite publication, safe if GUI and service prepare concurrently.
    fd,tmp=tempfile.mkstemp(prefix=".generated-",dir=target.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(text.encode("utf-8"))
            stream.flush(); os.fsync(stream.fileno())
        try:
            os.link(tmp,target)
        except FileExistsError:
            return existing()
    finally:
        os.unlink(tmp)
    return host
