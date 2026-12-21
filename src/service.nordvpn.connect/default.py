"""Kodi program entry point and remote-friendly dashboard."""
import threading
import time
from pathlib import Path
import xbmc
import xbmcaddon
import xbmcgui
import xbmcvfs
from resources.lib import nord, bestserver, catalog
from resources.lib.network import diagnostic_lines
from resources.lib.i18n import LANGUAGES, country_label, selected_language, status_message, translator
from resources.lib.protection import effective
from resources.lib.always_on import BootGuard
from resources.lib.history import read_history, totals
from resources.lib.livegraph import slots, chart_scale, SECONDS
from resources.lib.wireguard import import_profile, profile_names, profile_dir, load_profile, MAX_FILE, HOST_IN_FILENAME
from resources.lib.storage import atomic_json, credential_pair, patch_settings, private_dir, read_json, send, settings, validate_credentials

ADDON = xbmcaddon.Addon()
ROOT = private_dir(Path(xbmcvfs.translatePath(ADDON.getAddonInfo("profile"))))
LANG = selected_language(settings(ROOT).get("language"), xbmc.getLanguage(xbmc.ISO_639_1))
T = translator(LANG)

def apply_language():
    global LANG, T
    LANG = selected_language(settings(ROOT).get("language"), xbmc.getLanguage(xbmc.ISO_639_1))
    T = translator(LANG)

def location_label(code, fallback=""):
    return country_label(LANG, code, fallback)

D = xbmcgui.Dialog()
TITLE = "VPN Connect"
FLAGS = Path(ADDON.getAddonInfo("path")) / "resources/skins/Default/media/flags"


def flag(code):
    code = str(code).lower()
    if code == "uk":
        code = "gb"
    if len(code)!=2 or not code.isascii() or not code.isalpha():
        return ""
    path = FLAGS / (code+".png")
    return str(path) if path.is_file() else ""


def byte_label(value):
    if not isinstance(value,(int,float)):
        return "—"
    for unit,scale in (("GiB",1024**3),("MiB",1024**2),("KiB",1024)):
        if value>=scale:
            return f"{value/scale:.1f} {unit}"
    return f"{value:.0f} B"


def rate_label(value):
    return f"{value/1e6:.2f} Mb/s" if isinstance(value,(int,float)) else "—"


def protection_label(s):
    opts=s.get("protection",effective(settings(ROOT)))
    if BootGuard(ROOT).enabled:
        if not s.get("always_on_verified"):
            return T("always_on_unverified")
        return T("always_on_connected" if s.get("state")=="connected" else "always_on_blocked")

    if s.get("protection_active"):
        if not s.get("protection_verified"):
            return T("protection_unverified")
        return T("kill_switch")+": "+T("enabled" if opts["kill"] else "disabled")+"  /  DNS: "+T("enabled" if opts["dns"] else "disabled")+"  /  IPv6: "+T("blocked" if opts["ipv6"] else "unprotected")
    if any(opts.values()):
        return T("protection_pending")
    return T("warning")


def protection_status():
    return BootGuard(ROOT).enabled or state().get("protection_active") or (ROOT/"protection.json").exists()



def state():
    data = read_json(ROOT / "status.json", {})
    if not isinstance(data, dict) or time.time() - data.get("updated", 0) > 40:
        return {"state": "offline"}
    return data


def notify(message):
    D.notification(TITLE, T(message), xbmcgui.NOTIFICATION_INFO, 3500)


def prompt(heading, hidden=False):
    keyboard = xbmc.Keyboard("", T(heading), hidden)
    keyboard.doModal()
    return keyboard.getText() if keyboard.isConfirmed() else None


def credentials():
    D.ok(TITLE, T("credential_info"))
    user = prompt("user")
    if user is None:
        return False
    password = prompt("password", True)
    if password is None:
        return False
    try:
        user, password = validate_credentials(user.strip(), password)
    except ValueError:
        D.ok(TITLE, T("invalid_credentials"))
        return False
    atomic_json(ROOT / "credentials.json", {"username": user, "password": password})
    notify("saved")
    return True


def command(action, **kwargs):
    if state().get("state") == "offline":
        D.ok(TITLE, T("no_service"))
        return
    if action == "connect" and kwargs.get("protocol") != "wireguard":
        try:
            credential_pair(ROOT)
        except ValueError:
            if not credentials():
                return
    send(ROOT, action, **kwargs)
    notify("pending")


def protocol_label(proto):
    return "WireGuard" if proto=="wireguard" else proto.upper()


def wg_select(connect=True):
    names=profile_names(ROOT)
    if not names:
        D.ok(TITLE,T("wg_missing"))
        return
    i=D.select(T("wg_profiles"),([T("best_server")] if connect else [])+names)
    if connect and i==0:
        return best_server(imported_only=True)
    if connect and i>0:
        i-=1
    if i>=0:
        patch_settings(ROOT,wg_host=names[i])
        if connect:
            command("connect",protocol="wireguard",host=names[i])


def wg_manage():
    if not disconnected():
        D.ok(TITLE,T("disconnect_first"))
        return
    while True:
        names=profile_names(ROOT)
        i=D.select(T("wg_profiles"),[T("wg_import"),T("wg_select_default"),T("wg_remove"),T("wg_seed")]+names)
        if i<0:
            return
        if i==0:
            local=[]
            try:
                local=sorted(Path("/storage/.vpnprofiles").glob("*.conf"))
            except OSError:
                pass
            j=D.select(T("wg_import"),[str(p) for p in local]+[T("wg_browse")])
            if j<0:
                continue
            if j<len(local):
                path=str(local[j])
            else:
                path=D.browseSingle(1,T("wg_import"),"files",".conf",False,False,"/storage/.vpnprofiles/")
            if not path:
                continue
            try:
                if Path(path).is_file():
                    with open(path,"rb") as stream:
                        raw=stream.read(MAX_FILE+1)
                else:
                    f=xbmcvfs.File(path)
                    try:
                        raw=bytes(f.readBytes(MAX_FILE+1))
                    finally:
                        f.close()
                match=HOST_IN_FILENAME.search(path.rsplit("/",1)[-1])
                name=match.group(1) if match else prompt("manual_prompt")
                if not name:
                    continue
                name=nord.hostname(name)
                if name in names and not D.yesno(TITLE,T("wg_replace")):
                    continue
                import_profile(ROOT,name,raw)
                prefs=settings(ROOT)
                patch_settings(ROOT,wg_host=name, wg_seed=prefs.get("wg_seed") or name)
                notify("saved")
            except Exception:
                # Do not log or display the original config or key.
                D.ok(TITLE,T("wg_profile_error"))
        elif i==1:
            wg_select(False)
        elif i==2:
            if not names:
                D.ok(TITLE,T("wg_missing"))
                continue
            j=D.select(T("wg_remove"),names)
            if j>=0 and D.yesno(TITLE,T("wg_remove")+" "+names[j]+"?"):
                (profile_dir(ROOT)/(names[j]+".conf")).unlink(missing_ok=True)
                prefs=settings(ROOT)
                changes={}
                if prefs.get("wg_host")==names[j]:
                    changes.update(wg_host="",autostart=False)
                if prefs.get("wg_seed")==names[j]:
                    changes["wg_seed"]=""
                if changes:
                    patch_settings(ROOT,**changes)
        elif i==3:
            seed_for_generation(force=True)
        else:
            patch_settings(ROOT,wg_host=names[i-4])
            notify("saved")


def quick():
    prefs=settings(ROOT)
    if BootGuard(ROOT).enabled:
        try:
            target=BootGuard(ROOT).record()["target"]
            command("connect",**target)
        except Exception:
            D.ok(TITLE,T("always_on_failed"))
        return
    if prefs.get("quick_best"):
        return best_server(quick_pick=True)
    if prefs["protocol"]=="wireguard":
        names=profile_names(ROOT)
        host=prefs.get("wg_host") or (names[0] if names else "")
        if host not in names:
            wg_select()
        else:
            command("connect",protocol="wireguard",host=host)
    else:
        command("connect", protocol=prefs["protocol"])


def busy(func, with_cancel=False):
    dialog = xbmcgui.DialogProgress()
    dialog.create(TITLE, T("loading"))
    try:
        result = func(dialog.iscanceled) if with_cancel else func()
        return None if dialog.iscanceled() else result
    except Exception as exc:
        cancelled=dialog.iscanceled()
        dialog.close()
        if not cancelled:
            D.ok(TITLE, T("api_error") + "\n" + T(str(exc)[:200]))
        return None
    finally:
        dialog.close()


def best_server(country=None, quick_pick=False, imported_only=False):
    # Manual selection never rotates an armed guard; only service-owned failover may.
    if BootGuard(ROOT).enabled:
        D.ok(TITLE,T("always_on_locked"))
        return
    if state().get("state")=="offline":
        D.ok(TITLE,T("no_service"))
        return
    if not disconnected():
        D.ok(TITLE,T("disconnect_first"))
        return
    proto=settings(ROOT)["protocol"]
    if proto=="wireguard" and not imported_only:
        items=busy(lambda:catalog.recommendations(proto,country["id"] if country else None,20))
        if not items:
            return
        target=items[0]
    elif proto=="wireguard":
        countries=busy(lambda:bestserver.imported_countries(ROOT))
        if not countries:
            D.ok(TITLE,T("wg_missing"))
            return
        if len(countries)>1 and (not quick_pick or len(countries)>bestserver.MAX_COUNTRIES):
            all_ok=len(countries)<=bestserver.MAX_COUNTRIES
            labels=([T("best_imported_all")] if all_ok else [])+[location_label(c["code"],c["name"]) for c in countries]
            selected=D.select(T("best_server"),labels)
            if selected<0:
                return
            if not all_ok or selected>0:
                countries=[countries[selected-(1 if all_ok else 0)]]
        items=busy(lambda:bestserver.candidates(ROOT,countries))
        if items is None:
            return
        if not items:
            D.ok(TITLE,T("best_no_match"))
            return
        target=items[0]
    else:
        items=busy(lambda:nord.recommendations(proto,country["id"] if country else None,20,standard=True))
        if not items:
            return
        target=items[0]
    load=target.get("load")
    description=target["host"]+" / "+location_label(target["host"][:2],target.get("country",""))
    if type(load) is int:
        description+=" / "+T("load")+": "+str(load)+"%"
    # Re-check after network I/O, do not release protection or change settings here.
    if not disconnected() or BootGuard(ROOT).enabled:
        D.ok(TITLE,T("disconnect_first"))
        return
    if not quick_pick and not D.yesno(TITLE,T("best_connect")+"\n"+description):
        return
    if not disconnected() or BootGuard(ROOT).enabled or settings(ROOT)["protocol"]!=proto:
        D.ok(TITLE,T("disconnect_first"))
        return
    if proto=="wireguard":
        if not prepare_wg_target(target):
            return
        patch_settings(ROOT,wg_host=target["host"])
    command("connect",protocol=proto,host=target["host"],country=target.get("country",""))


def seed_for_generation(force=False):
    names=profile_names(ROOT)
    usable=[]
    for name in names:
        try:
            cfg=load_profile(ROOT,name)
            if not cfg["psk"] and cfg["port"]==51820:
                usable.append(name)
        except Exception:
            continue
    selected=settings(ROOT).get("wg_seed")
    if not force and selected in usable:
        return selected
    if not usable:
        D.ok(TITLE,T("wg_seed_unsupported"))
        return None
    if not disconnected():
        D.ok(TITLE,T("disconnect_first"))
        return None
    i=D.select(T("wg_seed"),usable,preselect=usable.index(selected) if selected in usable else 0)
    if i<0:
        return None
    if not disconnected():
        D.ok(TITLE,T("disconnect_first"))
        return None
    patch_settings(ROOT,wg_seed=usable[i])
    return usable[i]


def prepare_wg_target(target,stale=False):
    host=target["host"]
    if not disconnected() or BootGuard(ROOT).enabled:
        D.ok(TITLE,T("disconnect_first"))
        return False
    if "public" not in target:
        return host in profile_names(ROOT)
    if stale:
        if host not in profile_names(ROOT):
            D.ok(TITLE,T("catalog_stale"))
            return False
        return True
    seed=seed_for_generation()
    if not seed:
        return False
    try:
        catalog.generated_profile(ROOT,seed,target)
        return True
    except Exception as exc:
        # Only known non-secret error codes reach UI.
        reason=str(exc)
        D.ok(TITLE,T(reason if reason in ("wg_seed_unsupported","wg_existing_conflict") else "wg_profile_error"))
        return False


def choose_country():
    if BootGuard(ROOT).enabled:
        D.ok(TITLE,T("always_on_locked"))
        return
    proto=settings(ROOT)["protocol"]
    if proto=="wireguard" and not disconnected():
        D.ok(TITLE,T("disconnect_first"))
        return
    countries=busy(lambda:nord.countries(ROOT))
    if not countries:
        if proto=="wireguard":
            return wg_select()
        return
    extras=[T("best_global")]
    if proto=="wireguard":
        extras.append(T("wg_saved_profiles"))
    items=[xbmcgui.ListItem(label=x) for x in extras]
    for c in countries:
        item=xbmcgui.ListItem(label=location_label(c["code"],c["name"]),label2=c["code"])
        art=flag(c["code"])
        if art:
            item.setArt({"thumb":art,"icon":art})
        items.append(item)
    try:
        i=D.select(T("choose_location"),items,useDetails=True)
    except TypeError:
        i=D.select(T("choose_location"),extras+[location_label(c["code"],c["name"])+" ("+c["code"]+")" for c in countries])
    if i<0:
        return
    if i==0:
        return best_server()
    if proto=="wireguard" and i==1:
        return wg_select()
    country=countries[i-len(extras)]
    result=busy(lambda cancel:catalog.country_servers(ROOT,proto,country["id"],cancelled=cancel),with_cancel=True)
    if result is None:
        return
    servers,complete,stale=result
    if stale:
        D.ok(TITLE,T("catalog_stale"))
    if not complete:
        D.ok(TITLE,T("catalog_partial"))
    if not servers:
        D.ok(TITLE,T("best_no_match"))
        return
    names=[T("best")]+[r["host"].split(".")[0].upper()+"  •  "+T("load")+": "+
                      (str(r["load"])+"%" if type(r["load"]) is int else "—") for r in servers]
    selection=D.select(T("choose_server")+" / "+str(len(servers)),names)
    if selection<0:
        return
    if selection==0 and not stale:
        if proto!="wireguard" and not disconnected():
            return command("connect",protocol=proto,country_id=country["id"])
        return best_server(country=country)
    target=servers[max(0,selection-1)]
    if proto=="wireguard":
        if not prepare_wg_target(target,stale):
            return
        patch_settings(ROOT,wg_host=target["host"])
    command("connect",protocol=proto,host=target["host"],country=target["country"])


def prepare_named_wg(host):
    if host in profile_names(ROOT):
        return True
    if not disconnected():
        D.ok(TITLE,T("disconnect_first"))
        return False
    country=busy(lambda:catalog.country_for_host(ROOT,host))
    if not country:
        D.ok(TITLE,T("wg_missing"))
        return False
    result=busy(lambda cancel:catalog.country_servers(ROOT,"wireguard",country["id"],cancelled=cancel),with_cancel=True)
    if result is None:
        return False
    rows,_,stale=result
    target=next((r for r in rows if r["host"]==host),None)
    if not target:
        D.ok(TITLE,T("best_no_match"))
        return False
    return prepare_wg_target(target,stale)


def manual():
    if BootGuard(ROOT).enabled:
        D.ok(TITLE,T("always_on_locked"))
        return
    host = prompt("manual_prompt")
    if host is None:
        return
    try:
        host = nord.hostname(host)
    except nord.NordError:
        D.ok(TITLE, T("invalid_host"))
        return
    proto=settings(ROOT)["protocol"]
    if proto=="wireguard" and not prepare_named_wg(host):
        return
    if proto=="wireguard":
        patch_settings(ROOT,wg_host=host)
    command("connect", protocol=proto, host=host)


def favorites():
    prefs = settings(ROOT)
    items = list(prefs.get("favorites", []))
    labels = [T("favorite_add"), T("favorite_remove")] + [s["host"] for s in items]
    i = D.select(T("favorites"), labels)
    if i == 0:
        current = state()
        if current.get("state") != "connected":
            D.ok(TITLE, T("favorite_add") + ": " + T("disconnected"))
            return
        host = current["host"]
        if not any(item["host"] == host for item in items):
            items.append({"host": host, "country": current.get("country", "")})
            patch_settings(ROOT, favorites=items)
        notify("favorite_added")
    elif i == 1:
        if not items:
            D.ok(TITLE, T("favorite_empty"))
            return
        j = D.select(T("favorite_remove"), [s["host"] for s in items])
        if j >= 0:
            del items[j]
            patch_settings(ROOT, favorites=items)
    elif i >= 2:
        if BootGuard(ROOT).enabled:
            D.ok(TITLE,T("always_on_locked"))
            return
        item = items[i-2]
        if prefs["protocol"]=="wireguard":
            if not prepare_named_wg(item["host"]):
                return
            patch_settings(ROOT,wg_host=item["host"])
        command("connect", protocol=prefs["protocol"], host=item["host"], country=item.get("country", ""))


def disconnected():
    return state().get("state") in ("disconnected", "error", "offline") and not protection_status()


def settings_dialog():
    while True:
        prefs = settings(ROOT)
        try:
            credential_pair(ROOT)
            saved = T("saved")
        except ValueError:
            saved = T("not_set")
        options = [T("credentials") + "  •  " + saved, T("protocol") + ": " + protocol_label(prefs["protocol"]),
                   T("autostart") + ": " + T("enabled" if prefs["autostart"] else "disabled"),
                   T("reconnect") + ": " + T("enabled" if prefs["reconnect"] else "disabled"), T("clear"),
                   T("kill_switch")+": "+T("enabled" if prefs["kill_switch"] else "disabled"),
                   T("dns_protection")+": "+T("enabled" if effective(prefs)["dns"] else "disabled"),
                   T("ipv6_protection")+": "+T("enabled" if effective(prefs)["ipv6"] else "disabled"), T("wg_profiles"),
                   T("always_on")+": "+T("enabled" if BootGuard(ROOT).enabled else "disabled"),
                   T("quick_best")+": "+T("enabled" if prefs.get("quick_best") else "disabled"),
                   T("failover")+": "+T("enabled" if prefs.get("failover") else "disabled"),
                   T("language")+": "+(LANGUAGES.get(prefs.get("language")) or T("language_auto"))]
        i = D.select(T("settings"), options)
        if i < 0:
            return
        if i==12:
            language_options=["auto"]+list(LANGUAGES)
            current=prefs.get("language","auto")
            j=D.select(T("language"),[T("language_auto")]+list(LANGUAGES.values()),
                       preselect=language_options.index(current) if current in language_options else 0)
            if j>=0:
                patch_settings(ROOT,language=language_options[j])
                apply_language()
        elif i==11:
            if not disconnected():
                D.ok(TITLE,T("disconnect_first"))
            elif not prefs.get("failover") and not (prefs.get("kill_switch") and prefs.get("reconnect")):
                D.ok(TITLE,T("failover_require"))
            else:
                patch_settings(ROOT,failover=not prefs.get("failover",False))
        elif i==10:
            patch_settings(ROOT,quick_best=not prefs.get("quick_best",False))
        elif i==9:
            if BootGuard(ROOT).enabled:
                if D.yesno(TITLE,T("always_on_disable_confirm")):
                    command("always_on_disable")
                    return
            elif state().get("state")!="connected" or not state().get("protection_verified") or not prefs["kill_switch"]:
                D.ok(TITLE,T("always_on_require"))
            elif D.yesno(TITLE,T("always_on_enable_confirm")):
                command("always_on_enable")
                return
        elif i == 0:
            if disconnected():
                credentials()
            else:
                D.ok(TITLE, T("disconnect_first"))
        elif i == 1:
            if BootGuard(ROOT).enabled:
                D.ok(TITLE,T("always_on_locked"))
                continue
            protocols=("udp","tcp","wireguard")
            j=D.select(T("choose_protocol"),["OpenVPN UDP","OpenVPN TCP","WireGuard"],preselect=protocols.index(prefs["protocol"]))
            if j>=0:
                if "wireguard" in (prefs["protocol"],protocols[j]) and not disconnected():
                    D.ok(TITLE,T("disconnect_first"))
                    continue
                if protocols[j]=="wireguard" and not profile_names(ROOT):
                    D.ok(TITLE,T("wg_missing"))
                    continue
                patch_settings(ROOT,protocol=protocols[j])
                notify("protocol_changed")
        elif i == 2:
            if BootGuard(ROOT).enabled:
                D.ok(TITLE,T("always_on_locked"))
                continue
            if not prefs["autostart"] and prefs["protocol"]=="wireguard" and not profile_names(ROOT):
                D.ok(TITLE,T("wg_missing"))
                continue
            if not prefs["autostart"] and prefs["protocol"]!="wireguard":
                try:
                    credential_pair(ROOT)
                except ValueError:
                    if not credentials():
                        continue
            patch_settings(ROOT, autostart=not prefs["autostart"])
        elif i == 3:
            patch_settings(ROOT, reconnect=not prefs["reconnect"])
        elif i == 4:
            if not disconnected():
                D.ok(TITLE, T("disconnect_first"))
            elif D.yesno(TITLE, T("clear_question")):
                patch_settings(ROOT, autostart=False)
                (ROOT / "credentials.json").unlink(missing_ok=True)
                (ROOT / "auth.txt").unlink(missing_ok=True)
        elif i==8:
            wg_manage()
        elif i in (5,6,7):
            if not disconnected():
                D.ok(TITLE,T("disconnect_first"))
                continue
            key={5:"kill_switch",6:"dns_protection",7:"ipv6_protection"}[i]
            if (i==6 and prefs["kill_switch"]) or (i==7 and (prefs["kill_switch"] or prefs["dns_protection"])):
                D.ok(TITLE,T("protection_dependency"))
                continue
            value=not prefs[key]
            if value and not D.yesno(TITLE,T("protection_warning")):
                continue
            patch_settings(ROOT,**{key:value})
            notify("protocol_changed")


def duration_label(seconds):
    seconds=max(0,int(seconds or 0))
    return f"{seconds//3600:02d}:{(seconds//60)%60:02d}:{seconds%60:02d}"


def timestamp_label(value):
    try:
        return time.strftime("%d.%m.%Y %H:%M",time.localtime(value))
    except (ValueError,TypeError,OverflowError,OSError):
        return "—"


def number_label(value,unit):
    return f"{value:.1f} {unit}" if isinstance(value,(int,float)) else "—"


def speed_label(result):
    if result.get("running"):
        return T("speed_running")
    if result.get("error"):
        return T(result["error"])
    if "download" not in result:
        return T("speed_not_run")
    text=f"{T('download')}: {result['download']:.2f} Mb/s / {T('upload')}: {result['upload']:.2f} Mb/s"
    if result.get("rounds",1)>1:
        text+=" ("+T("median_3")+")"
    return text


def latency_label(result):
    if result.get("running"):
        return T("latency_running")
    if "median_ms" not in result:
        return T(result.get("error","latency_not_run"))
    return f"{T('tcp_latency')}: {result['median_ms']:.1f} ms ({result['success']}/{result['attempts']})"


def history_view():
    data=read_history(ROOT)
    rows=[]
    active=data.get("active")
    if active:
        rows.append((active,T("connected")))
    rows.extend((item,status_message(LANG,item.get("reason","disconnected"))) for item in reversed(data["sessions"][-40:]))
    lines=[]
    for item,reason in rows:
        lines.append(timestamp_label(item.get("start"))+" | "+protocol_label(item.get("protocol",""))+" | "+item.get("host",""))
        lines.append(duration_label(item.get("duration"))+" | RX "+byte_label(item.get("rx_bytes"))+" / TX "+byte_label(item.get("tx_bytes"))+" | "+reason)
        lines.append("")
    D.textviewer(T("session_history"),"\n".join(lines) if lines else T("history_empty"))


def daily_view():
    data=read_history(ROOT)
    lines=[T("daily_note"),""]
    for date,values in sorted(data["daily"].items(),reverse=True):
        lines.append(date+"  RX "+byte_label(values.get("rx_bytes"))+"  / TX "+byte_label(values.get("tx_bytes")))
    D.textviewer(T("daily_history"),"\n".join(lines))


def measurements_view():
    data=read_history(ROOT)
    lines=[]
    for item in reversed(data["measurements"][-40:]):
        result=item.get("result",{})
        lines.append(timestamp_label(item.get("start"))+" | "+protocol_label(item.get("protocol",""))+" | "+item.get("host",""))
        if item.get("kind")=="latency":
            lines.append(latency_label(result))
            if "min_ms" in result:
                lines.append(f"{T('min_max')}: {result['min_ms']:.1f} / {result['max_ms']:.1f} ms")
            lines.append(T("failed_probes")+": "+number_label(result.get("failure_percent"),"%"))
        else:
            lines.append(speed_label(result))
            if result.get("rounds",1)>1:
                lines.append(f"RX {result['download_min']:.2f}–{result['download_max']:.2f} / TX {result['upload_min']:.2f}–{result['upload_max']:.2f} Mb/s")
            lines.append(T("system_cpu")+": "+number_label(result.get("cpu_percent"),"%"))
        lines.append("")
    D.textviewer(T("measurement_history"),"\n".join(lines) if lines else T("history_empty"))


def statistics():
    s=state()
    traffic=s.get("traffic",{})
    speed=s.get("speed",{})
    latency=s.get("latency",{})
    system=s.get("system_metrics",{})
    aggregates=s.get("history_totals") or totals(read_history(ROOT))
    today=aggregates.get("today",{})
    month=aggregates.get("month",{})
    lines=[T("speed_start"), T("speed_series_start"),T("latency_start"),
           T("session_history"),T("daily_history"),T("measurement_history"),T("clear_history"),T("live_graph"),
           speed_label(speed),latency_label(latency),
           T("system_cpu")+": "+number_label(system.get("cpu_percent"),"%")+"  /  "+T("temperature")+": "+number_label(system.get("temperature_c"),"°C"),
           T("received")+": "+byte_label(traffic.get("rx_bytes"))+"  /  "+T("sent")+": "+byte_label(traffic.get("tx_bytes")),
           T("current_rate")+": "+rate_label(traffic.get("rx_bps"))+" / "+rate_label(traffic.get("tx_bps")),
           T("today")+": RX "+byte_label(today.get("rx_bytes"))+" / TX "+byte_label(today.get("tx_bytes")),
           T("this_month")+": RX "+byte_label(month.get("rx_bytes"))+" / TX "+byte_label(month.get("tx_bytes"))]
    if "cpu_percent" in speed:
        lines.append(T("measurement_cpu")+": "+number_label(speed["cpu_percent"],"%"))
    if latency.get("success"):
        lines.append(f"{T('min_max')}: {latency['min_ms']:.1f} / {latency['max_ms']:.1f} ms")
    if s.get("history_error"):
        lines.append(T("history_error"))
    choice=D.select(T("statistics"),lines)
    if 0<=choice<=2:
        if s.get("state")!="connected":
            D.ok(TITLE,T("speed_not_connected"))
        elif s.get("measurement_running") or speed.get("running") or latency.get("running"):
            D.ok(TITLE,T("speed_running"))
        elif D.yesno(TITLE,T(("speed_confirm","speed_series_confirm","latency_confirm")[choice])):
            command(("speed","speed_series","latency")[choice])
    elif choice==3:
        history_view()
    elif choice==4:
        daily_view()
    elif choice==5:
        measurements_view()
    elif choice==6:
        if not disconnected():
            D.ok(TITLE,T("disconnect_first"))
        elif D.yesno(TITLE,T("clear_history_confirm")):
            command("history_clear")
    elif choice==7:
        live_graph()


def diagnostics():
    try:
        with (ROOT / "openvpn.log").open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 128000))
            log = diagnostic_lines(stream.read().decode("utf-8", "replace")) or T("log_empty")
    except OSError:
        log = T("log_empty")
    try:
        for secret in credential_pair(ROOT):
            log = log.replace(secret, "[redacted]")
    except ValueError:
        pass
    s=state()
    if s.get("protocol")=="wireguard":
        log=s.get("wg_diagnostic") or T(s.get("message",""))
    heading="VPN Connect "+ADDON.getAddonInfo("version")+"\n"+T(s.get("state","offline"))+" / "+str(s.get("uplink",""))+"\n"+protection_label(s)+"\n"+T(s.get("message",""))+"\n\n"
    if s.get("always_on"):
        stamp=s.get("boot_clock_saved")
        if type(stamp) is int:
            heading+=T("clock_checkpoint")+": "+time.strftime("%Y-%m-%d %H:%M:%S",time.gmtime(stamp))+"\n"
        if s.get("boot_clock_restore"):
            heading+=T("clock_restore")+": "+T(s["boot_clock_restore"])+"\n"
        if s.get("boot_clock_error"):
            heading+=T("clock_warning")+": "+T(s["boot_clock_error"])+"\n"
    if s.get("last_failure"):
        heading+=T("last_failure")+": "+T(s["last_failure"])+" ("+timestamp_label(s.get("last_failure_at"))+")\n\n"
    if settings(ROOT).get("failover"):
        heading+=T("failover")+": "+T(s.get("failover_status","failover_idle"))+" / "+str(s.get("failover_ready",0))+"\n"
        if s.get("failover_from"):
            heading+=str(s["failover_from"])+" → "+str(s.get("failover_to",""))+"\n"
    D.textviewer(T("log_title_generic"), heading+log[-24000:])


class TrafficGraph(xbmcgui.WindowXMLDialog):
    def onInit(self):
        self.done=threading.Event()
        self.getControl(1).setLabel(T("live_graph"))
        self.getControl(2).setLabel(T("graph_note"))
        self.getControl(5).setLabel(T("graph_ago"))
        self.getControl(6).setLabel(T("graph_now"))
        self.getControl(209).setLabel(T("close"))
        self.bars=[(self.getControl(300+i),self.getControl(400+i)) for i in range(SECONDS)]
        self.drawn={}
        self.draw()
        self.setFocusId(209)
        self.worker=threading.Thread(target=self.poll,daemon=True)
        self.worker.start()

    def poll(self):
        while not self.done.wait(1):
            try:
                self.draw()
            except (RuntimeError, ValueError):
                return

    def draw(self):
        data=state()
        connected=data.get("state")=="connected"
        samples=slots(data.get("live_graph",[]) if connected else [],time.monotonic())
        scale=chart_scale(samples)
        traffic=data.get("traffic",{}) if connected else {}
        self.getControl(3).setLabel("RX  "+rate_label(traffic.get("rx_bps")))
        self.getControl(4).setLabel("TX  "+rate_label(traffic.get("tx_bps")))
        self.getControl(7).setLabel(T("connected")+" / "+str(data.get("host","")) if connected else T(data.get("state","offline")))
        for i in range(5):
            self.getControl(20+i).setLabel(f"{scale*(4-i)/4/1e6:g}")
        for i,(pair,controls) in enumerate(zip(samples,self.bars)):
            for j,control in enumerate(controls):
                value=pair[j] if pair is not None else 0
                height=min(320,max(1,round(value/scale*320)))
                geometry=(height,value>0)
                if self.drawn.get((i,j))==geometry:
                    continue
                if value:
                    control.setPosition(152+i*17+j*7,550-height)
                    control.setHeight(height)
                control.setVisible(value>0)
                self.drawn[(i,j)]=geometry

    def onClick(self, cid):
        if cid==209:
            self.finish()

    def onAction(self, action):
        if action.getId() in (9,10,92):
            self.finish()

    def finish(self):
        if hasattr(self,"done"):
            self.done.set()
        self.close()


def live_graph():
    window=None
    try:
        window=TrafficGraph("traffic.xml",ADDON.getAddonInfo("path"),"Default","720p")
        window.doModal()
    except Exception:
        D.ok(TITLE,T("graph_unavailable"))
    finally:
        if window is not None and hasattr(window,"done"):
            window.done.set()
            if hasattr(window,"worker"):
                window.worker.join(timeout=2)


ACTIONS = {201: quick, 202: choose_country, 203: manual, 204: favorites,
           205: lambda: command("disconnect"), 206: settings_dialog,
           207: diagnostics, 208: lambda: command("ip"), 210: statistics}


class Dashboard(xbmcgui.WindowXMLDialog):
    def update_labels(self):
        for cid, key in {1:"title", 2:"subtitle", 3:"status", 4:"hint", 5:"warning", 6:"independent",
                         201:"quick", 202:"countries", 203:"manual", 204:"favorites",
                         205:"disconnect", 206:"settings", 207:"diagnostics", 208:"refresh", 209:"close", 210:"statistics"}.items():
            self.getControl(cid).setLabel(T(key))
    def onInit(self):
        self.update_labels()
        self.done = threading.Event()
        self.refresh()
        self.setFocusId(201)
        self.worker = threading.Thread(target=self.poll, daemon=True)
        self.worker.start()

    def poll(self):
        while not self.done.wait(1):
            try:
                self.refresh()
            except (RuntimeError, ValueError):
                return

    def refresh(self):
        s = state()
        status = s.get("state", "offline")
        label = self.getControl(10)
        color={"connected":"FF70E1A5","connecting":"FFFFD08A","reconnecting":"FFFFD08A","retry_wait":"FFFFD08A",
               "network_wait":"FFFFA69A","error":"FFFF9B9B","disconnected":"FFC1D0D5","offline":"FFC1D0D5"}.get(status,"FFFFFFFF")
        label.setLabel("[COLOR "+color+"]"+T(status)+"[/COLOR]")
        # Status is always text labelled; colour is supplementary.
        self.getControl(11).setLabel(status_message(LANG,s.get("message", "")))
        duration = "—"
        if status == "connected" and s.get("connected_at"):
            seconds = max(0, int(time.time()-s["connected_at"]))
            duration = f"{seconds//3600:02d}:{(seconds//60)%60:02d}:{seconds%60:02d}"
        self.getControl(12).setLabel(T("server"))
        self.getControl(13).setLabel(s.get("host") or "—")
        self.getControl(14).setLabel(T("country"))
        self.getControl(15).setLabel(location_label(str(s.get("host",""))[:2],s.get("country","")) if s.get("host") else "—")
        self.getControl(30).setImage(flag(str(s.get("host",""))[:2]))
        self.getControl(16).setLabel(T("protocol_network"))
        self.getControl(17).setLabel(protocol_label(s.get("protocol") or settings(ROOT)["protocol"]) + (" / " + s["uplink"] if s.get("uplink") else ""))
        self.getControl(18).setLabel(T("public_ip"))
        self.getControl(19).setLabel(s.get("public_ip") or (T("ip_failed") if s.get("ip_error") else "—"))
        self.getControl(20).setLabel(T("tunnel_ip"))
        self.getControl(21).setLabel(s.get("tunnel_ip") or "—")
        self.getControl(22).setLabel(T("duration"))
        self.getControl(23).setLabel(duration)
        traffic=s.get("traffic",{})
        self.getControl(24).setLabel(T("traffic"))
        self.getControl(25).setLabel(byte_label(traffic.get("rx_bytes"))+" / "+byte_label(traffic.get("tx_bytes")))
        self.getControl(26).setLabel(T("current_rate"))
        self.getControl(27).setLabel(rate_label(traffic.get("rx_bps"))+" / "+rate_label(traffic.get("tx_bps")))
        self.getControl(5).setLabel(protection_label(s))
        self.setProperty("vpn_state", status)

    def onClick(self, control_id):
        if control_id == 209:
            self.finish()
        elif control_id in ACTIONS:
            try:
                ACTIONS[control_id]()
            except Exception as exc:
                D.ok(TITLE, T("technical_error")+"\n"+str(exc)[:200])
            self.update_labels()
            self.refresh()

    def onAction(self, action):
        if action.getId() in (9, 10, 92):
            self.finish()

    def finish(self):
        if hasattr(self, "done"):
            self.done.set()
        self.close()


def fallback():
    ids = list(ACTIONS)
    labels = ["quick","countries","manual","favorites","disconnect","settings","diagnostics","refresh","statistics"]
    while True:
        current = state()
        heading = TITLE + "  •  " + T(current.get("state", "offline"))
        i = D.select(heading, [T(k) for k in labels])
        if i < 0:
            break
        ACTIONS[ids[i]]()


if __name__ == "__main__":
    window = None
    try:
        window = Dashboard("dashboard.xml", ADDON.getAddonInfo("path"), "Default", "720p")
        window.doModal()
    except Exception as exc:
        xbmc.log("VPN Connect layout fallback: " + type(exc).__name__, xbmc.LOGERROR)
        fallback()
    finally:
        if window is not None and hasattr(window, "done"):
            window.done.set()
            if hasattr(window, "worker"):
                window.worker.join(timeout=2)
