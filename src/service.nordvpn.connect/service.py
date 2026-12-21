"""Kodi service entry point. Owns all processes, serializes requests and monitors VPN."""
import fcntl
import hashlib
import os
import threading
import time
from pathlib import Path
import xbmc
import xbmcaddon
import xbmcvfs
from resources.lib import nord, failover
from resources.lib.controller import Controller
from resources.lib.wireguard import WireGuardController, load_profile, pin_endpoint, profile_names, profile_dir, WG
from functools import partial
from resources.lib.network import uplink
from resources.lib.protection import Firewall, ProtectionError, effective, pin_config, local_networks
from resources.lib.metrics import Traffic, counters, BoundHTTPS, cpu_snapshot, cpu_percent, temperature, latency_test, repeat_speed, tunnel_reachable
from resources.lib.history import History, totals
from resources.lib.livegraph import LiveGraph
from resources.lib.always_on import BootGuard
from resources.lib.storage import atomic_json, credential_pair, private_dir, read_json, settings

MAX_RETRIES = 5
CONNECT_TIMEOUT = 30
RECONNECT_TIMEOUT = 25
HEALTH_INTERVAL = 10
HEALTH_FAILURES = 3
ROOT = private_dir(Path(xbmcvfs.translatePath(xbmcaddon.Addon().getAddonInfo("profile"))))
QUEUE = private_dir(ROOT / "commands")


class Service:
    def __init__(self):
        self.monitor = xbmc.Monitor()
        self.vpn = Controller(ROOT)
        self.openvpn = self.vpn
        self.wireguard = WireGuardController(ROOT)
        self.target = None
        self.request = None
        self.retries = 0
        self.retry_at = 0
        self.auth_retry_used = False
        self.authenticated_host = None
        self.health_job = None
        self.health_result = None
        self.health_at = -1e9
        self.health_failures = 0
        self.started = 0
        self.outage = 0
        self.connected_at = 0
        self.generation = 0
        self.ip_result = None
        self.ip_job = None
        self.state = {"state": "disconnected", "message": "", "host": "", "country": "",
                      "protocol": "", "public_ip": "", "tunnel_ip": "", "connected_at": 0}
        self.last_publish = 0
        self.active_id = ""
        self.uplink_iface = ""
        self.guard = Firewall(ROOT)
        self.boot = BootGuard(ROOT)
        self.boot_verified = False
        self.last_clock_checkpoint = None
        self.guard_verified = False
        self.last_guard_check = 0
        self.traffic = Traffic()
        self.graph = LiveGraph()
        self.backups=[]
        self.backup_at=0
        self.backup_attempt=-1e9
        self.backup_job=None
        self.backup_result=None
        self.failed_until={}
        self.speed_job = None
        self.speed_result = None
        self.cpu_previous=None
        self.history=None
        try:
            self.history=History(ROOT)
        except Exception:
            self.state["history_error"]=True

    def clear_backups(self):
        self.backups=[]
        self.backup_at=0
        self.backup_attempt=-1e9
        self.backup_result=None
        self.failed_until={}
        self.state.update(failover_status="failover_idle",failover_ready=0,
                          failover_from="",failover_to="")

    def failover_allowed(self):
        prefs=settings(ROOT)
        return bool(prefs.get("failover") and prefs.get("reconnect") and prefs.get("kill_switch")
                    and not self.boot.enabled and self.guard.active and self.guard_verified
                    and self.guard.options.get("kill") and self.guard.options==effective(prefs))

    def prepare_backups(self,now):
        if not self.failover_allowed():
            self.state["failover_ready"]=0
            self.state["failover_status"]="failover_locked" if self.boot.enabled else "failover_idle"
            return
        if self.backup_result is not None:
            gen,rows=self.backup_result
            self.backup_result=None
            if gen==self.generation and self.state["state"]=="connected":
                if rows or not self.backups:
                    self.backups=rows
                    self.backup_at=now
        if now-self.backup_at>failover.MAX_AGE:
            self.backups=[]
        available=[b for b in self.backups if self.failed_until.get(b["target"]["host"],0)<=now
                   and b["target"]["host"]!=self.state.get("host")]
        self.state["failover_ready"]=len(available)
        if self.backup_job and self.backup_job.is_alive():
            self.state["failover_status"]="failover_preparing"
            return
        if available and now-self.backup_at<600:
            self.state["failover_status"]="failover_ready"
            return
        if now-self.backup_attempt<60:
            self.state["failover_status"]="failover_ready" if available else "failover_unavailable"
            return
        current=dict(self.request or {})
        if not current.get("host"):
            return
        generation=self.generation
        self.backup_attempt=now
        self.state["failover_status"]="failover_preparing"
        def cancelled():
            return (generation!=self.generation or self.state.get("state")!="connected"
                    or not self.failover_allowed() or self.monitor.abortRequested())
        def job():
            try:
                rows=[] if cancelled() else failover.prepare(ROOT,current,cancelled)
            except Exception:
                rows=[]
            if not cancelled():
                self.backup_result=(generation,rows)
        self.backup_job=threading.Thread(target=job,daemon=True)
        self.backup_job.start()

    def next_backup(self,now):
        if (self.retries<2 or self.state.get("last_failure") not in failover.ROTATE_REASONS
                or not self.failover_allowed() or now-self.backup_at>failover.MAX_AGE):
            return None
        current=(self.request or {}).get("host")
        proto=(self.request or {}).get("protocol")
        # Verify the existing block before replacing only its authorized endpoint.
        try:
            if not self.guard.verify():
                self.protection_failure()
                return None
        except ProtectionError:
            self.protection_failure()
            return None
        self.failed_until={host:expiry for host,expiry in self.failed_until.items() if expiry>now}
        for i,b in enumerate(self.backups):
            target=b["target"]
            if target["protocol"]!=proto or target["host"]==current or self.failed_until.get(target["host"],0)>now:
                continue
            self.backups.pop(i)
            if current:
                self.failed_until[current]=now+600
            self.state.update(failover_status="failover_switching", failover_from=current,
                              failover_to=target["host"],failover_ready=len(self.backups))
            return b
        return None

    def checkpoint_clock(self,force=False):
        if not (self.boot.enabled and self.boot_verified and self.guard_verified
                and self.state.get("state")=="connected"):
            return
        now=time.monotonic()
        if not force and self.last_clock_checkpoint is not None and now-self.last_clock_checkpoint<30:
            return
        self.last_clock_checkpoint=now
        try:
            self.state["boot_clock_saved"]=self.boot.checkpoint_clock(force=force)
            self.state["boot_clock_error"]=""
        except Exception as exc:
            self.state["boot_clock_error"]="checkpoint_failed"
            xbmc.log("VPN Connect clock checkpoint: "+str(exc)[:120],xbmc.LOGERROR)

    def restore_clock(self):
        if not self.boot.enabled:
            return
        try:
            result=self.boot.restore_clock()
            self.state["boot_clock_restore"]=result
            self.state["boot_clock_error"]="" if result!="missing" else "checkpoint_missing"
            if result=="restored":
                xbmc.log("VPN Connect restored offline clock checkpoint",xbmc.LOGINFO)
        except Exception as exc:
            self.state["boot_clock_error"]="restore_failed"
            xbmc.log("VPN Connect clock restore: "+str(exc)[:120],xbmc.LOGERROR)

    def history_event(self,method,*args):
        # Statistics are best effort; never let storage problems affect VPN.
        if self.history is None:
            return
        try:
            getattr(self.history,method)(*args)
            self.state["history_totals"]=totals(self.history.data)
        except Exception:
            self.state["history_error"]=True

    def publish(self, **changes):
        previous=self.state.get("state")
        self.state.update(changes)
        current=self.state.get("state")
        if previous=="connected" and current!="connected":
            self.graph.reset()
            self.state["live_graph"] = []
            self.history_event("end",self.state.get("message") or current)
        elif previous!="connected" and current=="connected":
            self.history_event("begin",self.state.get("host",""),self.state.get("protocol",""),self.uplink_iface)
        self.state["updated"] = time.time()
        self.state["uplink"] = self.uplink_iface
        self.state["command_id"] = self.active_id
        self.state["retries"] = self.retries
        self.state["always_on"] = self.boot.enabled
        self.state["always_on_verified"] = self.boot_verified and self.guard_verified
        self.state["protection_active"] = self.guard.active
        self.state["protection_verified"] = self.guard_verified
        self.state["protection"] = self.guard.options if self.guard.active else effective(settings(ROOT))
        atomic_json(ROOT / "status.json", self.state)
        self.last_publish = time.monotonic()

    def reset_ip(self):
        self.generation += 1
        self.health_failures=0
        self.health_at=-1e9
        self.health_result=None
        self.state["public_ip"] = ""
        self.state["ip_error"] = ""
        self.state["traffic"] = {}
        self.state["speed"] = {}
        self.state["latency"] = {}
        self.state["measurement_running"]=False
        self.state["wg_diagnostic"] = ""
        self.traffic.reset()
        self.graph.reset()
        self.state["live_graph"] = []

    def check_ip(self):
        if self.state["state"] == "network_wait" or ((self.guard.active or self.boot.enabled) and self.state["state"] != "connected"):
            return
        if self.ip_job and self.ip_job.is_alive():
            return
        generation = self.generation
        def job():
            try:
                self.ip_result = (generation, nord.public_ip(), "")
            except Exception:
                self.ip_result = (generation, "", "ip_failed")
        self.ip_job = threading.Thread(target=job, daemon=True)
        self.ip_job.start()

    def stop(self, state="disconnected", message="", check_ip=True, release=True):
        self.request = self.target = None
        self.authenticated_host=None
        self.auth_retry_used=False
        self.clear_backups()
        self.uplink_iface = ""
        self.retry_at = self.retries = 0
        self.connected_at = self.outage = 0
        self.reset_ip()
        self.vpn.stop()
        self.checkpoint_clock(force=True)
        if release and not self.boot.enabled:
            try:
                self.guard.release()
                self.guard_verified = False
            except ProtectionError as exc:
                self.guard_verified = False
                state,message="error",str(exc)
        self.publish(state=state, message=message, host="", country="", protocol="",
                     tunnel_ip="", connected_at=0)
        if check_ip:
            self.check_ip()

    def wait_network(self, message="network_lost"):
        """Immediately clear connected state, stop only our VPN and wait for an uplink."""
        self.reset_ip()
        self.connected_at = self.outage = self.retry_at = 0
        self.uplink_iface = ""
        if self.target and self.target.get("host") and self.request:
            self.request = {"host": self.target["host"], "country": self.target.get("country", ""),
                            "protocol": self.target["protocol"]}
        if self.request and settings(ROOT).get("reconnect"):
            self.publish(state="network_wait", message=message, tunnel_ip="", connected_at=0)
            self.vpn.stop()
        else:
            self.stop("disconnected", message, check_ip=False, release=False)

    def connect_wireguard(self, request, retry=False, backup=None):
        prefs=settings(ROOT)
        opts=effective(prefs)
        armed=self.guard.active
        if self.vpn is not self.wireguard:
            if self.vpn.running() or (armed and self.guard.record.get("target",{}).get("protocol")!="wireguard"):
                self.publish(message="disconnect_first")
                return
            self.openvpn=self.vpn
            self.vpn=self.wireguard
        previous_request=self.request
        self.request=dict(request)
        self.retry_at=0
        if not retry:
            self.retries=0
        ready,iface=uplink()
        if ready is False:
            self.wait_network()
            return
        try:
            if armed and self.guard.options!=opts:
                raise ProtectionError("Disconnect first before changing protection")
            saved=self.guard.record.get("target",{}) if armed else {}
            name=request.get("host") or saved.get("host") or prefs.get("wg_host")
            names=profile_names(ROOT)
            if not name and names:
                name=names[0]
            if not name or nord.hostname(name) not in names:
                raise ValueError("wg_missing")
            name=nord.hostname(name)
            if armed and backup is None and (saved.get("protocol")!="wireguard" or saved.get("host")!=name):
                self.request=previous_request
                self.publish(message="disconnect_first")
                return
            cfg=load_profile(ROOT,name)
            if backup is not None and hashlib.sha256((profile_dir(ROOT)/(name+".conf")).read_bytes()).hexdigest()!=backup["digest"]:
                raise ProtectionError("Prepared VPN profile changed")
            endpoint=pin_endpoint(cfg,backup["endpoints"] if backup is not None else (self.guard.record.get("endpoints") if armed else None))
            target={"host":name,"country":request.get("country","") or ("Czech Republic" if name.startswith("cz") else name[:2].upper()),"protocol":"wireguard"}
            self.target=target
            self.request=dict(target)
            self.reset_ip()
            self.connected_at=self.outage=0
            self.publish(state="connecting",message="starting_wireguard",host=name,
                         country=target["country"],protocol="wireguard",tunnel_ip="",connected_at=0)
            self.uplink_iface=iface
            if any(opts.values()):
                self.guard.arm(opts,[(endpoint,cfg["port"],"udp")],local_networks(),target,None)
                self.guard_verified=True
                if self.boot.enabled:
                    self.boot.update_lans(local_networks())
                self.last_guard_check=time.monotonic()
            self.vpn.stop()
            self.vpn.start(cfg,endpoint,iface)
            self.started=time.monotonic()
        except ProtectionError as exc:
            self.guard_verified=False
            self.protection_failure(str(exc)[:240])
        except (ValueError,OSError) as exc:
            self.fail("wg_missing" if str(exc)=="wg_missing" else "wg_profile_error",permanent=True)
        except Exception as exc:
            self.fail(str(exc)[:240])

    def connect(self, request, retry=False, backup=None):
        if backup is not None and (not self.failover_allowed() or request!=backup["target"]):
            self.fail("failover_unavailable",permanent=True)
            return
        if self.boot.enabled:
            try:
                if not self.boot_verified:
                    raise ProtectionError("Always-on installation not verified")
                saved=self.boot.record()["target"]
                if (request.get("country_id") is not None or request.get("protocol")!=saved["protocol"]
                    or (request.get("host") and nord.hostname(request["host"])!=saved["host"])):
                    self.publish(message="always_on_locked")
                    return
                if not self.guard.active or not self.guard_verified:
                    self.boot.arm(self.guard,discover=True)
                    self.guard_verified=True
                self.restore_clock()
                request=dict(saved)
            except Exception:
                self.publish(state="error",message="always_on_failed")
                return
        if request.get("protocol")=="wireguard":
            return self.connect_wireguard(request,retry,backup)
        if self.vpn is self.wireguard:
            if self.vpn.proc is not None or self.guard.active:
                self.publish(message="disconnect_first")
                return
            self.vpn=self.openvpn
        # If already protected, fetch a new target via the existing tunnel BEFORE
        # stopping it. For offline reconnect, use the saved pinned config.
        was_connected=self.state["state"]=="connected" and self.vpn.running()
        previously_armed=self.guard.active
        opts=effective(settings(ROOT))
        self.request=dict(request)
        self.retry_at=0
        if not retry:
            self.retries=0
            self.target=None
        try:
            credentials=credential_pair(ROOT)
        except ValueError:
            self.stop("error","credentials_missing",False,release=False)
            return
        ready,iface=uplink()
        if ready is False:
            self.wait_network()
            return
        # Existing session is kept while a replacement is prepared; avoid direct
        # Internet bootstrap during a protected outage.
        self.reset_ip()
        self.connected_at=self.outage=0
        self.publish(state="connecting",message="getting_profile",protocol=request["protocol"],
                     host="",country="",tunnel_ip="",connected_at=0)
        try:
            pinned=None
            if backup is not None:
                self.target=dict(backup["target"])
                path=ROOT/(self.target["host"]+"."+self.target["protocol"]+".ovpn")
                raw=path.read_text(encoding="utf-8-sig")
                if hashlib.sha256(raw.encode()).hexdigest()!=backup["digest"]:
                    raise ProtectionError("Prepared VPN profile changed")
                pinned,endpoints=pin_config(raw,self.target["host"],self.target["protocol"],backup["endpoints"])
                if set(map(tuple,endpoints))!=set(map(tuple,backup["endpoints"])):
                    raise ProtectionError("Prepared VPN endpoint changed")
            elif previously_armed and (not was_connected or self.boot.enabled):
                saved=self.guard.record.get("target",{})
                requested_host=request.get("host") or saved.get("host")
                if request.get("country_id") is not None or not requested_host or nord.hostname(requested_host)!=saved.get("host") or request["protocol"]!=saved.get("protocol"):
                    raise ProtectionError("Disconnect first to change server while protected network is unavailable")
                self.target=saved
                # Pinned config came from previous HTTPS-validated provider profile.
                # Revalidate from original cached profile rather than accepting arbitrary config text.
                path=ROOT/(saved["host"]+"."+saved["protocol"]+".ovpn")
                raw=path.read_text(encoding="utf-8-sig")
                pinned,endpoints=pin_config(raw,saved["host"],saved["protocol"],self.guard.record.get("endpoints",[]))
                if self.boot.enabled and set(map(tuple,endpoints))!=set(map(tuple,self.boot.record()["endpoints"])):
                    raise ProtectionError("Always-on cached endpoint changed; disable first")
            else:
                if request.get("host"):
                    self.target={"host":nord.hostname(request["host"]),"country":request.get("country",""),
                                 "protocol":nord.protocol(request["protocol"])}
                else:
                    self.target=nord.recommendations(request["protocol"],request.get("country_id"),1)[0]
                raw=nord.profile(ROOT,self.target["host"],self.target["protocol"])
                if any(opts.values()):
                    pinned,endpoints=pin_config(raw,self.target["host"],self.target["protocol"])
            self.request={"host":self.target["host"],"country":self.target.get("country",""),
                          "protocol":self.target["protocol"]}
            if self.monitor.abortRequested():
                return
            self.publish(host=self.target["host"],country=self.target.get("country",""),message="starting_openvpn")
            self.uplink_iface=iface
            if any(opts.values()):
                if previously_armed and opts!=self.guard.options:
                    raise ProtectionError("Disconnect first before changing protection")
                self.guard.arm(opts,endpoints,local_networks(),self.target,pinned)
                self.guard_verified=True
                if self.boot.enabled:
                    self.boot.update_lans(local_networks())
                self.last_guard_check=time.monotonic()
            elif previously_armed:
                raise ProtectionError("Disconnect first to release protection")
            self.vpn.stop()
            if pinned is not None:
                self.vpn.start(raw,self.target,credentials,prepared=pinned)
            else:
                self.vpn.start(raw,self.target,credentials)
            self.started=time.monotonic()
        except ProtectionError as exc:
            self.guard_verified=False
            self.protection_failure(str(exc)[:240])
        except ValueError as exc:
            self.fail(str(exc)[:240],permanent=True)
        except Exception as exc:
            self.fail(str(exc)[:240])

    def protection_failure(self,reason="Protection rules changed or could not be verified"):
        # Retain a live tunnel if repair fails: removing its routes would
        # deliberately expose the uplink when the blocking rules are unknown.
        self.guard_verified=False
        self.last_guard_check=time.monotonic()
        if self.guard.active:
            try:
                self.guard_verified=self.guard.repair() is True
            except Exception:
                self.guard_verified=False
        if self.guard_verified:
            self.fail(reason,permanent=True)
        else:
            self.request=self.target=None
            self.retry_at=0
            self.reset_ip()
            self.publish(state="error",message=reason+"; protection not verified",
                         tunnel_ip="",connected_at=0)

    def check_health(self,now):
        if not self.failover_allowed():
            self.health_failures=0
            return
        if self.health_result is not None:
            generation,ok=self.health_result
            self.health_result=None
            if generation==self.generation:
                self.health_failures=0 if ok else self.health_failures+1
                if self.health_failures>=HEALTH_FAILURES:
                    self.fail("connection_timeout")
                    return
        if now-self.health_at<HEALTH_INTERVAL or (self.health_job and self.health_job.is_alive()):
            return
        generation=self.generation
        address=self.state.get("tunnel_ip")
        tunnel=WG if self.vpn is self.wireguard else "tunvpnconn"
        self.health_at=now
        def job():
            self.health_result=(generation,tunnel_reachable(address,tunnel))
        self.health_job=threading.Thread(target=job,daemon=True)
        self.health_job.start()

    def fail(self, reason, permanent=False):
        self.state["last_failure"] = str(reason)[:240]
        self.state["last_failure_at"] = time.time()
        auth_failed = self.vpn.auth_failed() if self.vpn.proc is not None else False
        self.vpn.stop()
        self.reset_ip()
        if auth_failed:
            if (not permanent and not self.auth_retry_used and self.request
                and self.authenticated_host and self.request.get("host")==self.authenticated_host
                and settings(ROOT).get("reconnect")):
                self.auth_retry_used=True
                self.retries+=1
                self.retry_at=time.monotonic()+5
                self.publish(state="retry_wait",message="auth_failed",tunnel_ip="",connected_at=0)
            else:
                self.stop("error", "auth_failed", False, release=False)
        elif (not permanent and self.request and settings(ROOT).get("reconnect") and self.retries < MAX_RETRIES
              and "Another OpenVPN" not in reason and "Unsupported" not in reason and "Invalid" not in reason):
            self.retries += 1
            delay = min(60, 5 * 2 ** (self.retries - 1))
            self.retry_at = time.monotonic() + delay
            self.publish(state="retry_wait", message=reason, tunnel_ip="", connected_at=0)
        else:
            self.request = self.target = None
            self.retry_at = 0
            self.publish(state="error", message=reason, tunnel_ip="", connected_at=0)

    def start_speed(self,kind="speed"):
        if kind not in ("speed","speed_series","latency"):
            return
        field="latency" if kind=="latency" else "speed"
        if self.state["state"]!="connected" or not self.state.get("tunnel_ip"):
            self.publish(**{field:{"error":"speed_not_connected"}})
            return
        if self.speed_job and self.speed_job.is_alive():
            return
        gen=self.generation
        address=self.state["tunnel_ip"]
        tunnel=WG if self.vpn is self.wireguard else "tunvpnconn"
        self.publish(measurement_running=True,**{field:{"running":True}})
        def job():
            try:
                cancel=lambda: gen!=self.generation or self.monitor.abortRequested()
                if kind=="latency":
                    result=latency_test(address,tunnel,cancel)
                else:
                    result=repeat_speed(address,cancel,connection=partial(BoundHTTPS,tunnel=tunnel),
                                        rounds=3 if kind=="speed_series" else 1)
            except Exception:
                result={"error":"latency_failed" if kind=="latency" else "speed_failed"}
            self.speed_result=(gen,field,result)
        self.speed_job=threading.Thread(target=job,daemon=True)
        self.speed_job.start()

    def commands(self):
        for path in sorted(QUEUE.glob("*.json")):
            cmd = read_json(path, {})
            try:
                age = time.time() - path.stat().st_mtime
                path.unlink()
            except OSError:
                continue
            if age > 120 or not isinstance(cmd, dict):
                continue
            self.active_id = str(cmd.get("id", ""))
            try:
                action = cmd.get("action")
                if action == "connect":
                    proto = cmd.get("protocol", "udp")
                    if proto!="wireguard":
                        proto=nord.protocol(proto)
                    req = {"protocol": proto}
                    if cmd.get("host"):
                        req.update(host=nord.hostname(cmd["host"]), country=str(cmd.get("country", ""))[:100])
                    elif cmd.get("country_id") is not None:
                        req["country_id"] = int(cmd["country_id"])
                    self.authenticated_host=None
                    self.auth_retry_used=False
                    self.clear_backups()
                    self.state["last_failure"] = ""
                    self.state["last_failure_at"] = 0
                    self.connect(req)
                elif action == "disconnect":
                    self.stop()
                elif action == "always_on_enable":
                    if (self.state.get("state")!="connected" or not self.guard_verified
                        or not settings(ROOT).get("kill_switch")):
                        self.publish(message="always_on_require")
                    else:
                        try:
                            self.boot.install(self.guard,local_networks())
                            self.boot.arm(self.guard,discover=True)
                            self.guard_verified=self.guard.verify()
                            self.boot_verified=self.guard_verified
                            self.checkpoint_clock(force=True)
                            self.publish(message="always_on_ready" if self.boot_verified else "always_on_failed")
                        except Exception as exc:
                            self.boot_verified=False
                            self.publish(message="always_on_failed")
                            xbmc.log("VPN Connect always-on install: "+str(exc)[:240],xbmc.LOGERROR)
                elif action == "always_on_disable":
                    try:
                        self.boot.disable()
                        self.boot_verified=False
                        self.stop()
                    except Exception as exc:
                        self.publish(message="always_on_failed")
                        xbmc.log("VPN Connect always-on disable: "+str(exc)[:240],xbmc.LOGERROR)
                elif action == "ip":
                    self.check_ip()
                    self.publish()
                elif action in ("speed","speed_series","latency"):
                    self.start_speed(action)
                elif action=="history_clear":
                    if self.state.get("state") in ("disconnected","error") and not self.guard.active:
                        self.history_event("clear")
                        self.publish()
            except Exception as exc:
                self.publish(state="error", message=str(exc)[:240])

    def tick(self):
        now = time.monotonic()
        snapshot=cpu_snapshot()
        self.state["system_metrics"]={"cpu_percent":cpu_percent(self.cpu_previous,snapshot),
                                       "temperature_c":temperature()}
        self.cpu_previous=snapshot
        ready, iface = uplink()
        if self.guard.active and now-self.last_guard_check>=10:
            try:
                self.guard_verified=self.guard.verify()
            except ProtectionError:
                self.guard_verified=False
            self.last_guard_check=now
            if not self.guard_verified:
                self.protection_failure()
        self.commands()
        if self.guard.active and not self.guard_verified:
            return
        if self.state["state"]=="error" and not self.request and self.vpn.proc is not None:
            self.vpn.stop()
            return
        if self.state["state"] == "network_wait":
            if not settings(ROOT).get("reconnect") or not self.request:
                self.stop(check_ip=False,release=False)
            elif ready is True:
                self.connect(dict(self.request), retry=True)
            elif now - self.last_publish >= 2:
                self.publish()
            return
        if self.request and ready is False:
            self.wait_network()
            return
        if self.request and self.vpn.proc is not None and ready is True and self.uplink_iface and iface != self.uplink_iface:
            self.wait_network("network_changed")
            return
        if self.request and ready is True and not self.uplink_iface:
            self.uplink_iface = iface
        if self.retry_at and now >= self.retry_at:
            if settings(ROOT).get("reconnect") and self.request:
                backup=self.next_backup(now) if ready is True else None
                if backup is not None:
                    self.connect(dict(backup["target"]),retry=True,backup=backup)
                elif self.request:
                    self.connect(self.request, retry=True)
            else:
                self.stop(release=False)
        if self.vpn.proc is not None:
            if self.vpn.auth_failed():
                self.fail("auth_failed")
            elif not self.vpn.running():
                tail = self.vpn.log_tail()
                reason = "wg_exited" if self.vpn is self.wireguard else "openvpn_exited"
                if "Options error" in tail:
                    reason = "openvpn_options"
                self.fail(reason)
            else:
                current = self.vpn.status()
                if current and current["state"] == "CONNECTED" and current["detail"] == "SUCCESS":
                    if self.state["state"] != "connected":
                        self.connected_at = time.time()
                        self.outage = 0
                        self.retries = 0
                        self.auth_retry_used=False
                        self.authenticated_host=(self.request or {}).get("host")
                        self.publish(state="connected", message="", tunnel_ip=current["tunnel_ip"],
                                     connected_at=self.connected_at)
                        atomic_json(ROOT / "last.json", self.request)
                        self.checkpoint_clock(force=True)
                        self.check_ip()
                        if self.state.get("failover_status")=="failover_switching":
                            self.state["failover_status"]="failover_ready"
                        self.backup_attempt=-1e9
                elif self.state["state"] == "connected":
                    # A single failed management query is an unknown state, not a connected claim.
                    self.outage = now
                    self.reset_ip()
                    self.publish(state="reconnecting", message="monitor_wait", connected_at=0, tunnel_ip="")
                elif self.state["state"] == "reconnecting":
                    if now - self.outage > RECONNECT_TIMEOUT:
                        self.fail("connection_timeout")
                elif now - self.started > CONNECT_TIMEOUT:
                    self.fail("connection_timeout")
        if self.state["state"]=="connected":
            self.check_health(now)
        if self.state["state"]=="connected":
            self.prepare_backups(now)
            self.checkpoint_clock()
            current_counters=counters(Path("/sys/class/net")/WG/"statistics") if self.vpn is self.wireguard else counters()
            self.state["traffic"]=self.traffic.sample(current_counters,now)
            self.graph.sample(self.state["traffic"],now)
            self.state["live_graph"]=self.graph.snapshot()
            self.history_event("sample",current_counters)
            if self.vpn is self.wireguard:
                self.state["wg_diagnostic"]=self.vpn.log_tail()
        if self.speed_result:
            gen,field,result=self.speed_result
            self.speed_result=None
            if gen==self.generation and self.state["state"]=="connected":
                self.history_event("measurement",field,self.state.get("host",""),self.state.get("protocol",""),result)
                self.publish(measurement_running=False,**{field:result})
        if self.ip_result:
            gen, value, error = self.ip_result
            self.ip_result = None
            if gen == self.generation:
                self.publish(public_ip=value, ip_error=error)
            elif self.state["state"] in ("connected", "disconnected"):
                self.check_ip()
        if now - self.last_publish >= 2:
            self.publish()

    def run(self):
        # Repair a persisted guard before removing routes left by an interrupted
        # service. Session markers are private and all rules are regenerated.
        if self.guard.active and not self.boot.enabled:
            try:
                record=self.guard.record
                self.guard.arm(self.guard.options,record["endpoints"],local_networks(),record["target"],None)
                self.guard_verified=self.guard.verify()
                if not self.guard_verified:
                    raise ProtectionError("Firewall recovery failed")
            except Exception:
                self.protection_failure("Firewall recovery failed")
                self.publish(state="error",message="Protection recovery needed; select Disconnect")
                # No teardown of an existing tunnel when its blocking rules are unknown.
                return
        if self.boot.enabled:
            try:
                self.boot.arm(self.guard,discover=True)
                self.guard_verified=self.guard.verify()
                self.boot.check_order()
                self.boot.call("is-active", "vpn-connect-guard.service")
                self.boot_verified=True
            except Exception as exc:
                self.boot_verified=False
                xbmc.log("VPN Connect boot verification: "+str(exc)[:240],xbmc.LOGERROR)
        if not self.boot.enabled or self.boot_verified:
            self.wireguard.recover()
            self.vpn.recover()
        self.publish()
        prefs = settings(ROOT)
        if self.boot.enabled and not self.boot_verified:
            self.publish(state="error",message="always_on_failed")
        elif self.guard.active:
            # An abnormal service exit can leave guard rules in the kernel.
            # Re-arm from the saved exact server and cached profile, or keep
            # the block until explicit Disconnect if recovery is not possible.
            target=self.guard.record.get("target",{})
            if target and effective(prefs)==self.guard.options:
                self.request=dict(target)
                if not self.monitor.waitForAbort(5):
                    self.connect(self.request,retry=True)
            else:
                self.publish(state="error",message="Protection recovery needed; select Disconnect")
        elif prefs.get("autostart"):
            # Give ConnMan time to bring networking up.
            if not self.monitor.waitForAbort(5):
                last = read_json(ROOT / "last.json", {})
                req = dict(last) if isinstance(last, dict) else {}
                protocol=prefs.get("protocol","udp")
                if protocol=="wireguard":
                    req={"protocol":protocol,"host":prefs.get("wg_host") or (req.get("host") if req.get("protocol")==protocol else None)}
                elif req.get("protocol")=="wireguard":
                    req={"protocol":protocol}
                else:
                    req["protocol"]=protocol
                self.connect(req)
        try:
            while not self.monitor.abortRequested():
                try:
                    self.tick()
                except Exception as exc:
                    xbmc.log("VPN Connect service tick: " + type(exc).__name__, xbmc.LOGERROR)
                    self.publish(state="error", message="service_error")
                if self.monitor.waitForAbort(1):
                    break
        finally:
            if self.guard.active and not self.guard_verified:
                self.publish(state="offline",message="Protection not verified")
            else:
                self.stop(check_ip=False)
                self.publish(state="offline")


if __name__ == "__main__":
    with open(ROOT / "service.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            xbmc.log("VPN Connect: service already running", xbmc.LOGWARNING)
        else:
            service = Service()
            try:
                service.run()
            except Exception as exc:
                service.publish(state="error", message="service_error")
                xbmc.log("VPN Connect service: " + type(exc).__name__, xbmc.LOGERROR)
                try:
                    service.vpn.stop()
                except Exception:
                    pass
