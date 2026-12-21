"""Private, bounded VPN session and measurement history. Single service writer.
Daily counters assign each observed byte delta to the local date of the sample.
"""
import datetime
import math
import time
from pathlib import Path
from .storage import atomic_json, read_json

FILE="metrics_history.json"
MAX_DAYS=90
MAX_SESSIONS=500
MAX_MEASUREMENTS=200
CHECKPOINT=60


def day_key(now):
    return datetime.date.fromtimestamp(now).isoformat()


def blank():
    return {"version":1,"sessions":[],"measurements":[],"daily":{},"active":None}


def read_history(root):
    data=read_json(Path(root)/FILE,None)
    if not isinstance(data,dict) or data.get("version")!=1:
        return blank()
    result=blank()
    for name in ("sessions","measurements"):
        if isinstance(data.get(name),list):
            result[name]=[x for x in data[name] if isinstance(x,dict)]
    if isinstance(data.get("daily"),dict):
        result["daily"]={k:v for k,v in data["daily"].items() if isinstance(k,str) and isinstance(v,dict)}
    if isinstance(data.get("active"),dict):
        result["active"]=data["active"]
    return result


def totals(data,now=None):
    today=day_key(time.time() if now is None else now)
    result={name:{"rx_bytes":0,"tx_bytes":0} for name in ("today","month")}
    for day,record in data.get("daily",{}).items():
        for period,match in (("today",day==today),("month",day.startswith(today[:7]) and day<=today)):
            if match:
                for key in ("rx_bytes","tx_bytes"):
                    v=record.get(key,0)
                    if isinstance(v,int) and v>=0:
                        result[period][key]+=v
    return result


class History:
    def __init__(self,root,wall=time.time,mono=time.monotonic):
        self.root=Path(root)
        self.wall,self.mono=wall,mono
        self.data=read_history(root)
        self.last=None
        self.start_mono=0
        self.saved_mono=mono()
        self.dirty=False
        # A previous process can disappear without a final checkpoint.
        if self.data["active"]:
            row=self.data["active"].copy()
            row["end"]=row.get("last_seen",row.get("start",wall()))
            row["reason"]="history_interrupted"
            self.data["sessions"].append(row)
            self.data["active"]=None
            self.flush()

    def prune(self):
        now=self.wall()
        cutoff=(datetime.date.fromtimestamp(now)-datetime.timedelta(days=MAX_DAYS-1)).isoformat()
        today=day_key(now)
        self.data["daily"]={k:v for k,v in self.data["daily"].items() if cutoff<=k<=today}
        earliest=now-MAX_DAYS*86400
        for key,limit in (("sessions",MAX_SESSIONS),("measurements",MAX_MEASUREMENTS)):
            self.data[key]=[r for r in self.data[key] if isinstance(r.get("start"),(int,float))
                            and earliest<=r["start"]<=now+86400][-limit:]

    def flush(self):
        self.prune()
        self.dirty=True
        atomic_json(self.root/FILE,self.data)
        self.saved_mono=self.mono()
        self.dirty=False

    def begin(self,host,protocol,uplink):
        if self.data["active"]:
            self.end("history_replaced")
        now=self.wall()
        self.start_mono=self.mono()
        self.last=None
        self.data["active"]={"host":str(host)[:100],"protocol":str(protocol)[:20],
                             "uplink":str(uplink)[:20],"start":now,"last_seen":now,
                             "duration":0,"rx_bytes":0,"tx_bytes":0}
        self.flush()

    def sample(self,current):
        row=self.data["active"]
        if not row:
            return
        now=self.wall()
        row["last_seen"]=now
        row["duration"]=int(max(0,self.mono()-self.start_mono))
        if current is not None:
            current=tuple(int(x) for x in current)
            if self.last is not None and all(x>=y for x,y in zip(current,self.last)):
                delta=tuple(x-y for x,y in zip(current,self.last))
                bucket=self.data["daily"].setdefault(day_key(now),{"rx_bytes":0,"tx_bytes":0})
                for k,v in zip(("rx_bytes","tx_bytes"),delta):
                    row[k]+=v
                    bucket[k]+=v
            self.last=current
        else:
            self.last=None  # Do not assume continuity across a missing interface.
        self.dirty=True
        if self.mono()-self.saved_mono>=CHECKPOINT:
            self.flush()

    def end(self,reason=""):
        row=self.data["active"]
        if row:
            row=row.copy()
            row["end"]=max(row["start"],self.wall())
            known={"disconnected","connecting","reconnecting","error","offline","network_wait",
                   "network_changed","network_lost","monitor_wait","retry_wait","wg_exited","openvpn_exited",
                   "auth_failed","connection_timeout","history_replaced"}
            row["reason"]=reason if reason in known else "history_error_end"
            self.data["sessions"].append(row)
            self.data["active"]=None
            self.last=None
            self.flush()

    def measurement(self,kind,host,protocol,result):
        # Only numeric measurement results, no arbitrary logs, addresses or keys.
        keys=("download","upload","download_min","download_max","upload_min","upload_max",
              "rounds","cpu_percent","attempts","success","failure_percent","median_ms","min_ms","max_ms","spread_ms")
        clean={k:result[k] for k in keys if isinstance(result.get(k),(int,float)) and math.isfinite(result[k])}
        if not clean:
            return
        self.data["measurements"].append(dict(start=self.wall(),kind=kind,host=str(host)[:100],
                                             protocol=str(protocol)[:20],result=clean))
        self.flush()

    def clear(self):
        if self.data["active"]:
            raise ValueError("Disconnect before clearing history")
        self.data=blank()
        self.flush()
