"""Per-tunnel counters and a bounded, user-started HTTPS throughput test."""
import http.client
import socket
import ssl
import time
from pathlib import Path
from .protection import TUN

DOWN=8*1024*1024
UP=2*1024*1024
HOST="speed.cloudflare.com"


def counters(directory=Path("/sys/class/net")/TUN/"statistics"):
    try:
        return int((directory/"rx_bytes").read_text()),int((directory/"tx_bytes").read_text())
    except (OSError,ValueError):
        return None


class Traffic:
    def __init__(self):
        self.reset()

    def reset(self):
        self.base=self.last=None
        self.last_time=0

    def sample(self,current,now):
        if current is None:
            return {}
        if self.base is None or any(x<y for x,y in zip(current,self.last)):
            self.base=self.last=current
            self.last_time=now
            return dict(rx_bytes=0,tx_bytes=0,rx_bps=0,tx_bps=0)
        delta=max(now-self.last_time,0.001)
        out=dict(rx_bytes=current[0]-self.base[0],tx_bytes=current[1]-self.base[1],
                 rx_bps=8*(current[0]-self.last[0])/delta,tx_bps=8*(current[1]-self.last[1])/delta)
        self.last,self.last_time=current,now
        return out


class BoundHTTPS(http.client.HTTPSConnection):
    """Only permit IPv4 sockets bound to the named tunnel device and address."""
    def __init__(self,address,timeout=8,tunnel=TUN):
        super().__init__(HOST,443,timeout=timeout,context=ssl.create_default_context())
        self.address=address
        self.tunnel=tunnel

    def connect(self):
        last=None
        for ai in socket.getaddrinfo(HOST,443,socket.AF_INET,socket.SOCK_STREAM):
            sock=socket.socket(ai[0],ai[1],ai[2])
            try:
                sock.settimeout(self.timeout)
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,(self.tunnel+"\0").encode())
                sock.bind((self.address,0))
                sock.connect(ai[4])
                self.sock=self._context.wrap_socket(sock,server_hostname=HOST)
                return
            except OSError as exc:
                last=exc
                sock.close()
        raise OSError("Tunnel-bound speed test unavailable") from last


def speed_test(address,cancelled=lambda:False,connection=BoundHTTPS):
    """Approximate single-stream transfer rates, not a line-capacity benchmark."""
    def measure(method,path,body,n):
        if cancelled():
            raise OSError("Speed test cancelled")
        conn=connection(address)
        start=time.monotonic()
        try:
            conn.request(method,path,body=body,headers={"Cache-Control":"no-cache","Content-Type":"application/octet-stream"})
            response=conn.getresponse()
            if response.status!=200:
                raise OSError("Speed test endpoint returned "+str(response.status))
            count=0
            while True:
                if cancelled() or time.monotonic()-start>35:
                    raise OSError("Speed test timed out or cancelled")
                chunk=response.read(65536)
                if not chunk:
                    break
                count+=len(chunk)
                if count>n+65536:
                    raise OSError("Unexpected speed test response size")
            elapsed=max(time.monotonic()-start,0.001)
            if method=="GET" and count!=n:
                raise OSError("Incomplete download")
            return round(n*8/elapsed/1e6,2)
        finally:
            conn.close()
    down=measure("GET",f"/__down?bytes={DOWN}&nonce={time.time_ns()}",None,DOWN)
    up=measure("POST","/__up",b"\x00"*UP,UP)
    return {"download":down,"upload":up}


def cpu_snapshot(path=Path("/proc/stat")):
    """System-wide aggregate CPU jiffies, excluding guest double counting."""
    try:
        with path.open(encoding="ascii") as stream:
            cols=stream.readline().split()
        if cols[0]!="cpu" or len(cols)<5:
            return None
        values=[int(v) for v in cols[1:9]]
        idle=sum(values[3:5])
        return sum(values),idle
    except (OSError,ValueError,IndexError):
        return None


def cpu_percent(before,after):
    if not before or not after:
        return None
    total=after[0]-before[0]
    idle=after[1]-before[1]
    if total<=0 or idle<0 or idle>total:
        return None
    return round(100*(total-idle)/total,1)


def temperature(path=Path("/sys/class/thermal/thermal_zone0/temp")):
    try:
        value=int(path.read_text().strip())/1000
        return round(value,1) if -30<=value<=150 else None
    except (OSError,ValueError):
        return None


def latency_test(address,tunnel,cancelled=lambda:False,connect_socket=socket.socket,
                 monotonic=time.monotonic,pause=time.sleep):
    """Five TCP connection-time probes to 1.1.1.1:443, not ICMP RTT.
    A numeric destination avoids DNS; no fallback to an unbound socket.
    """
    from statistics import median
    if tunnel not in (TUN,"wgvpnconn"):
        raise ValueError("Invalid tunnel")
    samples=[]
    for i in range(5):
        if cancelled():
            raise OSError("Latency test cancelled")
        try:
            with connect_socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,(tunnel+"\0").encode())
                sock.bind((address,0))
                start=monotonic()
                sock.connect(("1.1.1.1",443))
                samples.append(round(max(0,monotonic()-start)*1000,2))
        except OSError:
            pass
        if i<4:
            pause(0.25)
    if cancelled():
        raise OSError("Latency test cancelled")
    result={"attempts":5,"success":len(samples),"failure_percent":(5-len(samples))*20}
    if samples:
        result.update(median_ms=round(median(samples),2),min_ms=min(samples),max_ms=max(samples),
                      spread_ms=round(max(samples)-min(samples),2))
    else:
        result["error"]="latency_failed"
    return result


def repeat_speed(address,cancelled=lambda:False,connection=BoundHTTPS,rounds=1,
                 measure=speed_test,snapshot=cpu_snapshot):
    """Median of one or three complete measurements; CPU load is device-wide."""
    from statistics import median
    if rounds not in (1,3):
        raise ValueError("Invalid measurement count")
    rows=[]
    for _ in range(rounds):
        if cancelled():
            raise OSError("Speed test cancelled")
        before=snapshot()
        result=measure(address,cancelled,connection=connection)
        cpu=cpu_percent(before,snapshot())
        rows.append({"download":result["download"],"upload":result["upload"],"cpu_percent":cpu})
    if cancelled():
        raise OSError("Speed test cancelled")
    result={"rounds":rounds,"samples":rows}
    for key in ("download","upload"):
        values=[r[key] for r in rows]
        result[key]=round(median(values),2)
        result[key+"_min"]=min(values)
        result[key+"_max"]=max(values)
    cpu=[r["cpu_percent"] for r in rows if r["cpu_percent"] is not None]
    if cpu:
        result["cpu_percent"]=round(median(cpu),1)
    return result


def tunnel_reachable(address,tunnel,connect_socket=socket.socket):
    """Optional failover liveness probe, no DNS, HTTP payload or unbound fallback.
    Either of two independent IPv4 HTTPS endpoints is sufficient.
    """
    if tunnel not in (TUN,"wgvpnconn") or not address:
        return False
    for target in ("1.1.1.1","9.9.9.9"):
        try:
            with connect_socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,(tunnel+"\0").encode())
                sock.bind((address,0))
                sock.connect((target,443))
                return True
        except OSError:
            continue
    return False
