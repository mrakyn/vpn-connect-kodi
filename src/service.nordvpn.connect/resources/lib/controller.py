"""Foreground child process controller, owned by the Kodi background service."""
import os
import signal
import socket
import subprocess
import time
from pathlib import Path
from .profile import prepare
from .storage import atomic_bytes

OPENVPN = "/usr/bin/openvpn"


def management_state(socket_path, timeout=1.0):
    """Query OpenVPN management state over a private Unix socket."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(socket_path))
            conn.sendall(b"state\n")
            data = b""
            until = time.monotonic() + timeout
            while b"\nEND" not in data and len(data) < 65536 and time.monotonic() < until:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        if b"\nEND" not in data:
            return None
        for line in reversed(data.decode("utf-8", "replace").splitlines()):
            columns = line.split(",")
            if len(columns) >= 3 and columns[0].isdigit():
                return {"state": columns[1], "detail": columns[2], "tunnel_ip": columns[3] if len(columns)>3 else ""}
    except OSError:
        pass
    return None


def owned_pid(root):
    """Only recognize a process with our unique absolute config argument."""
    try:
        pid = int((root / "openvpn.pid").read_text().strip())
        if pid <= 1:
            return None
        args = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        wanted = os.fsencode(str(root / "active.ovpn"))
        if args and Path(os.fsdecode(args[0])).name == "openvpn" and wanted in args and b"--config" in args:
            return pid
    except (OSError, ValueError):
        pass
    return None


def other_openvpn():
    for path in Path("/proc").glob("[0-9]*/comm"):
        try:
            if path.read_text().strip() == "openvpn":
                return True
        except OSError:
            pass
    return False


class Controller:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.socket = root / "m.sock"
        self.log = root / "openvpn.log"
        self.auth = root / "auth.txt"

    def clean_files(self):
        for path in (self.socket, self.root / "openvpn.pid", self.auth):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def recover(self):
        # Kodi can be killed while its foreground OpenVPN survives. Never kill a foreign tunnel.
        pid = owned_pid(self.root)
        if pid:
            try:
                os.kill(pid, signal.SIGTERM)
                deadline = time.monotonic() + 8
                while owned_pid(self.root) == pid and time.monotonic() < deadline:
                    time.sleep(0.25)
                if owned_pid(self.root) == pid:
                    os.kill(pid, signal.SIGKILL)
                    deadline = time.monotonic() + 2
                    while owned_pid(self.root) == pid and time.monotonic() < deadline:
                        time.sleep(0.1)
            except ProcessLookupError:
                pass
            if owned_pid(self.root):
                raise RuntimeError("Could not stop previous owned VPN process")
        self.clean_files()

    def start(self, raw, target, credentials, prepared=None):
        self.stop()
        if not os.path.isfile(OPENVPN):
            raise RuntimeError("OpenVPN not found")
        if other_openvpn():
            raise RuntimeError("Another OpenVPN process is running. Stop it first.")
        if len(os.fsencode(str(self.socket))) >= 104:
            raise RuntimeError("Management socket path too long")
        config = prepared if prepared is not None else prepare(raw, target["host"], target["protocol"])
        if Path("/sys/class/net/tunvpnconn").exists():
            raise RuntimeError("VPN interface tunvpnconn already exists")
        atomic_bytes(self.root / "active.ovpn", config.encode("utf-8"))
        atomic_bytes(self.auth, ("\n".join(credentials) + "\n").encode("utf-8"))
        # Create with 0600; OpenVPN inherits this descriptor, not a shell command.
        atomic_bytes(self.log, b"")
        args = [OPENVPN, "--config", str(self.root / "active.ovpn"),
                "--auth-user-pass", str(self.auth), "--management", str(self.socket), "unix",
                "--writepid", str(self.root / "openvpn.pid")]
        try:
            with self.log.open("ab", buffering=0) as log:
                self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log,
                                             stderr=subprocess.STDOUT, cwd=str(self.root),
                                             start_new_session=True, close_fds=True)
        except Exception:
            self.clean_files()
            raise

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def status(self):
        return management_state(self.socket) if self.running() else None

    def log_tail(self, size=8192):
        try:
            with self.log.open("rb") as log:
                log.seek(0, 2)
                log.seek(max(0, log.tell() - size))
                return log.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def auth_failed(self):
        return "AUTH_FAILED" in self.log_tail()

    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
            self.proc = None
        self.clean_files()
