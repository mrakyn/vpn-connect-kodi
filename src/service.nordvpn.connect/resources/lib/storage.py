"""Private atomic file storage and IPC. No credentials in the IPC/status files."""
import json
import os
import tempfile
import time
import uuid
from pathlib import Path

DEFAULTS = {"language": "auto", "quick_best": False, "failover": False, "wg_seed": "", "protocol": "udp", "wg_host": "", "autostart": False, "reconnect": True, "last": {}, "favorites": [], "kill_switch": False, "dns_protection": False, "ipv6_protection": False}


def private_dir(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    return path


def atomic_bytes(path, data):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def atomic_json(path, value):
    atomic_bytes(path, json.dumps(value, ensure_ascii=False).encode("utf-8"))


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return default


def settings(root):
    data = read_json(root / "preferences.json", {})
    return {**DEFAULTS, **(data if isinstance(data, dict) else {})}


def patch_settings(root, **values):
    # The GUI is the only writer during normal use.
    atomic_json(root / "preferences.json", {**settings(root), **values})


def credential_pair(root):
    data = read_json(root / "credentials.json", {})
    return validate_credentials(data.get("username", ""), data.get("password", ""))


def validate_credentials(username, password):
    if not all(isinstance(s, str) and s and len(s) <= 512 and not any(c in s for c in "\r\n\0") for s in (username, password)):
        raise ValueError("credentials")
    return username, password


def send(root, action, **data):
    queue = private_dir(root / "commands")
    ident = f"{time.time_ns():020d}-{uuid.uuid4().hex}"
    atomic_json(queue / (ident + ".json"), {"id": ident, "action": action, **data})
    return ident
