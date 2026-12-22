"""Agent state on disk: server URL, device credential and log cursors.

The state directory must be readable only by the agent's account (the install
scripts set this up). Files are written atomically and, on POSIX, with mode
0600 so the device credential is never world-readable.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

STATE_FILE = "state.json"
CURSORS_FILE = "cursors.json"
SNMP_FILE = "snmp.json"  # SNMP community strings: kept on this machine, never sent to the server
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ConfigError(Exception):
    pass


def default_state_dir() -> Path:
    env = os.environ.get("CYBERGUARD_AGENT_STATE")
    if env:
        return Path(env)
    if sys.platform.startswith("win"):
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "CyberGuardAgent"
    if sys.platform.startswith("linux"):
        return Path("/var/lib/cyberguard-agent")
    return Path.home() / ".cyberguard-agent"


def normalize_server(url: str) -> str:
    """Require HTTPS, except for a server on this machine (local testing)."""
    url = (url or "").strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ConfigError("Server must be a URL like https://cyberguard.example.com")
    if parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS:
        raise ConfigError("Refusing plain HTTP: the device credential would travel unencrypted. Use https://.")
    if parts.query or parts.fragment or parts.username or parts.password:
        raise ConfigError("Server URL must not contain credentials, a query or a fragment.")
    return url


def _write_private(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        if os.name == "posix":
            os.chmod(tmp, 0o600)
            # Written by root (e.g. `sudo ... snmp-profile set`) into the service's directory:
            # hand the file to the directory's owner so the service account can read it.
            st = os.stat(path.parent)
            if os.geteuid() == 0 and st.st_uid != 0:
                os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read(path: Path) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Cannot read {path}: {exc}") from exc


class State:
    def __init__(self, directory: Path | str | None = None):
        self.dir = Path(directory) if directory else default_state_dir()

    # device identity -------------------------------------------------------
    def load(self) -> dict:
        return _read(self.dir / STATE_FILE)

    def save(self, data: dict) -> None:
        _write_private(self.dir / STATE_FILE, data)

    def enrolled(self) -> bool:
        data = self.load()
        return bool(data.get("credential") and data.get("server"))

    # log cursors ------------------------------------------------------------
    def cursors(self) -> dict:
        return _read(self.dir / CURSORS_FILE)

    def save_cursors(self, data: dict) -> None:
        _write_private(self.dir / CURSORS_FILE, data)

    # SNMP profiles (community strings stay on the collector) ------------------
    def snmp_profiles(self) -> dict:
        data = _read(self.dir / SNMP_FILE).get("profiles", {})
        return data if isinstance(data, dict) else {}

    def save_snmp_profiles(self, profiles: dict) -> None:
        _write_private(self.dir / SNMP_FILE, {"profiles": profiles})
