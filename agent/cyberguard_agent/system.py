"""System facts and health metrics (standard library only).

Collected: hostname, OS name/version, CPU architecture and count, CPU and
memory utilisation, fixed-disk usage, uptime and the machine's IP addresses.
Not collected: user names, files, browsing, process lists or anything else
personal. The OS machine id is hashed locally before it is sent.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import shutil
import socket
# Fixed argument lists only, never a shell.
import subprocess  # nosec B404
import sys
import time
import uuid
from pathlib import Path

IS_WINDOWS = sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"

REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "vfat", "exfat", "ntfs",
           "ntfs3", "fuseblk", "apfs", "hfs"}
SKIP_MOUNT_PREFIXES = ("/snap", "/run", "/sys", "/proc", "/dev", "/var/lib/docker", "/boot/efi")


def platform_id() -> str:
    if IS_WINDOWS:
        return "windows"
    if IS_LINUX:
        return "linux"
    if IS_MAC:
        return "macos"
    return "other"


def hostname() -> str:
    return socket.gethostname()[:255] or "unknown"


def os_info() -> tuple[str, str]:
    if IS_LINUX:
        data = {}
        try:
            for line in Path("/etc/os-release").read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    data[k] = v.strip().strip('"')
        except OSError:
            pass
        return data.get("NAME", "Linux")[:120], (data.get("VERSION_ID") or platform.release())[:120]
    if IS_WINDOWS:
        release, version, _, _ = platform.win32_ver()
        edition = ""
        try:
            edition = platform.win32_edition() or ""
        except AttributeError:
            pass
        name = f"Windows {release}" + (f" {edition}" if edition else "")
        return name[:120], version[:120]
    if IS_MAC:
        return "macOS", platform.mac_ver()[0][:120]
    return platform.system()[:120], platform.release()[:120]


def _raw_machine_id() -> str | None:
    if IS_LINUX:
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                value = Path(p).read_text(encoding="utf-8").strip()
                if value:
                    return value
            except OSError:
                continue
    if IS_WINDOWS:
        try:
            import winreg

            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                 winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            try:
                return str(winreg.QueryValueEx(key, "MachineGuid")[0])
            finally:
                winreg.CloseKey(key)
        except OSError:
            return None
    if IS_MAC:
        try:
            out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True,  # nosec B603 B607
                                 text=True, timeout=10).stdout
            for line in out.splitlines():
                if "IOPlatformUUID" in line:
                    return line.split("=")[-1].strip().strip('"')
        except (OSError, subprocess.SubprocessError):
            return None
    return None


def machine_key(state_dir: Path) -> str:
    """Stable, non-reversible machine identifier: sha256 of the OS machine id.

    Falls back to a random id stored in the state directory.
    """
    raw = _raw_machine_id()
    if not raw:
        fallback = state_dir / "machine-id"
        try:
            raw = fallback.read_text(encoding="utf-8").strip()
        except OSError:
            raw = uuid.uuid4().hex
            state_dir.mkdir(parents=True, exist_ok=True)
            fallback.write_text(raw, encoding="utf-8")
    return hashlib.sha256(f"cyberguard-agent:{raw}".encode()).hexdigest()


# ------------------------------------------------------------------ metrics

def _linux_cpu_times() -> tuple[int, int]:
    fields = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
    values = [int(x) for x in fields]
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    return idle, sum(values)


class _FILETIME(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


def _win_cpu_times() -> tuple[int, int]:
    idle, kernel, user = _FILETIME(), _FILETIME(), _FILETIME()
    if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
        raise OSError("GetSystemTimes failed")
    as_int = lambda ft: (ft.high << 32) | ft.low  # noqa: E731
    return as_int(idle), as_int(kernel) + as_int(user)  # kernel time includes idle time


def cpu_percent(sample: float = 0.5) -> float | None:
    reader = _linux_cpu_times if IS_LINUX else _win_cpu_times if IS_WINDOWS else None
    if reader is None:
        return None
    try:
        idle1, total1 = reader()
        time.sleep(sample)
        idle2, total2 = reader()
    except (OSError, ValueError, IndexError, AttributeError):
        return None
    total = total2 - total1
    if total <= 0:
        return None
    return round(max(0.0, min(100.0, 100.0 * (1 - (idle2 - idle1) / total))), 1)


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_uint32), ("dwMemoryLoad", ctypes.c_uint32),
                ("ullTotalPhys", ctypes.c_uint64), ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64), ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64), ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64)]


def memory() -> tuple[int | None, float | None]:
    """(total MB, used percent)."""
    try:
        if IS_LINUX:
            info = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                key, _, rest = line.partition(":")
                info[key] = int(rest.split()[0])
            total = info["MemTotal"]
            avail = info.get("MemAvailable", info.get("MemFree", 0))
            return total // 1024, round(100.0 * (total - avail) / total, 1)
        if IS_WINDOWS:
            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total = stat.ullTotalPhys
                return total // (1024 * 1024), round(100.0 * (total - stat.ullAvailPhys) / total, 1)
    except (OSError, ValueError, KeyError, ZeroDivisionError, AttributeError):
        pass
    return None, None


def uptime_seconds() -> int | None:
    try:
        if IS_LINUX:
            return int(float(Path("/proc/uptime").read_text().split()[0]))
        if IS_WINDOWS:
            ctypes.windll.kernel32.GetTickCount64.restype = ctypes.c_uint64
            return int(ctypes.windll.kernel32.GetTickCount64() // 1000)
    except (OSError, ValueError, AttributeError):
        pass
    return None


def _mounts() -> list[str]:
    if IS_WINDOWS:
        drives = []
        try:
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            for i in range(26):
                if mask & (1 << i):
                    root = f"{chr(65 + i)}:\\"
                    if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED
                        drives.append(root)
        except (OSError, AttributeError):
            pass
        return drives
    if IS_LINUX:
        seen, mounts = set(), []
        try:
            for line in Path("/proc/mounts").read_text().splitlines():
                parts = line.split()
                if len(parts) < 3:
                    continue
                dev, mnt, fs = parts[0], parts[1].replace("\\040", " "), parts[2]
                if fs not in REAL_FS or mnt.startswith(SKIP_MOUNT_PREFIXES) or dev in seen:
                    continue
                seen.add(dev)
                mounts.append(mnt)
        except OSError:
            pass
        return mounts or ["/"]
    return ["/"]


def disks() -> list[dict]:
    out = []
    for mount in _mounts()[:16]:
        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        if usage.total <= 0:
            continue
        out.append({"mount": mount[:255], "total_gb": round(usage.total / 1024 ** 3, 1),
                    "used_percent": round(100.0 * usage.used / usage.total, 1)})
    return out


def ip_addresses() -> list[str]:
    found: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            found.append(info[4][0])
    except OSError:
        pass
    # Which local address the OS would use for outbound traffic. A UDP "connect"
    # only consults the routing table; no packet is sent.
    for family, target in ((socket.AF_INET, ("192.0.2.1", 9)), (socket.AF_INET6, ("2001:db8::1", 9))):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect(target)
                found.append(s.getsockname()[0])
        except OSError:
            continue
    out = []
    for ip in found:
        ip = ip.split("%", 1)[0]
        # Filtering unusable addresses out of the report; nothing is bound to them.
        if ip.startswith("127.") or ip in ("::1", "0.0.0.0") or ip in out:  # nosec B104
            continue
        out.append(ip)
    return out[:32]


def cpu_count() -> int | None:
    return os.cpu_count()


def facts() -> dict:
    os_name, os_version = os_info()
    total_mb, _ = memory()
    return {"hostname": hostname(), "platform": platform_id(), "os_name": os_name, "os_version": os_version,
            "arch": platform.machine()[:30], "cpu_count": cpu_count(), "memory_total_mb": total_mb}


def health() -> dict:
    total_mb, used = memory()
    return {"cpu_percent": cpu_percent(), "memory_percent": used, "memory_total_mb": total_mb,
            "cpu_count": cpu_count(), "uptime_seconds": uptime_seconds(), "disks": disks(),
            "ip_addresses": ip_addresses()}
