"""Installed-software inventory: name, version and publisher only.

Windows: the registry's Uninstall keys (64- and 32-bit views).
Linux:   dpkg-query (Debian/Ubuntu) or rpm (RHEL/Fedora/SUSE).
Other platforms report an empty list.
"""

from __future__ import annotations

import shutil
# Fixed argument lists only, never a shell.
import subprocess  # nosec B404
import sys

MAX_ITEMS = 5000


def _windows() -> list[dict]:
    import winreg

    items: dict[tuple[str, str], dict] = {}
    path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        try:
            for i in range(winreg.QueryInfoKey(root)[0]):
                try:
                    sub = winreg.OpenKey(root, winreg.EnumKey(root, i))
                except OSError:
                    continue
                try:
                    def val(name, default=""):
                        try:
                            return winreg.QueryValueEx(sub, name)[0]
                        except OSError:
                            return default

                    name = str(val("DisplayName") or "").strip()
                    # Skip hidden system components and individual updates.
                    if not name or val("SystemComponent", 0) == 1 or val("ParentKeyName"):
                        continue
                    version = str(val("DisplayVersion") or "").strip()
                    items.setdefault((name.lower(), version), {
                        "name": name[:500], "version": version[:200], "publisher": str(val("Publisher") or "")[:500]})
                finally:
                    winreg.CloseKey(sub)
        finally:
            winreg.CloseKey(root)
    return list(items.values())


def _run(args: list[str]) -> str:
    # Absolute path from shutil.which; fixed arguments; no shell.
    return subprocess.run(args, capture_output=True, text=True, timeout=120, check=True).stdout  # nosec B603


def _linux() -> list[dict]:
    dpkg = shutil.which("dpkg-query")
    if dpkg:
        out = _run([dpkg, "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Maintainer}\n"])
        items = []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].startswith("ii"):
                items.append({"name": parts[1][:500], "version": parts[2][:200],
                              "publisher": (parts[3] if len(parts) > 3 else "")[:500]})
        return items
    rpm = shutil.which("rpm")
    if rpm:
        out = _run([rpm, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"])
        items = []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and parts[0]:
                vendor = parts[2] if len(parts) > 2 and parts[2] != "(none)" else ""
                items.append({"name": parts[0][:500], "version": parts[1][:200], "publisher": vendor[:500]})
        return items
    return []


def inventory() -> tuple[list[dict], str]:
    """(software list, status note)."""
    try:
        if sys.platform.startswith("win"):
            items = _windows()
        elif sys.platform.startswith("linux"):
            items = _linux()
        else:
            return [], "software inventory is not supported on this platform"
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"software inventory failed: {exc}"[:300]
    items.sort(key=lambda s: s["name"].lower())
    return items[:MAX_ITEMS], f"{len(items)} packages"
