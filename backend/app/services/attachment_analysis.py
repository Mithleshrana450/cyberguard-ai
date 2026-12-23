"""
Attachment metadata (Phase 4.7).

Attachments are read in memory only: hashed, typed by their first bytes, and
(for ZIP-based files) listed from the archive's table of contents. Nothing is
opened, extracted, executed, or written to disk, and the content is not stored.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import zipfile

from app.services.phishing_analysis import Finding

MAX_ARCHIVE_NAMES = 2000
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")

EXECUTABLE_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi", "msp",
    "cpl", "dll", "jar", "lnk", "reg", "scf", "url", "chm", "gadget", "application", "appx", "msix", "apk", "dmg",
    "pkg", "sh", "elf", "xll", "settingcontent-ms",
}
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx", "one"}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlsb", "xlam", "pptm", "potm", "ppsm", "ppam", "sldm"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
_DOCUMENT_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png",
                 "gif", "zip"}

_OOXML = {"docx", "xlsx", "pptx"} | MACRO_EXT
_EXPECTED = {
    "pdf": {"pdf"}, "png": {"png"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "gif": {"gif"}, "zip": {"zip"},
    "rar": {"rar"}, "7z": {"7z"}, "gz": {"gzip"}, "rtf": {"rtf"},
    "doc": {"ole", "rtf", "zip"}, "xls": {"ole", "zip"}, "ppt": {"ole", "zip"},
    # An encrypted Office document is stored in an OLE container.
    **{ext: {"zip", "ole"} for ext in _OOXML},
}
_MAGIC = (
    (b"MZ", "windows-executable"), (b"\x7fELF", "linux-executable"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x1f\x8b", "gzip"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"), (b"{\\rtf", "rtf"), (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "windows-shortcut"),
    (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "onenote"), (b"#!", "script"),
)
_EXECUTABLE_TYPES = {"windows-executable", "linux-executable", "windows-shortcut", "script"}


def detect_type(data: bytes) -> str:
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    if data[32769:32774] == b"CD001":
        return "disk-image"
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<script", b"<body")):
        return "html"
    return "empty" if not data else "unknown"


def _extension(name: str) -> str:
    return os.path.splitext(name)[1].lstrip(".").strip().lower()


def _archive_listing(data: bytes) -> dict | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()[:MAX_ARCHIVE_NAMES]
    except Exception:  # noqa: BLE001 - deliberately malformed archives raise many different errors
        return None
    names = [e.filename for e in entries if not e.is_dir()]
    return {
        "count": len(names),
        "encrypted": any(e.flag_bits & 0x1 for e in entries),
        "executables": [n[-120:] for n in names if _extension(n) in EXECUTABLE_EXT | CONTAINER_EXT][:10],
        "macro": any(n.lower().endswith("vbaproject.bin") for n in names),
    }


def analyze_attachment(name: str, declared_type: str, data: bytes) -> tuple[dict, list[Finding]]:
    findings: list[Finding] = []
    clean = _BIDI.sub("", name).strip() or "(no name)"
    shown = clean[:200]

    def add(severity: str, title: str, description: str) -> None:
        findings.append(Finding(severity, title, description, "attachment"))

    ext, kind = _extension(clean), detect_type(data)
    info = {
        "name": shown, "declared_type": declared_type[:100], "detected_type": kind, "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "archive": None,
    }
    if clean != name.strip() and name.strip():
        add("critical", "Attachment name hides its real ending",
            f"The name of '{shown}' contains invisible direction characters, which make a dangerous file look like "
            "a harmless one.")
    if ext in EXECUTABLE_EXT or kind in _EXECUTABLE_TYPES:
        add("critical", "Attachment is a program or script",
            f"'{shown}' can run code when opened ({kind if kind in _EXECUTABLE_TYPES else '.' + ext}). Real business "
            "email almost never carries these.")
        inner = _extension(os.path.splitext(clean)[0])
        if inner in _DOCUMENT_EXT:
            add("high", "Attachment has a double extension",
                f"'{shown}' is made to look like a .{inner} file, but its real type is .{ext}.")
    elif ext in CONTAINER_EXT or kind in ("disk-image", "onenote"):
        add("high", "Attachment is a disk image or OneNote file",
            f"'{shown}' is a container type often used to get malicious files past email filters.")
    elif ext in HTML_EXT or kind == "html":
        add("high", "Attachment is a web page",
            f"'{shown}' opens in the browser. HTML attachments are a common way to show a fake sign-in page.")

    if ext in _EXPECTED and kind not in _EXPECTED[ext] | {"unknown", "empty"} and kind not in _EXECUTABLE_TYPES:
        add("high", "Attachment type does not match its name",
            f"'{shown}' is named .{ext}, but its content is {kind}.")

    macro = ext in MACRO_EXT
    if kind == "zip":
        listing = _archive_listing(data)
        info["archive"] = listing
        if listing is None:
            add("medium", "Attachment archive could not be read",
                f"'{shown}' looks like a ZIP-based file but its table of contents is damaged, so its contents are "
                "unknown.")
        else:
            macro = macro or listing["macro"]
            if listing["executables"]:
                add("critical", "Archive contains a program or script",
                    f"'{shown}' contains: {', '.join(listing['executables'][:3])}.")
            if listing["encrypted"]:
                add("high", "Archive is password-protected",
                    f"'{shown}' is encrypted, so mail filters cannot scan it. Attackers often put the password in "
                    "the message.")
    elif kind == "ole":
        macro = macro or b"_VBA_PROJECT" in data or "_VBA_PROJECT".encode("utf-16-le") in data
    if macro:
        add("high", "Document contains macros",
            f"'{shown}' can run macro code. Do not enable content unless the sender confirms it another way.")
    info["macros"] = macro
    return info, findings
