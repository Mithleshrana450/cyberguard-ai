"""
Keeps personal data away from the AI provider (Phase 5.3).

`hide` replaces IP and MAC addresses, email addresses, user names and device names by placeholders such as IP_1;
`show` puts the real values back into the answer. The table exists only while one question is answered.
Passwords and keys that someone typed are removed for good.
"""

import ipaddress
import re

# Not personal, and useful for the answer.
GENERIC = {"root", "admin", "administrator", "guest", "system", "user", "test", "unknown", "localhost", "none", "null"}

_SECRET = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*|\s+is\s+)\S+"
    r"|\b(?:gsk_|sk-|ghp_|github_pat_|xox[abp]-|AKIA)[A-Za-z0-9_-]{10,}|\beyJ[\w-]{10,}\.[\w-]+\.[\w-]*", re.I)
# Bounded lengths: log text comes from anyone and must not make the search slow.
_EMAIL = r"(?<![\w.+%-])[\w.+%-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}"
_MAC = r"(?<![\w:-])(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}(?![\w:-])"
_IPV4 = r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\d)"
_IPV6 = r"(?<![\w:])(?=[0-9a-fA-F:.]{0,45}:[0-9a-fA-F:.]{0,45}:)[0-9a-fA-F:]{2,45}(?:\.\d{1,3}){0,3}(?![\w:])"
_PLACEHOLDER = re.compile(r"\b(?:IP|MAC|EMAIL|USER|DEVICE)_\d+\b")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class Hider:
    def __init__(self, users=(), devices=()):
        self._kinds: dict[str, str] = {}
        for kind, values in (("USER", users), ("DEVICE", devices)):
            for value in values:
                value = (value or "").strip()
                if len(value) >= 3 and value.lower() not in GENERIC and "@" not in value and not _is_ip(value):
                    self._kinds.setdefault(value.lower(), kind)
        # Longest first, so "ana.lopez" is not cut into "ana" and the rest.
        known = "|".join(re.escape(v) for v in sorted(self._kinds, key=len, reverse=True))
        groups = [f"(?P<EMAIL>{_EMAIL})", f"(?P<MAC>{_MAC})", f"(?P<IP>{_IPV4}|{_IPV6})"]
        if known:
            groups.append(rf"(?P<KNOWN>(?<![\w.-])(?:{known})(?![\w-]|\.\w))")
        self._find = re.compile("|".join(groups), re.I)
        self._names: dict[tuple[str, str], str] = {}
        self._real: dict[str, str] = {}

    def _replace(self, match: re.Match) -> str:
        value, kind = match.group(0), match.lastgroup
        if kind == "KNOWN":
            kind = self._kinds[value.lower()]
        elif kind == "IP" and not _is_ip(value):
            return value  # a time or a version number
        key = (kind, value.lower())
        if key not in self._names:
            name = f"{kind}_{sum(k == kind for k, _ in self._names) + 1}"
            self._names[key], self._real[name] = name, value
        return self._names[key]

    def hide(self, text: str) -> str:
        return self._find.sub(self._replace, _SECRET.sub("[removed]", text or ""))

    def show(self, text: str) -> str:
        return _PLACEHOLDER.sub(lambda m: self._real.get(m.group(0), m.group(0)), text)
