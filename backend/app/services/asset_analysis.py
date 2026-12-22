"""
Pure asset helpers (no DB, no network) - fully unit tested.

  * normalize_identifier(): canonical identifier + scan hostname per type
  * normalize_tags()
  * host_is_covered(): does a verified asset authorize scanning this host?
  * compute_asset_risk(): risk from REAL findings only; None when unscanned
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from app.models.asset import HOST_TYPES, AssetEnvironment, AssetType, VerificationMethod

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
MAX_TAGS = 20
MAX_TAG_LEN = 32


class InvalidAssetError(ValueError):
    pass


def normalize_hostname(value: str) -> str:
    host = (value or "").strip().rstrip(".").lower()
    if not host:
        raise InvalidAssetError("A hostname is required.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise InvalidAssetError(f"'{value}' is not a valid hostname.")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.match(lbl) for lbl in labels):
        raise InvalidAssetError(f"'{value}' is not a valid hostname (example: app.example.com).")
    if labels[-1].isdigit():
        raise InvalidAssetError("Use the ip_address type for IP addresses.")
    return host


def normalize_identifier(asset_type: AssetType, raw: str) -> tuple[str, str | None]:
    """Returns (identifier, hostname). hostname is set only for types that can
    be verified/scanned over HTTP(S)."""
    raw = (raw or "").strip()
    if not raw:
        raise InvalidAssetError("Identifier is required.")
    if len(raw) > 2048:
        raise InvalidAssetError("Identifier is too long.")

    if asset_type in HOST_TYPES:
        if "://" in raw:
            parsed = urlparse(raw)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise InvalidAssetError("URLs must start with http:// or https:// and include a host.")
            if parsed.username or parsed.password:
                raise InvalidAssetError("URLs must not contain credentials.")
            host = normalize_hostname(parsed.hostname)
            if asset_type in (AssetType.WEB_APPLICATION, AssetType.API):
                port = f":{parsed.port}" if parsed.port else ""
                path = (parsed.path or "").rstrip("/")
                ident = f"{parsed.scheme}://{host}{port}{path}"
                if len(ident) > 255:
                    raise InvalidAssetError("URL is too long (max 255 characters).")
                return ident, host
            return host, host
        if "/" in raw:
            raise InvalidAssetError("Enter a hostname (app.example.com) or a full URL (https://...).")
        host = normalize_hostname(raw)
        if asset_type in (AssetType.WEB_APPLICATION, AssetType.API):
            return f"https://{host}", host
        return host, host

    if asset_type == AssetType.IP_ADDRESS:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            raise InvalidAssetError(f"'{raw}' is not a valid IP address.")
        return str(ip), str(ip)

    if asset_type == AssetType.IP_RANGE:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise InvalidAssetError(f"'{raw}' is not a valid CIDR range (example: 203.0.113.0/24).")
        return str(net), None

    if len(raw) > 255:
        raise InvalidAssetError("Identifier is too long (max 255 characters).")
    return raw, None


def normalize_tags(raw: str | list[str] | None) -> str:
    items = raw if isinstance(raw, list) else (raw or "").split(",")
    seen: list[str] = []
    for item in items:
        tag = re.sub(r"\s+", "-", str(item).strip().lower())
        if not tag:
            continue
        if len(tag) > MAX_TAG_LEN or not re.match(r"^[a-z0-9][a-z0-9._:-]*$", tag):
            raise InvalidAssetError(f"Invalid tag '{item}' (letters, digits, . _ : - ; max {MAX_TAG_LEN}).")
        if tag not in seen:
            seen.append(tag)
    if len(seen) > MAX_TAGS:
        raise InvalidAssetError(f"At most {MAX_TAGS} tags per asset.")
    return ",".join(seen)


def host_is_covered(target_host: str, asset_hostname: str | None, asset_type: AssetType,
                    method: VerificationMethod | None) -> bool:
    """A verified asset authorizes its own host. A DOMAIN verified through DNS
    (control of the zone) also authorizes its subdomains. HTTP-file
    verification only proves control of that exact host."""
    if not asset_hostname or not target_host:
        return False
    target = target_host.strip("[]").rstrip(".").lower()
    if target == asset_hostname:
        return True
    return (
        asset_type == AssetType.DOMAIN
        and method == VerificationMethod.DNS_TXT
        and target.endswith("." + asset_hostname)
    )


_SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}


def compute_asset_risk(finding_severities: list[str] | None, criticality: int,
                       environment: AssetEnvironment) -> int | None:
    """0-100. None if the asset has never been scanned (no data -> no score).

    exposure  = sum of finding weights, capped at 100
    risk      = exposure x criticality factor (0.6 for 1 ... 1.0 for 5)
                x 0.8 outside production
    """
    if finding_severities is None:
        return None
    exposure = min(100, sum(_SEVERITY_WEIGHT.get(s, 0) for s in finding_severities))
    factor = 0.5 + 0.1 * max(1, min(5, criticality))
    if environment != AssetEnvironment.PRODUCTION:
        factor *= 0.8
    return max(0, min(100, round(exposure * factor)))
