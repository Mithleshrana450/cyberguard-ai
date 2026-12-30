"""
TLS certificate inspection.

This is kept separate from scan_analysis.py's pure functions because it
genuinely needs a live network connection (opening a TLS handshake to read
the server's certificate) - it can't be unit tested the same "pure
function in, pure data out" way. We still return plain Finding objects so
the CALLING code stays consistent.
"""

import socket
import ssl
from datetime import datetime, timezone

from app.core.net_safety import Deadline, UnsafeDestinationError, assert_public_host
from app.models.scan import FindingCategory, FindingSeverity
from app.services.scan_analysis import Finding


HANDSHAKE_TIME = 8.0  # seconds for one connection and handshake together
_CERT_HAS_EXPIRED = 10  # OpenSSL's X509_V_ERR_CERT_HAS_EXPIRED
_LEGACY = {
    "TLSv1": ("tls1_0_accepted", FindingSeverity.HIGH),
    "TLSv1.1": ("tls1_1_accepted", FindingSeverity.MEDIUM),
}


def _probe(ip: str, hostname: str, port: int, version: "ssl.TLSVersion", timeout: float) -> bool | None:
    """One handshake limited to `version`. True = server accepted, False =
    refused, None = unknown: this client cannot offer that version, or the
    server could not be reached or did not answer in time.
    Only a handshake is performed - no data is sent after it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    # Protocol probe only: no data is exchanged, so the certificate is not validated here.
    ctx.verify_mode = ssl.CERT_NONE  # nosec B501
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    with Deadline(HANDSHAKE_TIME) as deadline, sock:
        deadline.watch(sock)
        try:
            with ctx.wrap_socket(sock, server_hostname=hostname):
                return True
        except TimeoutError:
            return None
        except ssl.SSLError as exc:
            if "NO_PROTOCOLS_AVAILABLE" in str(exc) or "NO_CIPHERS_AVAILABLE" in str(exc):
                return None
            return None if deadline.expired.is_set() else False
        except OSError:  # servers also refuse a version by closing the connection
            return None if deadline.expired.is_set() else False


def check_tls_configuration(hostname: str, ip: str, port: int = 443, timeout: float = 4.0) -> tuple[list[Finding], bool]:
    """Which protocol versions the server accepts. Returns (findings, ran);
    ran is False when the result for any legacy version is unknown."""
    findings: list[Finding] = []
    tested = True
    for name, version in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        result = _probe(ip, hostname, port, version, timeout)
        if result is None:
            tested = False
            continue
        if result:
            check, severity = _LEGACY[name]
            findings.append(Finding(
                category=FindingCategory.TLS, severity=severity,
                title=f"Server accepts {name}",
                description=f"{hostname} completed a handshake limited to {name}. This protocol version is "
                "deprecated (RFC 8996) and has known weaknesses; clients can be downgraded to it.",
                recommendation="Disable TLS 1.0 and 1.1 on the server and load balancer; allow TLS 1.2 and 1.3 only.",
                check_id=f"tlsconfig.{check}", cwe="CWE-327",
            ))
    if _probe(ip, hostname, port, ssl.TLSVersion.TLSv1_3, timeout) is False:
        findings.append(Finding(
            category=FindingCategory.TLS, severity=FindingSeverity.INFO,
            title="TLS 1.3 is not supported",
            description="The server did not accept a TLS 1.3 handshake. TLS 1.3 is faster and removes legacy ciphers.",
            recommendation="Enable TLS 1.3 on the web server or CDN.",
            check_id="tlsconfig.no_tls13",
        ))
    return findings, tested


def check_tls_certificate(hostname: str, port: int = 443, timeout: float = 5.0, status: dict | None = None) -> list[Finding]:
    """Certificate and protocol checks. `status`, when given, receives
    {"tls": True} if the certificate check completed and {"tlsconfig": True}
    if the protocol-version probes could be run."""
    findings: list[Finding] = []
    status = status if status is not None else {}

    # SSRF guard: resolve once, verify every address is public, and connect
    # to that exact validated IP (pins the connection - no DNS rebinding).
    try:
        addresses = assert_public_host(hostname)
    except UnsafeDestinationError:
        return findings

    try:
        context = ssl.create_default_context()
        with (Deadline(HANDSHAKE_TIME) as deadline,
              socket.create_connection((addresses[0], port), timeout=timeout) as sock):
            deadline.watch(sock)
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol_version = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        if exc.verify_code == _CERT_HAS_EXPIRED:
            findings.append(
                Finding(
                    category=FindingCategory.TLS,
                    severity=FindingSeverity.CRITICAL,
                    title="TLS certificate has expired",
                    check_id="tls.cert_expired",
                    cwe="CWE-298",
                    description=f"A certificate presented by {hostname} has expired. Browsers "
                    "will show a security warning to every visitor.",
                    recommendation="Renew the TLS certificate immediately.",
                )
            )
            return findings
        findings.append(
            Finding(
                category=FindingCategory.TLS,
                severity=FindingSeverity.HIGH,
                title="TLS certificate failed validation",
                check_id="tls.cert_invalid",
                cwe="CWE-295",
                description=f"The certificate presented by {hostname} could not be validated: "
                f"{getattr(exc, 'verify_message', None) or 'verification error'}. Browsers will warn visitors.",
                recommendation="Install a certificate issued by a trusted CA that matches the hostname "
                "and includes the full intermediate chain.",
            )
        )
        return findings
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, ssl.SSLError, OSError):
        # We don't raise here - a TLS connection failure on a site that
        # otherwise responded over HTTP is itself informative, but the
        # header-based "not HTTPS" finding already covers the main risk.
        # A hard failure here shouldn't crash the entire scan.
        return findings

    status["tls"] = True
    # Certificate expiry check
    not_after_str = cert.get("notAfter")
    if not_after_str:
        expires_at = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        days_remaining = (expires_at - datetime.now(timezone.utc)).days

        if days_remaining < 14:
            findings.append(
                Finding(
                    category=FindingCategory.TLS,
                    severity=FindingSeverity.HIGH,
                    title="TLS certificate expires soon",
                    check_id="tls.cert_expiring",
                    cwe="CWE-298",
                    description=f"The certificate expires in {days_remaining} day(s), "
                    f"on {expires_at.date()}.",
                    recommendation="Renew the certificate now to avoid an outage. Consider "
                    "automated renewal (e.g. certbot) to prevent this in the future.",
                )
            )

    # Outdated protocol version check
    if protocol_version in ("TLSv1", "TLSv1.1"):
        findings.append(
            Finding(
                category=FindingCategory.TLS,
                severity=FindingSeverity.HIGH,
                title=f"Outdated TLS protocol in use: {protocol_version}",
                check_id="tls.negotiated_legacy_protocol",
                cwe="CWE-327",
                description=f"{protocol_version} has known weaknesses and is deprecated by "
                "all major browsers and the PCI Security Standards Council.",
                recommendation="Disable TLS 1.0/1.1 on the server and require TLS 1.2 or higher.",
            )
        )

    config_findings, tested = check_tls_configuration(hostname, addresses[0], port)
    findings.extend(config_findings)
    if tested:
        status["tlsconfig"] = True
    return findings
