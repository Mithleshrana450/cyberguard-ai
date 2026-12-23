"""Phase 4.7: email authentication, lookalike domains, attachments and link following."""

import io
import json
import socket
import ssl
import uuid
import zipfile
from email.message import EmailMessage

import dkim
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core import net_safety
from app.models.admin import AuditLog
from app.models.phishing import PhishingAnalysis
from app.services import dns_check, email_analysis, link_resolver
from app.services.attachment_analysis import analyze_attachment
from app.services.lookalike import find_lookalike, registrable_domain, same_site
from app.services.phishing_analysis import analyze_url, merge_findings, unwrap_url
from tests.conftest import TestingSessionLocal, make_verified_asset, set_org_role
from tests.test_network_monitoring import API, _signup

OWN = ["acme-corp.com"]


def _titles(findings):
    return {f.title for f in findings}


def _mail(body="Hello", html=None, headers=None, attachments=()):
    m = EmailMessage()
    for k, v in {"From": "Bob <bob@partner.org>", "To": "me@acme-corp.com", "Subject": "Hi", **(headers or {})}.items():
        m[k] = v
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in attachments:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


def _zip(*names, extra=b"x"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in names:
            z.writestr(n, extra)
    return buf.getvalue()


# ---------------------------------------------------------------- lookalikes

@pytest.mark.parametrize("host,kind", [
    ("acme-c0rp.com", "characters"), ("acrne-corp.com", "characters"), ("аcme-corp.com", "characters"),
    ("acme-corpp.com", "typo"), ("amce-corp.com", "typo"), ("acme-corp.net", "ending"), ("acme-corp.co.uk", "ending"),
    ("acme-corp-login.com", "embedded"), ("acme-corp.com.evil.net", "embedded"), ("mail.acme-corp.evil.net", "embedded"),
])
def test_lookalikes_of_own_domain(host, kind):
    match = find_lookalike(host, OWN)
    assert match and match.own and match.kind == kind, (host, match)


@pytest.mark.parametrize("host", [
    "acme-corp.com", "mail.acme-corp.com", "example.com", "partner.org", "google.de", "paypal.com", "www.paypal.com",
    "8.8.8.8", "localhost", "", "apply.com", "macme-corporation.org",
])
def test_not_lookalikes(host):
    assert find_lookalike(host, OWN) is None


def test_shared_hosting_and_country_endings():
    assert registrable_domain("a.b.co.uk") == "b.co.uk" and registrable_domain("x.site.vercel.app") == "site.vercel.app"
    assert not same_site("mine.vercel.app", "evil.vercel.app") and same_site("a.acme.in", "acme.in")
    assert find_lookalike("other-site.vercel.app", ["my-product.vercel.app"]) is None
    assert find_lookalike("my-pr0duct.vercel.app", ["my-product.vercel.app"]).kind == "characters"


def test_url_checks_are_precise():
    assert analyze_url("https://medium.com/@someone/post?x=a@b.com") == []  # '@' after the host is harmless
    assert "URL contains an '@' symbol trick" in _titles(analyze_url("https://paypal.com@evil.net/"))
    assert _titles(analyze_url("http://[broken")) == {"Link could not be read"}
    assert any("(written xn--" in f.description for f in analyze_url("http://аcme-corp.com/", OWN))
    wrapped = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.net%2Fa&data=1"
    assert unwrap_url(wrapped) == ("https://evil.net/a", "Microsoft Safe Links")
    merged = merge_findings([f for u in ("http://1.2.3.4/a", "http://1.2.3.5/b", "http://1.2.3.6") for f in analyze_url(u)])
    assert len(merged) == 1 and merged[0].description.endswith("(+2 more like this)")


# ---------------------------------------------------------------- email content

def test_sender_name_tricks_and_link_text():
    p = email_analysis.parse_email(_mail(
        html='<style>.x{}</style><a href="https://evil.net/login">https://acme-corp.com/login</a>'
             '<a href="https://news.partner.org/x">partner.org</a><form action="https://evil.net/p"><input type=password>'
             '</form><a href="javascript:alert(1)">x</a>',
        headers={"From": '"it@acme-corp.com" <x@evil.net>'}))
    titles = _titles(email_analysis.email_findings(p, OWN))
    assert {"Sender name shows a different email address", "Link text shows a different address",
            "Email asks for a password", "Email contains a hidden page or script link"} <= titles
    texts = [f for f in email_analysis.email_findings(p, OWN) if f.title == "Link text shows a different address"]
    assert len(texts) == 1 and texts[0].severity == "high" and "evil.net" in texts[0].description
    # Unquoted address in the display name, and a company name in it.
    p = email_analysis.parse_email("From: it@acme-corp.com <x@evil.net>\n\nhi")
    assert (p.from_name, p.from_domain) == ("it@acme-corp.com", "evil.net")
    p = email_analysis.parse_email("From: PayPal Support <x@evil.net>\n\nhi")
    assert "Sender name uses a company it does not belong to" in _titles(email_analysis.email_findings(p, OWN))


def test_encoded_body_headers_and_hops():
    m = EmailMessage()
    m["From"], m["Subject"] = "a@partner.org", "Überweisung"
    m.set_content("Please verify your account at https://1.2.3.4/x.", cte="base64")
    raw = (b"Received: from mail.partner.org (mail.partner.org [93.184.216.34]) by mx.acme.com with ESMTPS; "
           b"Tue, 22 Dec 2026 10:00:00 +0000\nReceived: from pc (unknown [192.168.1.5]) by mail.partner.org\n") + m.as_bytes()
    p = email_analysis.parse_email(raw)
    assert p.subject == "Überweisung" and [link.url for link in p.links] == ["https://1.2.3.4/x"]
    assert "Body contains urgency/pressure language" in _titles(email_analysis.email_findings(p))
    assert [(h["ip"], h["public"]) for h in p.hops] == [("93.184.216.34", True), ("192.168.1.5", False)]
    assert p.hops[0]["from"] == "mail.partner.org" and p.hops[0]["by"] == "mx.acme.com"


@pytest.mark.parametrize("raw", [
    b"", b"\x00\xff\xfe", b"From: \xff\xfe <a@\xff.com>\n\n\xff", b"From: =?bogus?q?x?= <a@b.c>\n\nx",
    b"Content-Type: multipart/mixed\n\nx", b"Content-Type: text/html; charset=nope\nFrom: a@b.co\n\n<a href='http://[x'>",
    b"From: a@" + b"x" * 400 + b".com\nDKIM-Signature: v=1; a=rsa; d=; s=\n\nx", b"DKIM-Signature: junk\nFrom: a@b.co\n\nx",
    b"Authentication-Results: ;;;=;spf=;dkim=pass header.d=\nFrom: a@b.co\n\nx",
])
def test_malformed_messages_never_crash(raw):
    p = email_analysis.parse_email(raw)
    email_analysis.email_findings(p, OWN)
    details, _ = email_analysis.check_authentication(p, True, OWN)
    json.dumps(details)


# ---------------------------------------------------------------- authentication

def test_authentication_results_parsing():
    r = email_analysis.parse_authentication_results(
        "mx.google.com; dkim=pass header.i=@mailer.net header.s=a; dkim=pass header.i=@partner.org header.s=s; "
        "spf=softfail (google.com: domain of (x) y does not designate 1.2.3.4) smtp.mailfrom=bounce@mailer.net; "
        "dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=partner.org", "partner.org")
    assert r["server"] == "mx.google.com"
    assert r["dkim"] == {"result": "pass", "domain": "partner.org", "aligned": True}
    assert r["spf"] == {"result": "softfail", "domain": "mailer.net", "aligned": False}
    assert r["dmarc"]["result"] == "pass"
    # Microsoft's format has no server name.
    r = email_analysis.parse_authentication_results(
        "spf=fail (sender IP is 1.2.3.4) smtp.mailfrom=acme-corp.com; dkim=none (message not signed) header.d=none;"
        "dmarc=fail action=oreject header.from=acme-corp.com;compauth=fail reason=000", "acme-corp.com")
    assert r["server"] is None and [r[k]["result"] for k in ("spf", "dkim", "dmarc")] == ["fail", "none", "fail"]


def _auth(header, sender="bob@partner.org", own=OWN):
    raw = f"Authentication-Results: {header}\nFrom: {sender}\n\nx" if header else f"From: {sender}\n\nx"
    return email_analysis.check_authentication(email_analysis.parse_email(raw), True, own)[1]


def test_authentication_findings():
    assert "Sender failed DMARC" in _titles(_auth("mx; spf=fail smtp.mailfrom=partner.org; dmarc=fail header.from=partner.org"))
    spoof = _auth("mx; spf=pass smtp.mailfrom=evil.net; dmarc=fail header.from=acme-corp.com", "ceo@acme-corp.com")
    assert [f.severity for f in spoof if f.title == "Message pretends to come from your own domain"] == ["critical"]
    assert "Sender could not be authenticated" in _titles(_auth("mx; spf=pass smtp.mailfrom=mailer.net; dkim=none"))
    assert _auth("mx; spf=softfail smtp.mailfrom=x.net; dkim=pass header.d=partner.org") == []
    # No result header: nothing is claimed either way.
    assert _auth("") == []
    # Only the top header counts; a lower one can be written by the sender.
    raw = ("Authentication-Results: mx.me; dmarc=fail header.from=partner.org\n"
           "Authentication-Results: mx.me; dmarc=pass header.from=partner.org\nFrom: a@partner.org\n\nx")
    assert "Sender failed DMARC" in _titles(email_analysis.check_authentication(email_analysis.parse_email(raw), True)[1])


@pytest.fixture(scope="module")
def signing_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    import base64
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return pem, "v=DKIM1; k=rsa; p=" + base64.b64encode(pub).decode()


def test_dkim_is_really_verified(monkeypatch, signing_key):
    pem, record = signing_key
    asked = []

    def query(name, rtype):
        asked.append(name)
        return [record] if name == "sel._domainkey.partner.org" else []

    monkeypatch.setattr(dns_check, "_query", query)
    msg = _mail("The invoice is attached.\n").replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    signed = dkim.sign(msg, b"sel", b"partner.org", pem, include_headers=[b"from", b"subject"]) + msg

    def check(raw):
        return email_analysis.verify_dkim(email_analysis.parse_email(raw))

    ok = check(signed)
    assert (ok["status"], ok["domain"], ok["aligned"]) == ("pass", "partner.org", True), ok
    assert "sel._domainkey.partner.org" in asked
    assert check(signed.replace(b"\r\n", b"\n"))["status"] == "pass"  # pasted text has bare newlines
    assert check(signed.replace(b"invoice", b"payment"))["status"] == "fail"
    assert check(signed.replace(b"Subject: Hi", b"Subject: Ho"))["status"] == "fail"
    assert check(msg)["status"] == "none"
    # Signed by someone else: valid, but not proof of the visible sender.
    other = check(signed.replace(b"Bob <bob@partner.org>", b"Bob <bob@evil.net>"))
    assert other["status"] == "fail" and other["aligned"] is False

    # A changed message only counts when the original file was uploaded.
    tampered = email_analysis.parse_email(signed.replace(b"invoice", b"payment"))
    assert "DKIM signature is not valid" in _titles(email_analysis.check_authentication(tampered, True)[1])
    assert "DKIM signature is not valid" not in _titles(email_analysis.check_authentication(tampered, False)[1])

    monkeypatch.setattr(dns_check, "_query", lambda n, t: [])
    assert check(signed)["status"] == "unknown"

    def down(n, t):
        raise dns_check.DnsUnavailable("timeout")

    monkeypatch.setattr(dns_check, "_query", down)
    assert check(signed)["status"] == "unknown"
    assert email_analysis.sender_policy("partner.org")["status"] == "unavailable"


def test_sender_policy_lookup(monkeypatch):
    zone = {"_dmarc.partner.org": ["v=DMARC1; p=reject; sp=none"], "mail.partner.org": ["other", "v=spf1 -all"]}
    monkeypatch.setattr(dns_check, "_query", lambda n, t: zone.get(n, []))
    policy = email_analysis.sender_policy("mail.partner.org")
    assert (policy["spf"], policy["dmarc_policy"]) == ("v=spf1 -all", "reject")
    assert "Sender's domain has no DMARC policy" in _titles(_auth("", "a@nothing.org"))


# ---------------------------------------------------------------- attachments

@pytest.mark.parametrize("name,data,title,kind", [
    ("invoice.pdf.exe", b"MZ\x90", "Attachment has a double extension", "windows-executable"),
    ("invoice.pdf", b"MZ\x90", "Attachment is a program or script", "windows-executable"),
    ("report.pdf", b"PK\x03\x04", "Attachment type does not match its name", "zip"),
    ("login.html", b"<html>", "Attachment is a web page", "html"),
    ("disk.iso", b"\0" * 32769 + b"CD001", "Attachment is a disk image or OneNote file", "disk-image"),
    ("fdp\u202eexe.pdf", b"%PDF-1", "Attachment name hides its real ending", "pdf"),
    ("files.zip", _zip("readme.txt", "run/setup.js"), "Archive contains a program or script", "zip"),
    ("sheet.xlsx", _zip("xl/workbook.xml", "xl/vbaProject.bin"), "Document contains macros", "zip"),
    ("old.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + "_VBA_PROJECT".encode("utf-16-le"), "Document contains macros", "ole"),
    ("broken.zip", b"PK\x03\x04garbage", "Attachment archive could not be read", "zip"),
])
def test_attachment_flags(name, data, title, kind):
    info, findings = analyze_attachment(name, "application/octet-stream", data)
    assert title in _titles(findings), findings
    assert info["detected_type"] == kind and info["size"] == len(data) and len(info["sha256"]) == 64


def test_harmless_and_encrypted_attachments():
    for name, data in (("a.pdf", b"%PDF-1.7"), ("a.docx", _zip("word/document.xml")), ("a.png", b"\x89PNG"),
                       ("notes.txt", b"hello"), ("empty.pdf", b""), ("photos.zip", _zip("a.jpg"))):
        assert analyze_attachment(name, "x/y", data)[1] == [], name
    raw = bytearray(_zip("secret.txt"))
    central = raw.index(b"PK\x01\x02")
    raw[central + 8] |= 1  # "encrypted" flag in the table of contents
    info, findings = analyze_attachment("a.zip", "x/y", bytes(raw))
    assert info["archive"]["encrypted"] and "Archive is password-protected" in _titles(findings)


# ---------------------------------------------------------------- following links

def test_resolver_follows_and_revalidates(monkeypatch):
    site = {"http://bit.ly/x": (301, "https://evil.net/a"), "https://evil.net/a": (302, "/b c"),
            "https://evil.net/bc": (200, None), "http://in.net/": (302, "http://169.254.169.254/latest"),
            "http://port.net/": (302, "http://port.net:22/"), "http://file.net/": (302, "file:///etc/passwd"),
            "http://loop.net/": (302, "http://loop.net/")}
    real = link_resolver.fetch_hop

    def hop(url):
        if url in site:
            return (*site[url], None)
        return real(url)  # everything else goes through the real safety checks

    monkeypatch.setattr(link_resolver, "fetch_hop", hop)
    ok = link_resolver.resolve("http://bit.ly/x")
    assert ok["status"] == "ok" and ok["final_url"] == "https://evil.net/bc" and [h["status"] for h in ok["hops"]] == [301, 302, 200]
    for url in ("http://in.net/", "http://port.net/", "http://file.net/", "http://127.0.0.1/", "http://user:pw@x.net/"):
        assert link_resolver.resolve(url)["status"] == "blocked", url
    loop = link_resolver.resolve("http://loop.net/")
    assert loop["status"] == "error" and len(loop["hops"]) == link_resolver.MAX_HOPS
    assert len(link_resolver.resolve_many([f"http://127.0.0.1/{i}" for i in range(20)])) == link_resolver.MAX_LINKS


def test_fetch_connects_to_the_checked_address(monkeypatch):
    calls = []

    def connect(address, timeout=None, *a):
        calls.append(address)
        raise OSError("no network in tests")

    monkeypatch.setattr(net_safety, "_resolve", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(link_resolver.socket, "create_connection", connect)
    assert link_resolver.resolve("https://evil.net/x")["status"] == "error"
    assert calls == [("93.184.216.34", 443)]
    monkeypatch.setattr(net_safety, "_resolve", lambda host: ["93.184.216.34", "10.0.0.5"])
    assert link_resolver.resolve("http://evil.net/x")["status"] == "blocked" and len(calls) == 1


def test_fetch_reads_only_status_and_location(monkeypatch):
    """A real HTTP exchange over a local TCP connection."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        ours = socket.create_connection(server.getsockname(), 5)
        theirs = server.accept()[0]
    theirs.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://evil.net/\xc3\xa9\r\nSet-Cookie: a=b\r\n\r\nBODY")
    monkeypatch.setattr(link_resolver.socket, "create_connection", lambda addr, timeout=None, *a: ours)
    code, location, cert = link_resolver.fetch_hop("http://short.net/a b?q=\u00e9")
    request = theirs.recv(4096)
    theirs.close()
    assert code == 302 and location.startswith("https://evil.net/") and cert is None
    assert request.startswith(b"GET /a%20b?q=%C3%A9 HTTP/1.1\r\nHost: short.net\r\n") and b"Cookie" not in request

    def bad_cert(url):
        raise ssl.SSLCertVerificationError("bad")

    monkeypatch.setattr(link_resolver, "fetch_hop", bad_cert)
    assert link_resolver.resolve("https://evil.net/")["status"] == "bad_certificate"


# ---------------------------------------------------------------- API

def _upload(client, h, raw, name="mail.eml", **data):
    return client.post(f"{API}/phishing/analyze-file", files={"file": (name, raw, "message/rfc822")}, data=data, headers=h)


def test_file_analysis_uses_verified_assets_and_indicators(client, monkeypatch):
    h = _signup(client, "ph-owner@example.com")
    exe = b"MZ\x90 payload"
    raw = _mail("Your account will be closed.", headers={"From": "IT <it@acme-c0rp.com>"},
                html='<a href="https://sub.known-bad.net/x">open</a>', attachments=[("invoice.pdf.exe", exe)])
    before = _upload(client, h, raw).json()
    assert "imitates your organization" not in before["findings_json"]
    make_verified_asset(client, h, "acme-corp.com")
    client.post(f"{API}/assets", json={"asset_type": "domain", "identifier": "known-bad.net"}, headers=h)  # unverified
    r = client.post(f"{API}/threat-intel/iocs", json={"value": "known-bad.net", "verdict": "malicious"}, headers=h)
    assert r.status_code == 201, r.text
    monkeypatch.setattr(link_resolver, "resolve_many", lambda urls: pytest.fail("links are only followed on request"))
    r = _upload(client, h, raw)
    assert r.status_code == 201, r.text
    body = r.json()
    found = {f["title"]: f for f in json.loads(body["findings_json"])}
    assert found["Sender domain imitates your organization's domain"]["severity"] == "critical"
    assert found["Contains a known malicious indicator"]["category"] == "intel"
    assert body["risk_level"] == "critical" and body["input_preview"] == "Hi - it@acme-c0rp.com"
    d = body["details"]
    assert d["indicators"] == [{"type": "domain", "value": "known-bad.net", "verdict": "malicious"}]
    assert d["attachments"][0]["name"] == "invoice.pdf.exe" and d["exact_copy"] and not d["links_followed"]
    assert d["protected_domains"] == 1 and d["links"][0]["redirects"] is None

    # Neither the body nor the attachment is stored.
    db = TestingSessionLocal()
    row = db.get(PhishingAnalysis, uuid.UUID(body["id"]))
    assert "will be closed." not in row.details_json and "payload" not in row.details_json
    db.close()
    history = client.get(f"{API}/phishing/history", headers=h).json()
    assert len(history) == 2 and "details" not in history[0]
    assert client.get(f"{API}/phishing/analyses/{body['id']}", headers=h).json()["details"] == d


def test_follow_links_is_opt_in_and_audited(client, monkeypatch):
    h = _signup(client, "ph-follow@example.com")
    pages = {"http://bit.ly/x": (301, "https://paypa1.com/login", None), "https://paypa1.com/login": (200, None, None)}
    monkeypatch.setattr(link_resolver, "fetch_hop", lambda url: pages[url])
    plain = client.post(f"{API}/phishing/analyze-url", json={"url": "hxxp://bit[.]ly/x"}, headers=h).json()
    assert plain["details"]["links"][0]["url"] == "http://bit.ly/x" and "brand" not in plain["findings_json"]
    r = client.post(f"{API}/phishing/analyze-url", json={"url": "bit.ly/x", "follow_links": True}, headers=h).json()
    assert "well-known brand" in r["findings_json"] and r["risk_score"] > plain["risk_score"]
    assert r["details"]["links"][0]["redirects"]["final_url"] == "https://paypa1.com/login"
    mail = client.post(f"{API}/phishing/analyze-email", json={"raw_email": "From: a@b.co\n\nhttp://bit.ly/x",
                                                               "follow_links": True}, headers=h).json()
    assert mail["details"]["links_followed"] and mail["details"]["links"][0]["redirects"]["hops"][0]["status"] == 301
    db = TestingSessionLocal()
    rows = db.query(AuditLog).filter(AuditLog.action == "phishing.links_followed").all()
    assert [r.details for r in rows] == ["bit.ly", "bit.ly"] and all(r.organization_id for r in rows)
    db.close()


def test_file_validation_isolation_and_roles(client):
    h = _signup(client, "ph-a@example.com")
    assert _upload(client, h, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1").status_code == 422
    assert _upload(client, h, b"PK\x03\x04\x00\x00").status_code == 422
    assert _upload(client, h, b"  \n").status_code == 422
    assert _upload(client, h, b"From: a@b.co\n\n" + b"x" * (10 * 1024 * 1024)).status_code == 413
    assert _upload(client, h, b"From: a@b.co\n\n" + b"x\n" * (1024 * 1024)).status_code == 201  # above the JSON limit
    made = _upload(client, h, _mail()).json()
    other = _signup(client, "ph-b@example.com")
    assert client.get(f"{API}/phishing/analyses/{made['id']}", headers=other).status_code == 404
    assert client.get(f"{API}/phishing/analyses/not-an-id", headers=h).status_code == 404
    set_org_role("ph-a@example.com", "viewer")
    assert _upload(client, h, _mail()).status_code == 403


def test_one_organizations_domains_do_not_affect_another(client):
    a, b = _signup(client, "ph-c@example.com"), _signup(client, "ph-d@example.com")
    make_verified_asset(client, a, "acme-corp.com")
    raw = _mail(headers={"From": "x@acme-c0rp.com"})
    assert "imitates your organization" in _upload(client, a, raw).json()["findings_json"]
    assert "imitates your organization" not in _upload(client, b, raw).json()["findings_json"]


def test_old_analyses_without_details(client):
    h = _signup(client, "ph-old@example.com")
    made = client.post(f"{API}/phishing/analyze-url", json={"url": "https://example.com"}, headers=h).json()
    db = TestingSessionLocal()
    db.query(PhishingAnalysis).update({"details_json": None})
    db.commit()
    db.close()
    r = client.get(f"{API}/phishing/analyses/{made['id']}", headers=h)
    assert r.status_code == 200 and r.json()["details"] is None
