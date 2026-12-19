import json
import struct
from datetime import datetime, timedelta, timezone

from site_audit import dns
from site_audit.audit import Auditor, find_mixed_content, normalize_target
from site_audit.cli import main
from site_audit.http import Client
from site_audit.models import Finding, Report
from site_audit.report import render_html
from site_audit.tls import TLSInfo, _der_not_after

HTML = [("Content-Type", "text/html; charset=utf-8")]


def fast_client(**kw):
    return Client(timeout=3, delay=0, **kw)


def ids(report):
    return {f.id for f in report.findings}


def vulnerable_routes():
    home = (b'<html><head><meta name="generator" content="WordPress 5.0.3">'
            b'<link rel="stylesheet" href="/wp-content/themes/x/style.css"></head><body>hi</body></html>')
    return {
        "/": (200, HTML + [("Set-Cookie", "PHPSESSID=abc; path=/"),
                           ("Server", "Apache/2.4.1 (Unix)"), ("X-Powered-By", "PHP/7.2.1")], home),
        "/.git/HEAD": (200, [("Content-Type", "text/plain")], b"ref: refs/heads/main\n"),
        "/.env": (200, [("Content-Type", "text/plain")], b"APP_ENV=prod\nDB_PASSWORD=hunter2\n"),
        "/wp-json/wp/v2/users": (200, [("Content-Type", "application/json")],
                                 json.dumps([{"id": 1, "slug": "admin"}]).encode()),
        "/wp-config.php.bak": (200, [("Content-Type", "text/plain")],
                               b"<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_PASSWORD', 'x' );\n"),
        "/xmlrpc.php": (405, [], b"XML-RPC server accepts POST requests only."),
        "/wp-content/uploads/": (200, HTML, b"<html><title>Index of /wp-content/uploads</title></html>"),
    }


def test_vulnerable_wordpress_site(site):
    base = site(vulnerable_routes())
    report = Auditor(base, client=fast_client(), latest_wp=lambda: "6.7.1").run()
    found = ids(report)
    for expected in ("no-https", "exposed:/.git/HEAD", "exposed:/.env", "exposed:/wp-config.php.bak", "wp-outdated", "wp-user-enum",
                     "wp-xmlrpc", "dir-listing", "cookie-flags", "version-disclosure", "csp-missing", "clickjacking"):
        assert expected in found, expected
    cookie = next(f for f in report.findings if f.id == "cookie-flags")
    assert cookie.severity == "medium"  # PHPSESSID looks like a session cookie
    assert report.grade == "F"
    assert report.meta["wordpress_version"] == "5.0.3"


def test_soft_404_pages_do_not_create_false_positives(site):
    def catch_all(path):
        body = (f"<html><head><title>Shop</title></head><body>We could not find {path}. "
                "DB_PASSWORD ref: refs/heads/main</body></html>").encode()
        return 200, HTML, body

    base = site({}, fallback=catch_all)
    report = Auditor(base, client=fast_client()).run()
    assert not [f for f in report.findings if f.category == "Exposed files"]


def test_real_file_is_found_behind_a_tiny_catch_all(site):
    base = site({"/.git/HEAD": (200, [], b"ref: refs/heads/main\n")}, fallback=lambda p: (200, [], b"OK"))
    assert "exposed:/.git/HEAD" in ids(Auditor(base, client=fast_client()).run())


def test_hardened_site_passes_header_checks(site):
    headers = HTML + [
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "camera=()"),
        ("Set-Cookie", "sid=1; HttpOnly; SameSite=Lax"),
    ]
    base = site({
        "/": (200, headers, b"<html><body>ok</body></html>"),
        "/.well-known/security.txt": (200, [("Content-Type", "text/plain")], b"Contact: mailto:sec@example.com\n"),
    })
    report = Auditor(base, client=fast_client()).run()
    assert ids(report) == {"no-https"}  # local test server has no TLS
    assert "Clickjacking protection present" in report.passed
    assert "security.txt published" in report.passed


def test_unsafe_inline_csp_is_flagged(site):
    base = site({"/": (200, HTML + [("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")], b"<html></html>")})
    assert "csp-unsafe-inline" in ids(Auditor(base, client=fast_client()).run())


def test_unreachable_site_reports_note():
    report = Auditor("http://127.0.0.1:9", client=fast_client()).run()
    assert report.final_url == ""
    assert "could not be reached" in report.notes[0]


def test_request_budget_stops_politely(site):
    base = site(vulnerable_routes())
    report = Auditor(base, client=fast_client(max_requests=4)).run()
    assert any("Stopped early" in n for n in report.notes)
    assert report.meta["requests"] == 4


def test_normalize_target():
    assert normalize_target("Example.com") == ("https", "example.com", None, False)
    assert normalize_target("http://example.com:8080/x") == ("http", "example.com", 8080, True)


def test_mixed_content_detection():
    html = ('<link rel="canonical" href="http://example.com/"><link rel="alternate" hreflang="de" href="http://x/de">'
            '<script src="http://cdn.example/a.js"></script><img src="https://ok/x.png"><img src=\'http://img/y.png\'>'
            '<link href="http://cdn.example/s.css" rel="stylesheet"><a href="http://plain-link.example">x</a>')
    assert find_mixed_content(html) == [("script", "http://cdn.example/a.js"), ("img", "http://img/y.png"),
                                        ("link", "http://cdn.example/s.css")]


def test_odd_redirect_location_does_not_crash(site):
    base = site({"/": (302, [("Location", "javascript:alert(1)")], b"")})
    report = Auditor(base, client=fast_client()).run()
    assert report.final_url.endswith("/") and report.meta["redirect_chain"] == [f"302 {base}/"]


# ------------------------------------------------------------------ email DNS


def run_email(monkeypatch, records):
    monkeypatch.setattr(dns, "query_txt", lambda name, timeout=3.0: records.get(name, []))
    auditor = Auditor("www.example.com", client=fast_client())
    auditor._check_email_dns()
    return ids(auditor.report)


def test_missing_spf_and_dmarc(monkeypatch):
    assert run_email(monkeypatch, {}) == {"spf-missing", "dmarc-missing"}


def test_weak_spf_and_monitoring_dmarc(monkeypatch):
    found = run_email(monkeypatch, {"example.com": ["v=spf1 include:_spf.google.com +all"],
                                    "_dmarc.example.com": ["v=DMARC1; p=none"]})
    assert found == {"spf-pass-all", "dmarc-none"}


def test_good_email_records(monkeypatch):
    assert run_email(monkeypatch, {"example.com": ["google-site-verification=x", "v=spf1 mx -all"],
                                   "_dmarc.example.com": ["v=DMARC1; p=reject"]}) == set()


def test_dns_failure_skips_checks(monkeypatch):
    monkeypatch.setattr(dns, "query_txt", lambda name, timeout=3.0: None)
    auditor = Auditor("example.com", client=fast_client())
    auditor._check_email_dns()
    assert not auditor.report.findings and "DNS lookups failed" in auditor.report.notes[0]


def test_dns_txt_parser():
    qid, query = dns.build_query("example.com", qid=4242)
    question = query[12:]

    def txt_answer(*chunks):
        rdata = b"".join(bytes([len(c)]) + c for c in chunks)
        return b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata

    resp = struct.pack(">HHHHHH", qid, 0x8180, 1, 2, 0, 0) + question
    resp += txt_answer(b"v=spf1 ", b"-all") + txt_answer(b"hello")
    assert dns.parse_response(resp, qid) == (0, False, ["v=spf1 -all", "hello"])

    nx = struct.pack(">HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
    assert dns.parse_response(nx, qid)[0] == 3


# ------------------------------------------------------------------ TLS


def test_expired_certificate_is_critical():
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    auditor = Auditor("example.com", client=fast_client(), clock=lambda: now)
    auditor._tls_findings(TLSInfo(reachable=True, valid=True, protocol="TLSv1.3",
                                  not_after=now - timedelta(days=3), legacy_protocols=["TLS 1.0"]))
    assert ids(auditor.report) == {"tls-expired", "tls-legacy"}


def test_der_validity_parser():
    validity = b"\x30\x1e\x17\x0d" + b"250101000000Z" + b"\x17\x0d" + b"270315120000Z"
    assert _der_not_after(b"\x00junk" + validity) == datetime(2027, 3, 15, 12, tzinfo=timezone.utc)


# ------------------------------------------------------------------ report and CLI


def test_score_and_grade():
    r = Report(target="x", final_url="https://x/", started="2026-01-01T00:00:00")
    assert (r.score, r.grade) == (100, "A")
    r.findings.append(Finding("a", "low", "c", "t", "d", "f"))
    assert r.score == 98
    r.findings.append(Finding("b", "critical", "c", "t", "d", "f"))
    assert r.score == 50 and r.grade == "F"


def test_html_report_escapes_everything():
    r = Report(target="x", final_url="https://x/", started="2026-01-01T00:00:00")
    r.findings.append(Finding("a", "high", "c", "<b>t</b>", "d", "f", evidence="<script>alert(1)</script>"))
    html = render_html(r, prepared_by="<i>me</i>", client="ACME & Co")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html and "ACME &amp; Co" in html and "&lt;i&gt;me" in html


def test_cli_writes_reports(site, tmp_path, capsys):
    base = site(vulnerable_routes())
    out_html, out_json = tmp_path / "r.html", tmp_path / "r.json"
    code = main([base, "--delay", "0", "--timeout", "3", "--html", str(out_html), "--json", str(out_json),
                 "--prepared-by", "Test Studio", "--client", "ACME"])
    assert code == 1
    data = json.loads(out_json.read_text())
    assert data["grade"] == "F" and data["findings"][0]["severity"] == "critical"
    page = out_html.read_text()
    assert "Prepared by Test Studio" in page and "Prepared for ACME" in page
    assert "Grade F" in capsys.readouterr().out


def test_cli_bad_target():
    assert main(["ftp://example.com", "-q"]) == 2
    assert main(["http://127.0.0.1:9", "-q", "--timeout", "2"]) == 2


def test_https_site_with_untrusted_certificate(tls_site):
    page = b'<html><script src="http://cdn.example/a.js"></script></html>'
    base = tls_site({"/": (200, HTML + [("Strict-Transport-Security", "max-age=600"),
                                        ("Set-Cookie", "wordpress_logged_in_1=x; HttpOnly")], page)})
    report = Auditor(base, client=fast_client()).run()
    found = ids(report)
    assert {"tls-invalid", "tls-expiring", "hsts-short", "mixed-active", "cookie-flags"} <= found
    assert "no-https" not in found
    assert any("could not be verified" in n for n in report.notes)
    cookie = next(f for f in report.findings if f.id == "cookie-flags")
    assert "Secure" in cookie.evidence and cookie.severity == "medium"
