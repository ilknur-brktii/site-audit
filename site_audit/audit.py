"""The audit itself: a fixed set of passive, read-only checks.

Nothing here logs in, submits forms, sends POST requests, or tries payloads.
Every request is a plain GET to the homepage or a well-known path, and a
path only counts as exposed when its content matches what that file really
looks like, so catch-all "soft 404" pages do not cause false alarms.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import time
from collections.abc import Callable
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit

from . import dns, tls
from .http import Client, RequestBudgetExceeded, Response
from .models import Finding, Report

# --------------------------------------------------------------------------- exposed files


def _starts(prefix: bytes) -> Callable[[bytes], bool]:
    return lambda body: body.startswith(prefix)


def _regex(pattern: str, flags: int = 0) -> Callable[[bytes], bool]:
    rx = re.compile(pattern.encode(), flags)
    return lambda body: bool(rx.search(body))


def _not_html(check: Callable[[bytes], bool]) -> Callable[[bytes], bool]:
    def inner(body: bytes) -> bool:
        head = body[:600].lower()
        if b"<html" in head or b"<!doctype" in head:
            return False
        return check(body)

    return inner


_ENV = _not_html(_regex(r"(?m)^(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=.*\n(?:.*\n)*?(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*="))
_SQL = _not_html(_regex(r"(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)"))
_WPCONF = _not_html(_regex(r"define\s*\(\s*['\"]DB_PASSWORD"))

# (path, severity, title, matcher, detail, fix)
EXPOSED_FILES = [
    ("/.git/HEAD", "critical", "Git repository is publicly downloadable",
     _not_html(_regex(r"^(ref: refs/|[0-9a-f]{40}\s*$)")),
     "The site's .git folder can be downloaded. Anyone can rebuild the full source code, "
     "including old commits that may contain passwords and API keys.",
     "Block access to /.git in the web server config (or remove the folder from the web root), "
     "then rotate any secret that was ever committed."),
    ("/.env", "critical", "Environment file (.env) is publicly readable", _ENV,
     ".env files usually hold database passwords, API keys and mail credentials.",
     "Move the file outside the public web root or deny access to dotfiles, then rotate every secret in it."),
    ("/.env.local", "critical", "Environment file (.env.local) is publicly readable", _ENV,
     ".env files usually hold database passwords, API keys and mail credentials.",
     "Move the file outside the public web root or deny access to dotfiles, then rotate every secret in it."),
    ("/.env.backup", "critical", "Backup environment file is publicly readable", _ENV,
     "A backup copy of the .env file is downloadable.",
     "Delete the backup from the web root and rotate every secret in it."),
    ("/wp-config.php.bak", "critical", "WordPress config backup is publicly readable", _WPCONF,
     "A backup of wp-config.php is served as plain text, exposing the database password and security keys.",
     "Delete the backup file, change the database password and regenerate the WordPress salts."),
    ("/wp-config.php~", "critical", "WordPress config editor backup is publicly readable", _WPCONF,
     "An editor backup of wp-config.php is served as plain text.",
     "Delete the file, change the database password and regenerate the WordPress salts."),
    ("/wp-config.old", "critical", "Old WordPress config is publicly readable", _WPCONF,
     "An old copy of wp-config.php is served as plain text.",
     "Delete the file, change the database password and regenerate the WordPress salts."),
    ("/wp-config.php.save", "critical", "WordPress config backup is publicly readable", _WPCONF,
     "A saved copy of wp-config.php is served as plain text.",
     "Delete the file, change the database password and regenerate the WordPress salts."),
    ("/backup.sql", "critical", "Database dump is publicly downloadable", _SQL,
     "A database export is downloadable. It can contain customer data and password hashes.",
     "Remove the dump from the web root immediately and treat the data as leaked."),
    ("/dump.sql", "critical", "Database dump is publicly downloadable", _SQL,
     "A database export is downloadable. It can contain customer data and password hashes.",
     "Remove the dump from the web root immediately and treat the data as leaked."),
    ("/db.sql", "critical", "Database dump is publicly downloadable", _SQL,
     "A database export is downloadable. It can contain customer data and password hashes.",
     "Remove the dump from the web root immediately and treat the data as leaked."),
    ("/backup.zip", "high", "Site backup archive is publicly downloadable", _starts(b"PK\x03\x04"),
     "A ZIP archive named backup.zip is downloadable and may contain the full site and its config.",
     "Move backups off the web server or into a folder that is not publicly reachable."),
    ("/.htpasswd", "high", "Password file (.htpasswd) is publicly readable",
     _not_html(_regex(r"(?m)^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$)")),
     "The file holding usernames and password hashes for protected folders is downloadable.",
     "Deny access to .ht* files in the server config and change the affected passwords."),
    ("/.vscode/sftp.json", "high", "Editor deployment config (sftp.json) is publicly readable",
     _not_html(_regex(r'"(host|password|username)"\s*:')),
     "A VS Code SFTP config is downloadable. It often contains the server address and login.",
     "Delete the .vscode folder from the server and change the FTP/SSH password."),
    ("/.svn/wc.db", "high", "Subversion repository database is publicly downloadable",
     _starts(b"SQLite format 3"),
     "The .svn metadata can be used to rebuild the site's source code.",
     "Block access to /.svn or remove it from the web root."),
    ("/phpinfo.php", "medium", "phpinfo() page is public", _regex(r"(?i)<title>\s*phpinfo\(\)"),
     "phpinfo() shows the server's software versions, file paths and environment settings.",
     "Delete the file. It is only meant for short debugging sessions."),
    ("/info.php", "medium", "phpinfo() page is public", _regex(r"(?i)<title>\s*phpinfo\(\)"),
     "phpinfo() shows the server's software versions, file paths and environment settings.",
     "Delete the file. It is only meant for short debugging sessions."),
    ("/server-status", "medium", "Apache server-status page is public", _regex(r"Apache Server Status for"),
     "The status page lists live requests, client IPs and internal URLs.",
     "Restrict /server-status to localhost in the Apache config."),
    ("/docker-compose.yml", "medium", "docker-compose.yml is publicly readable",
     _not_html(_regex(r"(?m)^services:\s*$")),
     "The container setup is readable and may include service names, ports and passwords.",
     "Keep deployment files out of the public web root."),
    ("/error_log", "medium", "PHP error log is publicly readable",
     _not_html(_regex(r"PHP (Warning|Fatal error|Notice|Parse error)")),
     "The error log leaks server file paths and details about bugs in the site's code.",
     "Move logs outside the web root and deny access to *.log and error_log files."),
    ("/wp-content/debug.log", "medium", "WordPress debug log is publicly readable",
     _not_html(_regex(r"PHP (Warning|Fatal error|Notice|Parse error|Deprecated)")),
     "The WordPress debug log leaks file paths, plugin errors and sometimes user data.",
     "Set WP_DEBUG_LOG to false or to a path outside wp-content, and delete the existing log."),
    ("/.DS_Store", "low", ".DS_Store file is public", _starts(b"\x00\x00\x00\x01Bud1"),
     "macOS folder metadata reveals the names of files in that folder, including hidden ones.",
     "Delete .DS_Store files from the server and deny access to them."),
]

LISTING_PATHS = ["/wp-content/uploads/", "/uploads/", "/images/", "/backup/", "/assets/"]
LISTING_RX = re.compile(r"(?i)<title>\s*(Index of /|Directory listing for)")

SESSION_COOKIE_RX = re.compile(r"(?i)(sess|auth|token|login|logged_in|jwt|sid\b|remember)")
VERSION_RX = re.compile(r"\d+\.\d+")
WP_GENERATOR_RX = re.compile(r'(?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([0-9.]+)')
TAG_RX = re.compile(r"(?is)<(script|iframe|link|img|audio|video|source|embed|object)\b([^>]{0,2000})>")
ATTR_RX = re.compile(r"""(?i)\b(src|href|data|rel)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
LOADED_LINK_RELS = {"stylesheet", "preload", "modulepreload", "icon", "manifest", "prefetch"}


def find_mixed_content(html: str) -> list[tuple[str, str]]:
    """(tag, url) for every resource the page itself loads over plain HTTP."""
    out = []
    for m in TAG_RX.finditer(html):
        tag = m.group(1).lower()
        attrs = {a.group(1).lower(): (a.group(2) or a.group(3) or a.group(4) or "").strip()
                 for a in ATTR_RX.finditer(m.group(2))}
        if tag == "link" and not (set(attrs.get("rel", "").lower().split()) & LOADED_LINK_RELS):
            continue  # canonical/alternate links are only references, not loaded resources
        url = attrs.get("src") or attrs.get("data") or (attrs.get("href") if tag == "link" else "")
        if url.lower().startswith("http://"):
            out.append((tag, url))
    return out


def _host_kind(host: str) -> str:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "local" if host == "localhost" or host.endswith((".local", ".localhost")) else "domain"
    return "ip"


def normalize_target(target: str) -> tuple[str, str, int | None, bool]:
    """Return (scheme, host, port, explicit_scheme)."""
    raw = target.strip()
    explicit = "://" in raw
    parts = urlsplit(raw if explicit else f"https://{raw}")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not a website address: {target!r}")
    return parts.scheme, parts.hostname.lower(), parts.port, explicit


def email_domain(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


class Auditor:
    def __init__(
        self,
        target: str,
        client: Client | None = None,
        latest_wp: Callable[[], str | None] | None = None,
        check_dns: bool = True,
        check_tls: bool = True,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.scheme, self.host, self.port, self.explicit = normalize_target(target)
        self.target = target
        self.client = client or Client()
        self.latest_wp = latest_wp or fetch_latest_wp
        self.kind = _host_kind(self.host)
        self.check_dns = check_dns and self.kind == "domain"
        self.check_tls = check_tls
        self.now = clock or (lambda: datetime.now(timezone.utc))
        self.report = Report(target=target, final_url="", started=self.now().isoformat(timespec="seconds"))
        self.base = ""
        self.home: Response | None = None
        self.baseline: tuple[int, bytes] | None = None
        self.https = False

    # ---------------------------------------------------------------- helpers

    def add(self, *args, **kwargs) -> None:
        self.report.findings.append(Finding(*args, **kwargs))

    def ok(self, label: str) -> None:
        self.report.passed.append(label)

    def _origin(self, scheme: str) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        # An explicit port belongs to the scheme it was given with.
        port = f":{self.port}" if self.port and scheme == self.scheme else ""
        return f"{scheme}://{host}{port}"

    def url(self, path: str) -> str:
        return urljoin(self.base + "/", path.lstrip("/"))

    # ---------------------------------------------------------------- run

    def run(self) -> Report:
        start = time.monotonic()
        try:
            if not self._reach():
                return self.report
            steps = [self._check_https, self._check_headers, self._check_cookies,
                     self._check_mixed_content, self._take_baseline, self._check_exposed_files,
                     self._check_listing, self._check_wordpress, self._check_security_txt,
                     self._check_email_dns]
            for step in steps:
                step()
        except RequestBudgetExceeded as exc:
            self.report.notes.append(f"Stopped early: {exc}.")
        finally:
            self.report.duration = time.monotonic() - start
            self.report.meta["requests"] = self.client.requests_made
        return self.report

    def _reach(self) -> bool:
        order = [self.scheme] if self.explicit else ["https", "http"]
        last_error = ""
        for scheme in order:
            origin = self._origin(scheme)
            resp, chain = self.client.follow(origin + "/")
            if resp.error and scheme == "https" and "CERTIFICATE_VERIFY_FAILED" in resp.error.upper().replace(" ", "_"):
                self.client.set_verify(False)
                self.report.notes.append("The certificate could not be verified; the rest of the scan ran without verification.")
                resp, chain = self.client.follow(origin + "/")
            if resp.ok:
                self.home = resp
                final = urlsplit(resp.url)
                self.base = f"{final.scheme}://{final.netloc}"
                self.https = final.scheme == "https"
                self.report.final_url = resp.url
                self.report.meta["redirect_chain"] = [f"{r.status} {r.url}" for r in chain]
                if resp.status >= 400:
                    self.report.notes.append(f"The homepage answered with HTTP {resp.status}.")
                return True
            last_error = resp.error or f"HTTP {resp.status}"
        self.report.notes.append(f"The site could not be reached ({last_error}).")
        return False

    # ---------------------------------------------------------------- HTTPS / TLS

    def _check_https(self) -> None:
        if not self.https:
            probe = self.client.get(self._origin("https") + "/") if not (self.explicit and self.port) else None
            if probe is not None and probe.ok:
                self.add("https-not-default", "high", "Transport", "Site does not redirect visitors to HTTPS",
                         "HTTPS works, but visitors who type the address land on the unencrypted version.",
                         "Add a permanent (301) redirect from http:// to https:// for every page.",
                         evidence=self.report.final_url)
            else:
                self.add("no-https", "critical", "Transport", "Site is not available over HTTPS",
                         "All traffic, including logins and contact forms, travels unencrypted and can be "
                         "read or changed on public Wi-Fi.",
                         "Install a free Let's Encrypt certificate (most hosts offer one-click setup) and "
                         "redirect all traffic to https://.")
            return

        self.ok("Site loads over HTTPS")
        if not (self.explicit and self.port):
            final, chain = self.client.follow(self._origin("http") + "/")
            if chain[0].ok:
                if final.url.startswith("https://") or (final.location or "").startswith("https://"):
                    self.ok("HTTP redirects to HTTPS")
                elif final.ok:
                    self.add("http-no-redirect", "high", "Transport", "HTTP version does not redirect to HTTPS",
                             "Visitors who type the address without https:// get an unencrypted page.",
                             "Add a permanent (301) redirect from http:// to https://.",
                             evidence=f"http:// ended at {final.url} ({final.status})")

        if self.check_tls:
            final = urlsplit(self.base)
            info = tls.inspect(final.hostname or self.host, final.port or 443, timeout=self.client.timeout)
            self._tls_findings(info)

    def _tls_findings(self, info: tls.TLSInfo) -> None:
        if not info.reachable:
            self.report.notes.append(f"TLS details could not be read: {info.error}")
            return
        self.report.meta["tls"] = {
            "protocol": info.protocol, "issuer": info.issuer,
            "expires": info.not_after.isoformat() if info.not_after else None,
        }
        if not info.valid:
            self.add("tls-invalid", "high", "Transport", "SSL certificate is not trusted",
                     f"Browsers show a security warning to visitors ({info.error}).",
                     "Install a certificate that matches the domain and includes the full chain "
                     "(Let's Encrypt is free).", evidence=info.error)
        else:
            self.ok("SSL certificate is valid and trusted")
        days = info.days_left(self.now())
        if days is not None:
            if days < 0:
                self.add("tls-expired", "critical", "Transport", "SSL certificate has expired",
                         f"The certificate expired {-days} day(s) ago. Visitors see a full-page warning.",
                         "Renew the certificate now and turn on automatic renewal.")
            elif days < 14:
                self.add("tls-expiring", "high", "Transport", f"SSL certificate expires in {days} day(s)",
                         "When it expires, browsers will block visitors with a warning page.",
                         "Renew now and make sure automatic renewal is working.")
            elif days < 30:
                self.add("tls-expiring-soon", "medium", "Transport", f"SSL certificate expires in {days} days",
                         "Renewal is due soon.", "Check that automatic renewal is configured.")
            else:
                self.ok(f"SSL certificate valid for {days} more days")
        if info.legacy_protocols:
            self.add("tls-legacy", "medium", "Transport",
                     f"Outdated protocols accepted: {', '.join(info.legacy_protocols)}",
                     "TLS 1.0 and 1.1 have known weaknesses and are no longer allowed by PCI DSS.",
                     "Allow only TLS 1.2 and TLS 1.3 in the server or CDN settings.")
        elif info.legacy_protocols is not None:
            self.ok("No outdated TLS versions detected")

    # ---------------------------------------------------------------- headers

    def _check_headers(self) -> None:
        h = self.home
        if h is None:
            return
        if self.https:
            hsts = h.header("Strict-Transport-Security")
            if not hsts:
                self.add("hsts-missing", "medium", "Headers", "HSTS header is missing",
                         "Without HSTS, a visitor's first request can be downgraded to plain HTTP by an attacker on the network.",
                         "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains")
            else:
                m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
                if not m or int(m.group(1)) < 15_552_000:
                    self.add("hsts-short", "low", "Headers", "HSTS max-age is shorter than 6 months",
                             "A short max-age gives little protection between visits.",
                             "Use max-age=31536000 (one year).", evidence=hsts)
                else:
                    self.ok("HSTS enabled")

        csp = h.header("Content-Security-Policy")
        if not csp:
            self.add("csp-missing", "medium", "Headers", "Content-Security-Policy header is missing",
                     "A CSP limits which scripts can run, which greatly reduces the damage of a cross-site scripting bug.",
                     "Start with a report-only policy, then enforce it. For example: "
                     "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'")
        else:
            script_src = re.search(r"(?:script-src|default-src)([^;]*)", csp, re.I)
            if script_src and "'unsafe-inline'" in script_src.group(1) and not re.search(
                r"'(nonce-|sha256-|sha384-|sha512-)", script_src.group(1)
            ):
                self.add("csp-unsafe-inline", "low", "Headers", "CSP allows inline scripts ('unsafe-inline')",
                         "This removes most of the protection a CSP gives against cross-site scripting.",
                         "Replace 'unsafe-inline' with nonces or hashes for the scripts you need.", evidence=csp[:200])
            else:
                self.ok("Content-Security-Policy present")

        if not h.header("X-Frame-Options") and "frame-ancestors" not in csp.lower():
            self.add("clickjacking", "medium", "Headers", "Site can be embedded in other websites (clickjacking)",
                     "An attacker can load the site in an invisible frame and trick visitors into clicking buttons.",
                     "Send X-Frame-Options: SAMEORIGIN or add frame-ancestors 'self' to the CSP.")
        else:
            self.ok("Clickjacking protection present")

        if h.header("X-Content-Type-Options").lower() != "nosniff":
            self.add("nosniff-missing", "low", "Headers", "X-Content-Type-Options header is missing",
                     "Browsers may guess file types, which can turn an uploaded file into runnable script.",
                     "Send: X-Content-Type-Options: nosniff")
        else:
            self.ok("X-Content-Type-Options set")

        if not h.header("Referrer-Policy"):
            self.add("referrer-missing", "low", "Headers", "Referrer-Policy header is missing",
                     "Full page addresses, including private query strings, can leak to other sites.",
                     "Send: Referrer-Policy: strict-origin-when-cross-origin")
        else:
            self.ok("Referrer-Policy set")

        if not h.header("Permissions-Policy"):
            self.add("permissions-missing", "info", "Headers", "Permissions-Policy header is missing",
                     "This optional header switches off browser features (camera, microphone, location) the site doesn't use.",
                     "Send for example: Permissions-Policy: camera=(), microphone=(), geolocation=()")

        leaks = []
        for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
            value = h.header(name)
            if value and (name != "Server" or VERSION_RX.search(value)):
                leaks.append(f"{name}: {value}")
        if leaks:
            self.add("version-disclosure", "low", "Headers", "Server software versions are disclosed",
                     "Exact versions make it easy for attackers to look up known vulnerabilities.",
                     "Hide version details (e.g. ServerTokens Prod in Apache, server_tokens off in nginx, "
                     "expose_php = Off in PHP).", evidence="; ".join(leaks))

    # ---------------------------------------------------------------- cookies

    def _check_cookies(self) -> None:
        if self.home is None:
            return
        problems, sensitive = [], False
        for raw in self.home.header_all("Set-Cookie"):
            name = raw.split("=", 1)[0].strip()
            attrs = [a.strip().lower() for a in raw.split(";")[1:]]
            missing = []
            if self.https and "secure" not in attrs:
                missing.append("Secure")
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if not any(a.startswith("samesite") for a in attrs):
                missing.append("SameSite")
            if missing:
                problems.append(f"{name} (missing {', '.join(missing)})")
                sensitive = sensitive or bool(SESSION_COOKIE_RX.search(name))
        if problems:
            self.add("cookie-flags", "medium" if sensitive else "low", "Cookies",
                     "Cookies are set without security flags",
                     "Missing flags let cookies travel over plain HTTP (Secure), be read by injected scripts "
                     "(HttpOnly) or be sent on cross-site requests (SameSite).",
                     "Set Secure; HttpOnly; SameSite=Lax on cookies the browser's JavaScript doesn't need.",
                     evidence="; ".join(problems[:6]))
        elif self.home.header_all("Set-Cookie"):
            self.ok("Cookies use security flags")

    # ---------------------------------------------------------------- mixed content

    def _check_mixed_content(self) -> None:
        if not self.https or not self.home:
            return
        hits = find_mixed_content(self.home.text[:400_000])
        active = [u for tag, u in hits if tag in ("script", "iframe", "link", "embed", "object")]
        passive = [u for tag, u in hits if tag not in ("script", "iframe", "link", "embed", "object")]
        if active:
            self.add("mixed-active", "medium", "Content", "Scripts or styles load over plain HTTP",
                     "Browsers block these files, which can break the page, and they could be swapped by an attacker.",
                     "Change these links to https:// (or protocol-relative //).", evidence=", ".join(sorted(set(active))[:5]))
        if passive:
            self.add("mixed-passive", "low", "Content", "Images or media load over plain HTTP",
                     "The padlock shows as 'not fully secure' and the files can be swapped in transit.",
                     "Change these links to https://.", evidence=", ".join(sorted(set(passive))[:5]))
        if not hits:
            self.ok("No mixed content on the homepage")

    # ---------------------------------------------------------------- exposed files

    def _take_baseline(self) -> None:
        path = f"/site-audit-{secrets.token_hex(6)}.txt"
        resp = self.client.get(self.url(path), max_bytes=65_536)
        self.baseline = (resp.status, _strip_path(resp.body, path))

    def _is_soft404(self, resp: Response) -> bool:
        """True when a 200 answer looks like the site's catch-all 'not found' page.

        Many sites echo the requested path back, so the path is removed from both
        bodies before they are compared.
        """
        if not self.baseline or self.baseline[0] != 200 or resp.status != 200:
            return False
        base = self.baseline[1]
        body = _strip_path(resp.body, urlsplit(resp.url).path)
        if hashlib.sha256(body).digest() == hashlib.sha256(base).digest():
            return True
        # Pages with a timestamp or token differ slightly; tiny bodies must match exactly.
        return len(base) >= 256 and abs(len(body) - len(base)) / len(base) < 0.02

    def _check_exposed_files(self) -> None:
        found = 0
        for path, severity, title, matcher, detail, fix in EXPOSED_FILES:
            resp = self.client.get(self.url(path), max_bytes=65_536)
            if resp.status != 200 or not resp.body or self._is_soft404(resp):
                continue
            if matcher(resp.body):
                found += 1
                self.add(f"exposed:{path}", severity, "Exposed files", title, detail, fix, evidence=self.url(path))
        if not found:
            self.ok(f"No sensitive files found ({len(EXPOSED_FILES)} common paths checked)")

    def _check_listing(self) -> None:
        listed = []
        for path in LISTING_PATHS:
            resp = self.client.get(self.url(path), max_bytes=65_536)
            if resp.status == 200 and LISTING_RX.search(resp.text[:5000]):
                listed.append(self.url(path))
        if listed:
            self.add("dir-listing", "medium", "Exposed files", "Directory listing is enabled",
                     "Anyone can browse every file in these folders, including ones not linked from the site.",
                     "Disable listings (Options -Indexes in Apache, autoindex off in nginx) or add an empty index.html.",
                     evidence=", ".join(listed))
        else:
            self.ok("Directory listing is disabled on common folders")

    # ---------------------------------------------------------------- WordPress

    def _check_wordpress(self) -> None:
        if self.home is None:
            return
        html = self.home.text[:400_000]
        version_match = WP_GENERATOR_RX.search(html)
        is_wp = bool(version_match) or "/wp-content/" in html or "/wp-includes/" in html
        if not is_wp:
            return
        self.report.meta["cms"] = "WordPress"
        version = version_match.group(1) if version_match else None
        if not version:
            readme = self.client.get(self.url("/readme.html"), max_bytes=20_000)
            m = re.search(r"Version\s+([0-9.]+)", readme.text) if readme.status == 200 else None
            version = m.group(1) if m else None
        if version:
            self.report.meta["wordpress_version"] = version
            latest = None
            try:
                latest = self.latest_wp()
            except Exception:  # noqa: BLE001 - version lookup is best effort
                latest = None
            if latest and _vtuple(version) < _vtuple(latest):
                self.add("wp-outdated", "high", "WordPress", f"WordPress {version} is out of date (latest {latest})",
                         "Old WordPress versions have publicly known security holes that bots scan for automatically.",
                         "Update WordPress core from Dashboard > Updates, and turn on automatic minor updates.")
            elif latest:
                self.ok(f"WordPress core is up to date ({version})")
            self.add("wp-version-public", "info", "WordPress", f"WordPress version {version} is publicly visible",
                     "Showing the exact version helps attackers pick matching exploits.",
                     "Remove the generator tag (many security plugins do this) and delete readme.html.")

        users = self.client.get(self.url("/wp-json/wp/v2/users"), max_bytes=65_536)
        if users.status == 200:
            try:
                data = json.loads(users.body)
            except ValueError:
                data = None
            if isinstance(data, list) and data and isinstance(data[0], dict) and "slug" in data[0]:
                names = ", ".join(str(u.get("slug")) for u in data[:5])
                self.add("wp-user-enum", "medium", "WordPress", "WordPress usernames are publicly listed",
                         "The REST API reveals login names, which makes password-guessing attacks much easier.",
                         "Restrict the /wp/v2/users endpoint to logged-in users (most security plugins have a toggle).",
                         evidence=names)
            else:
                self.ok("WordPress user list is not public")
        else:
            self.ok("WordPress user list is not public")

        xmlrpc = self.client.get(self.url("/xmlrpc.php"), max_bytes=4096)
        if xmlrpc.status in (200, 405) and b"XML-RPC server accepts POST requests only" in xmlrpc.body:
            self.add("wp-xmlrpc", "low", "WordPress", "XML-RPC is enabled",
                     "xmlrpc.php lets bots try hundreds of passwords in a single request.",
                     "Disable XML-RPC unless you use the mobile app or Jetpack.")
        else:
            self.ok("XML-RPC is not exposed")

    # ---------------------------------------------------------------- misc

    def _check_security_txt(self) -> None:
        resp = self.client.get(self.url("/.well-known/security.txt"), max_bytes=20_000)
        if resp.status == 200 and re.search(r"(?im)^contact:", resp.text) and not self._is_soft404(resp):
            self.ok("security.txt published")
        else:
            self.add("security-txt", "info", "Best practice", "No security.txt file",
                     "security.txt tells researchers how to report a vulnerability to you privately.",
                     "Publish /.well-known/security.txt with a Contact: line (see securitytxt.org).")

    def _check_email_dns(self) -> None:
        if not self.check_dns:
            return
        domain = email_domain(self.host)
        txt = dns.query_txt(domain)
        if txt is None:
            self.report.notes.append("DNS lookups failed, so email spoofing checks were skipped.")
            return
        spf = [r for r in txt if r.lower().startswith("v=spf1")]
        if not spf:
            self.add("spf-missing", "medium", "Email", "No SPF record",
                     "Anyone can send email that looks like it comes from this domain.",
                     f"Add a TXT record on {domain} such as: v=spf1 include:<your mail provider> -all")
        elif re.search(r"(?<![\w-])\+all\b", spf[0]):
            self.add("spf-pass-all", "high", "Email", "SPF record allows every server (+all)",
                     "The SPF record says any server in the world may send mail for this domain.",
                     "Change +all to -all (or ~all while testing).", evidence=spf[0])
        elif re.search(r"\?all\b", spf[0]) or not re.search(r"[-~]all\b", spf[0]):
            self.add("spf-weak", "low", "Email", "SPF record does not reject unknown senders",
                     "Mail from unlisted servers is not marked as failing.", "End the record with -all or ~all.",
                     evidence=spf[0])
        else:
            self.ok("SPF record present")

        dmarc_txt = dns.query_txt(f"_dmarc.{domain}") or []
        dmarc = [r for r in dmarc_txt if r.lower().startswith("v=dmarc1")]
        if not dmarc:
            self.add("dmarc-missing", "medium", "Email", "No DMARC record",
                     "Without DMARC, receiving mail servers have no instructions for spoofed mail claiming to be from this domain.",
                     f"Add a TXT record on _dmarc.{domain}: v=DMARC1; p=quarantine; rua=mailto:<your address>")
        elif re.search(r"\bp\s*=\s*none\b", dmarc[0], re.I):
            self.add("dmarc-none", "low", "Email", "DMARC is in monitoring mode only (p=none)",
                     "Spoofed mail is reported but still delivered.",
                     "After checking the reports, move to p=quarantine and then p=reject.", evidence=dmarc[0])
        else:
            self.ok("DMARC policy enforced")


def _strip_path(body: bytes, path: str) -> bytes:
    for variant in {path, path.lstrip("/"), quote(path), quote(path.lstrip("/"))}:
        if variant:
            body = body.replace(variant.encode(), b"")
    return body


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", v)[:3])


def fetch_latest_wp(timeout: float = 6.0) -> str | None:
    """Latest WordPress release from the official API (None if unreachable)."""
    client = Client(timeout=timeout, delay=0, max_requests=1)
    resp = client.get("https://api.wordpress.org/core/version-check/1.7/", max_bytes=200_000)
    if resp.status != 200:
        return None
    try:
        offers = json.loads(resp.body).get("offers", [])
    except ValueError:
        return None
    for offer in offers:
        if offer.get("response") in ("upgrade", "latest") and offer.get("current"):
            return str(offer["current"])
    return None
