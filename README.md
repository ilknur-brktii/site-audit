# site-audit

[![tests](https://github.com/ilknur-brktii/site-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ilknur-brktii/site-audit/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

A passive, outside-in security check for any website. Point it at a domain and in under a minute
you get a graded report (A to F) that a non-technical site owner can read: what is wrong, why it
matters, and exactly how to fix it.

```bash
pip install git+https://github.com/ilknur-brktii/site-audit
site-audit example.com --html report.html
```

![Sample report](docs/report-preview.png)

*Sample report, generated against the deliberately vulnerable test site in `tests/`.*

## What it checks

| Area | Checks |
|---|---|
| **HTTPS** | HTTPS available, HTTP→HTTPS redirect, certificate trusted, days until expiry, TLS 1.0/1.1 still accepted |
| **Headers** | HSTS (and its max-age), Content-Security-Policy (and `unsafe-inline`), clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy, server/PHP version disclosure |
| **Cookies** | `Secure`, `HttpOnly` and `SameSite` flags, rated higher for session-looking cookies |
| **Leaked files** | `.git`, `.env`, `wp-config.php` backups, SQL dumps, `backup.zip`, `.htpasswd`, `.vscode/sftp.json`, `.svn`, `phpinfo()`, `server-status`, `docker-compose.yml`, PHP error and debug logs, `.DS_Store` |
| **Directory listing** | Common upload and asset folders |
| **WordPress** | Core version vs. the latest release, public user list (`/wp-json/wp/v2/users`), XML-RPC, version disclosure |
| **Email spoofing** | SPF present and strict, DMARC present and enforced |
| **Content** | Mixed content (scripts and images over plain HTTP on an HTTPS page) |
| **Best practice** | `/.well-known/security.txt` |

## Built to avoid false alarms

Many sites answer every unknown URL with `200 OK` and a friendly "page not found" page, which
makes naive scanners report dozens of "exposed" files. site-audit first requests a random path to
learn what the site's catch-all page looks like (ignoring the requested path when the page echoes it
back). After that, a file only counts as exposed when its content looks like the real thing: a `.env`
must contain `KEY=value` lines and must not be HTML, a `.git/HEAD` must start with `ref:`, a database dump
must contain SQL, and so on.

## Polite by design

- Only `GET` requests to the homepage and well-known paths. It never logs in, submits forms, sends
  payloads or brute-forces anything.
- Around 35 requests per site, a pause between requests (`--delay`), and a hard request budget.
- Response bodies are capped, so a large file is never fully downloaded.

> **Only scan sites you own or have written permission to test.**

## Usage

```bash
site-audit example.com                          # console report
site-audit https://shop.example.com --html report.html --json report.json
site-audit example.com --html report.html --prepared-by "Your Studio" --client "ACME Ltd"
```

| Option | Meaning |
|---|---|
| `--html FILE` | Client-ready report. Open it in a browser and use Print → Save as PDF. |
| `--json FILE` | Full machine-readable result |
| `--prepared-by NAME` / `--client NAME` | Put your name and the client's name on the report |
| `--delay SECONDS` | Pause between requests (default 0.2) |
| `--timeout SECONDS` | Per-request timeout (default 10) |
| `--no-dns` / `--no-tls` | Skip the email DNS checks or the certificate checks |

Exit codes: `0` no high or critical issues, `1` at least one high or critical issue, `2` the site
could not be scanned. That makes it easy to use in CI or a nightly cron job.

### Grading

Each finding takes points off a score of 100: critical −30, high −15, medium −7, low −2. Any critical
finding caps the score at 50. A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 55, otherwise F.

## Limits

This is an outside-in review of what any visitor or bot can see. It does not test the site's code
for injection bugs, check plugin versions one by one, or look inside the hosting account. A clean
report means the basics are in place, not that the site cannot be hacked.

## Development

```bash
pip install -e ".[dev]"
pytest
```

The tests run against local HTTP and HTTPS servers (with a throwaway self-signed certificate), so
they need no internet access.

## License

MIT

---

I run security checks and hardening for small business websites. Reach out on [Fiverr](https://www.fiverr.com/lknurbereket).
