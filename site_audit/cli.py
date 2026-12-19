"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .audit import Auditor
from .http import Client
from .report import render_console, render_html, render_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="site-audit",
        description="Passive, outside-in security check of a website with a client-ready report.",
        epilog="Only scan sites you own or have permission to test.",
    )
    p.add_argument("target", help="domain or URL, e.g. example.com or https://example.com")
    p.add_argument("--html", metavar="FILE", help="write a client-ready HTML report (print it to PDF from the browser)")
    p.add_argument("--json", metavar="FILE", help="write the full result as JSON")
    p.add_argument("--prepared-by", default="", metavar="NAME", help="your name or company, shown in the HTML footer")
    p.add_argument("--client", default="", metavar="NAME", help="client name shown on the HTML report")
    p.add_argument("--timeout", type=float, default=10.0, help="seconds per request (default 10)")
    p.add_argument("--delay", type=float, default=0.2, help="pause between requests in seconds (default 0.2)")
    p.add_argument("--no-dns", action="store_true", help="skip the SPF/DMARC email checks")
    p.add_argument("--no-tls", action="store_true", help="skip the certificate and protocol checks")
    p.add_argument("--quiet", "-q", action="store_true", help="do not print the console report")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # Windows consoles can't print every character
    client = Client(timeout=args.timeout, delay=max(0.0, args.delay))
    try:
        auditor = Auditor(args.target, client=client, check_dns=not args.no_dns, check_tls=not args.no_tls)
    except ValueError as exc:
        print(f"site-audit: {exc}", file=sys.stderr)
        return 2
    report = auditor.run()

    if not args.quiet:
        sys.stdout.write(render_console(report))
    if args.json:
        Path(args.json).write_text(render_json(report), encoding="utf-8")
    if args.html:
        Path(args.html).write_text(render_html(report, args.prepared_by, args.client), encoding="utf-8")
        if not args.quiet:
            print(f"HTML report written to {args.html}")

    if not report.final_url:
        return 2
    return 1 if any(f.severity in ("critical", "high") for f in report.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
