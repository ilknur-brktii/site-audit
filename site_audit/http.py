"""A small, polite HTTP client built on urllib.

Redirects are never followed automatically so every hop can be inspected.
Bodies are capped, requests are spaced out, and the total number of requests
per audit is limited.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.message import Message
from urllib.parse import urljoin

USER_AGENT = "site-audit/0.1 (+passive security check)"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


@dataclass
class Response:
    url: str
    status: int
    headers: Message = field(default_factory=Message)
    body: bytes = b""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status > 0

    @property
    def text(self) -> str:
        charset = self.headers.get_content_charset() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def header(self, name: str) -> str:
        return (self.headers.get(name) or "").strip()

    def header_all(self, name: str) -> list[str]:
        return self.headers.get_all(name) or []

    @property
    def location(self) -> str | None:
        loc = self.header("Location")
        return urljoin(self.url, loc) if loc else None


class RequestBudgetExceeded(RuntimeError):
    pass


class Client:
    def __init__(
        self,
        timeout: float = 10.0,
        delay: float = 0.2,
        max_bytes: int = 512_000,
        max_requests: int = 80,
        verify: bool = True,
        user_agent: str = USER_AGENT,
    ) -> None:
        self.timeout = timeout
        self.delay = delay
        self.max_bytes = max_bytes
        self.max_requests = max_requests
        self.user_agent = user_agent
        self.requests_made = 0
        self._last = 0.0
        self.set_verify(verify)

    def set_verify(self, verify: bool) -> None:
        self.verify = verify
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx), _NoRedirect()
        )

    def _throttle(self) -> None:
        if self.requests_made >= self.max_requests:
            raise RequestBudgetExceeded(f"request budget of {self.max_requests} used up")
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.requests_made += 1

    def get(self, url: str, max_bytes: int | None = None) -> Response:
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError(f"only http(s) URLs are allowed: {url!r}")
        self._throttle()
        limit = max_bytes or self.max_bytes
        req = urllib.request.Request(  # noqa: S310 - scheme checked above
            url, headers={"User-Agent": self.user_agent, "Accept": "*/*"}, method="GET"
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:  # noqa: S310 - URLs are built from the user's target
                return Response(url, resp.status, resp.headers, resp.read(limit))
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(limit)
            except Exception:  # noqa: BLE001
                body = b""
            return Response(url, exc.code, exc.headers or Message(), body)
        except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            return Response(url, 0, Message(), b"", error=str(reason))

    def follow(self, url: str, max_hops: int = 6) -> tuple[Response, list[Response]]:
        """Follow redirects by hand, returning the final response and the chain."""
        chain: list[Response] = []
        current = url
        for _ in range(max_hops):
            resp = self.get(current)
            chain.append(resp)
            loc = resp.location
            if resp.status in (301, 302, 303, 307, 308) and loc and loc.lower().startswith(("http://", "https://")):
                current = loc
                continue
            return resp, chain
        return chain[-1], chain
