"""TLS certificate and protocol checks using only the standard library."""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class TLSInfo:
    reachable: bool
    valid: bool = False
    error: str = ""
    protocol: str = ""
    issuer: str = ""
    subject: str = ""
    not_after: datetime | None = None
    legacy_protocols: list[str] | None = None

    def days_left(self, now: datetime | None = None) -> int | None:
        if not self.not_after:
            return None
        now = now or datetime.now(timezone.utc)
        return (self.not_after - now).days


def _name(parts) -> str:
    flat = {}
    for rdn in parts or ():
        for key, value in rdn:
            flat[key] = value
    return flat.get("organizationName") or flat.get("commonName") or ""


def parse_not_after(value: str) -> datetime:
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc)


def inspect(host: str, port: int = 443, timeout: float = 8.0) -> TLSInfo:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                info = TLSInfo(reachable=True, valid=True, protocol=tls.version() or "")
                info.issuer = _name(cert.get("issuer"))
                info.subject = _name(cert.get("subject"))
                if cert.get("notAfter"):
                    info.not_after = parse_not_after(cert["notAfter"])
    except ssl.SSLCertVerificationError as exc:
        info = TLSInfo(reachable=True, valid=False, error=exc.verify_message or str(exc))
        info.not_after = _unverified_expiry(host, port, timeout)
    except (ssl.SSLError, OSError) as exc:
        return TLSInfo(reachable=False, error=str(exc))
    info.legacy_protocols = _legacy_support(host, port, timeout)
    return info


def _unverified_expiry(host: str, port: int, timeout: float) -> datetime | None:
    """Read the expiry date of a certificate that failed verification."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except (ssl.SSLError, OSError):
        return None
    if not der:
        return None
    return _der_not_after(der)


def _der_not_after(der: bytes) -> datetime | None:
    """Pull notAfter from a DER certificate without a crypto library.

    The validity block is two UTCTime/GeneralizedTime values in a row; the
    second one is notAfter.
    """
    times = []
    i = 0
    while i < len(der) - 2 and len(times) < 2:
        tag = der[i]
        if tag in (0x17, 0x18):
            length = der[i + 1]
            raw = der[i + 2 : i + 2 + length].decode("ascii", errors="ignore")
            fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
            try:
                times.append(datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc))
                i += 2 + length
                continue
            except ValueError:
                pass
        i += 1
    return times[1] if len(times) == 2 else None


def _legacy_support(host: str, port: int, timeout: float) -> list[str]:
    """Return legacy protocol versions the server still accepts.

    If the local OpenSSL refuses to speak a version at all, that version is
    simply not reported, so this never produces false positives.
    """
    accepted = []
    for label, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                # Asking for old versions on purpose is the whole point of this probe.
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = version
                ctx.maximum_version = version
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    if tls.version() in ("TLSv1", "TLSv1.1"):
                        accepted.append(label)
        except (ssl.SSLError, OSError):
            continue
    return accepted
