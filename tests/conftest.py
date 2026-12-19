import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import site_audit.audit


@pytest.fixture(autouse=True)
def offline_wordpress_version(monkeypatch):
    """Never reach api.wordpress.org from tests."""
    monkeypatch.setattr(site_audit.audit, "fetch_latest_wp", lambda: None)


class Handler(BaseHTTPRequestHandler):
    server_version = "web"
    sys_version = ""

    def do_GET(self):  # noqa: N802
        routes = self.server.routes
        path = self.path.split("?", 1)[0]
        if path in routes:
            status, headers, body = routes[path]
        elif self.server.fallback:
            status, headers, body = self.server.fallback(path)
        else:
            status, headers, body = 404, [], b"not found"
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    """Start a local site; call it with routes (and an optional fallback) to get its base URL."""
    servers = []

    def start(routes, fallback=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.routes = routes
        server.fallback = fallback
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def tls_site(site, tmp_path):
    """Like `site`, but served over HTTPS with a throwaway self-signed certificate."""
    import shutil
    import ssl
    import subprocess

    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5",
           "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)]
    subprocess.run(  # noqa: S603
        cmd,  # noqa: S607
        check=True, capture_output=True,
    )
    servers = []

    def start(routes):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.routes, server.fallback = routes, None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"https://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()
