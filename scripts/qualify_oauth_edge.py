"""Offline TLS edge qualification for the disposable native OAuth candidate.

Only a loopback listener is opened. The fixture uses two workers sharing bounded
peer/global request zones, not a per-backend or per-worker counter. No real
credentials, provider requests or production edge configuration are supplied.
"""
import concurrent.futures
import http.client
import ipaddress
from pathlib import Path
import socket
import ssl
import subprocess
import time

OAUTH_PATHS = (
    "/oauth/authorize", "/oauth/provider/callback", "/oauth/consent",
    "/oauth/token", "/oauth/revoke", "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource/mcp",
)
HOST = "resource.fixture.test"


def qualify_edge(root, cert, key, ca, backend_ips):
    root = Path(root)
    # The test path and addresses are generated exclusively by the isolated
    # fixture, not from request data or an operator-supplied remote origin.
    for path in (root, cert, key, ca):
        assert all(c.isalnum() or c in "/._-" for c in str(path))
    ips = [str(ipaddress.IPv4Address(ip)) for ip in backend_ips]
    assert len(ips) == 2 and len(set(ips)) == 2
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    upstream = "\n".join(f"server {ip}:9420;" for ip in ips)
    common = f"""
        proxy_pass https://native_backend;
        proxy_ssl_verify on;
        proxy_ssl_server_name on;
        proxy_ssl_name {HOST};
        proxy_ssl_trusted_certificate {ca};
        proxy_set_header Host {HOST}:9420;
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Real-IP "";
        proxy_set_header Forwarded "";
        # Fixture-only receipt: never publish upstream addresses in production.
        add_header X-Fixture-Upstream $upstream_addr always;
    """
    config = root / "oauth-edge.conf"
    # Deliberately low fixture limits, not recommended production values.
    # Error and access logging are disabled to avoid recording OAuth queries.
    config.write_text(f"""
worker_processes 2;
pid {root}/oauth-edge.pid;
error_log /dev/null crit;
events {{ worker_connections 128; }}
http {{
    access_log off;
    limit_req_zone $binary_remote_addr zone=oauth_peer:1m rate=1r/m;
    limit_req_zone $server_name zone=oauth_global:1m rate=1r/m;
    upstream native_backend {{ {upstream} }}
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name {HOST};
        ssl_certificate {cert};
        ssl_certificate_key {key};
        location ~ ^/(oauth/(authorize|provider/callback|consent|token|revoke)|[.]well-known/(oauth-authorization-server|oauth-protected-resource/mcp))$ {{
            limit_req zone=oauth_peer burst=2 nodelay;
            limit_req zone=oauth_global burst=11 nodelay;
            limit_req_status 429;
            error_page 429 = @oauth_limit;
            {common}
        }}
        location @oauth_limit {{
            add_header Retry-After 60 always;
            return 429;
        }}
        location = /mcp {{ {common} }}
        location = /health {{ {common} }}
        location / {{ return 404; }}
    }}
}}
""", encoding="utf-8")
    args = ["nginx", "-p", str(root), "-c", str(config)]
    subprocess.run([*args, "-t"], check=True, capture_output=True, timeout=10)
    proc = subprocess.Popen([*args, "-g", "daemon off;"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.create_default_context(cafile=str(ca))

    def request(path, peer="127.0.0.2", fake="203.0.113.1"):
        conn = http.client.HTTPSConnection(HOST, port, timeout=5, context=context)
        conn._create_connection = lambda address, timeout, source_address: (
            socket.create_connection(("127.0.0.1", port), timeout, (peer, 0)))
        try:
            conn.request("POST" if path in (
                "/oauth/token", "/oauth/revoke", "/oauth/consent", "/mcp"
            ) else "GET", path, headers={
                "X-Forwarded-For": fake, "Forwarded": "for=" + fake,
                "Content-Type": "application/x-www-form-urlencoded",
                "Connection": "close",
            })
            response = conn.getresponse()
            response.read()
            return (response.status, response.getheader("Retry-After"),
                    response.getheader("X-Fixture-Upstream"))
        finally:
            conn.close()

    def denied(receipt):
        return receipt == (429, "60", None)

    def admitted(receipt):
        return receipt[0] not in (429, 502, 503, 504) and receipt[2] in {
            f"{ip}:9420" for ip in ips
        }

    try:
        # Health is not charged against the anonymous OAuth allowance.
        for _ in range(30):
            try:
                if request("/health")[0] == 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            assert proc.poll() is None
            time.sleep(0.2)
        else:
            raise AssertionError("TLS edge did not become ready")
        started = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            receipts = list(pool.map(
                lambda i: request(OAUTH_PATHS[i % len(OAUTH_PATHS)],
                                  fake=f"203.0.113.{i + 1}"), range(14)))
        assert sum(admitted(r) for r in receipts) == 3, receipts
        assert sum(denied(r) for r in receipts) == 11, receipts
        # Each exact route also receives a fresh-peer admission, so coverage
        # does not depend on which three concurrent requests won the race.
        each = [request(path, peer=f"127.0.0.{i + 3}")
                for i, path in enumerate(OAUTH_PATHS)]
        assert all(admitted(r) and r[0] != 404 for r in each), each
        assert each[-2][0] == each[-1][0] == 200, each
        more = [request("/oauth/token", peer=f"127.0.0.{i}")
                for i in range(20, 25)]
        assert sum(admitted(r) for r in more) == 2, more
        assert sum(denied(r) for r in more) == 3, more
        assert time.monotonic() - started < 55, "fixture exceeded one refill interval"
        assert len({r[2] for r in receipts + each + more if admitted(r)}) == 2
        # The anonymous budget must not intercept authenticated MCP admission.
        assert request("/mcp")[0] in (401, 403, 405)
        assert request("/health")[0] == 200
        assert request("/oauth/register") == (404, None, None)
        print("Qualified native OAuth edge: all seven public routes, "
              "two TLS backends, peer/global 429 with Retry-After before "
              "backend dispatch, forged forwarding ignored, MCP/health separate, no DCR")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
