"""Qualify the packaged strict external-auth route, without Google network access.

Run only on a disposable Linux CI runner with Docker, OpenSSL and PostgreSQL
server tools. This starts an isolated bridge, a synthetic HTTPS issuer and a
fresh PostgreSQL cluster; it never uses ambient cloud credentials or a real
database. No production trust or test-only provider seam is required.
"""
import base64
import hashlib
import sys
from urllib.parse import parse_qs, urlencode, urlsplit
from concurrent.futures import ThreadPoolExecutor
from qualify_oauth_edge import qualify_edge
import glob
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time


IMAGE = "ga4-mcp:container-ci"
RESOURCE_HOST = "resource.fixture.test"
ISSUER_HOST = "issuer.fixture.test"
RESOURCE = f"https://{RESOURCE_HOST}:9420/mcp"
DATABASE = "ga4_quota_fixture"


def run(*args, data=None, env=None, timeout=40):
    # Avoid including command arguments (which may contain fixture secrets)
    # in exception output. This fixture never uses a real credential.
    result = subprocess.run(
        args, input=data, env=env, capture_output=True, timeout=timeout, check=False
    )
    if result.returncode:
        raise RuntimeError(f"fixture command {args[0]} failed ({result.returncode})")
    return result.stdout


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def main(root, hosted=False, native=False):
    assert not (hosted and native)
    provider_mode = hosted or native
    native_issuer = RESOURCE.rsplit("/mcp", 1)[0]
    google_issuer = "https://accounts.google.com"
    provider_client = "fixture.apps.googleusercontent.com"
    google_scope = "openid https://www.googleapis.com/auth/analytics.readonly"
    google_hosts = ("accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com",
                    "analyticsadmin.googleapis.com", "analyticsdata.googleapis.com")
    root = Path(root)
    root.chmod(0o755)
    containers = []
    network = f"ga4-ci-{secrets.token_hex(6)}"
    pgdir = root / "pg"
    pgdir.mkdir()
    bindir = Path(sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"))[-1]).parent
    pg_started = False
    issuer_server = None
    issuer_thread = None

    def pg_ctl(*args):
        return run("sudo", "-n", "-u", "postgres", str(bindir / "pg_ctl"),
                   "-D", str(pgdir), *args, timeout=60)

    def psql(sql, database="postgres"):
        return run("sudo", "-n", "-u", "postgres", str(bindir / "psql"),
                   "-h", str(pgdir), "-p", str(pg_port), "-d", database,
                   "-At", "-v", "ON_ERROR_STOP=1", data=sql.encode()).decode().strip()

    def remove_container(cid):
        run("docker", "rm", "-f", cid)
        containers.remove(cid)

    try:
        run("docker", "network", "create", "--internal", network)
        info = json.loads(run("docker", "network", "inspect", network))[0]
        assert info["Internal"] is True
        ipam = info["IPAM"]["Config"][0]
        gateway, subnet = ipam["Gateway"], ipam["Subnet"]

        # Fresh, test-only CA and leaf; real TLS validation on all three links.
        ca, ca_key = root / "ca.pem", root / "ca-key.pem"
        cert, key, csr = root / "server.pem", root / "server-key.pem", root / "server.csr"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=GA4 ephemeral CI root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(ca_key), "-out", str(ca))
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", f"/CN={RESOURCE_HOST}", "-keyout", str(key), "-out", str(csr))
        ext = root / "leaf.ext"
        ext.write_text(
            f"basicConstraints=critical,CA:FALSE\n"
            f"keyUsage=critical,digitalSignature,keyEncipherment\n"
            f"extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{RESOURCE_HOST},DNS:{ISSUER_HOST},IP:{gateway}"
            + (",DNS:openidconnect.googleapis.com,DNS:analyticsadmin.googleapis.com,"
               "DNS:analyticsdata.googleapis.com" if hosted else "")
            + ("," + ",".join("DNS:" + host for host in google_hosts) if native else "")
            + "\n"
        )
        run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
            "-CAkey", str(ca_key), "-CAcreateserial", "-days", "1",
            "-extfile", str(ext), "-out", str(cert))
        # The unprivileged container needs only the ephemeral leaf key and CA.
        key.chmod(0o644)
        bundle = root / "bundle.pem"
        bundle.write_bytes(Path("/etc/ssl/certs/ca-certificates.crt").read_bytes()
                           + b"\n" + ca.read_bytes())

        signing = root / "issuer-key.pem"
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
            "rsa_keygen_bits:2048", "-pkeyopt", "rsa_keygen_pubexp:65537",
            "-out", str(signing))
        modulus = run("openssl", "rsa", "-in", str(signing), "-noout",
                      "-modulus").decode().strip().split("=", 1)[1]
        jwks = {"keys": [{"kty": "RSA", "kid": "fixture", "alg": "RS256",
                          "use": "sig", "n": b64(bytes.fromhex(modulus)), "e": "AQAB"}]}

        # These fixed synthetic credentials are meaningful only on the internal
        # Docker bridge. No live Google token or network route is available.
        identities = {"Bearer fixture-google-a": ("google-a", "only-a"),
                      "Bearer fixture-google-a-rotated": ("google-a", "only-a"),
                      "Bearer fixture-google-b": ("google-b", "only-b")}

        refresh_authorities = {}
        refresh_lock = threading.Lock()

        def provider_id_token(mode, nonce):
            now = int(time.time())
            claims = {"iss": "https://wrong.fixture.test" if mode == "wrong-issuer" else google_issuer,
                      "aud": "wrong-client" if mode == "wrong-audience" else provider_client,
                      "sub": "google-b" if mode == "b" else "google-a",
                      "nonce": "wrong-nonce" if mode == "wrong-nonce" else nonce,
                      "iat": now, "exp": now + 120}
            unsigned = ".".join(b64(json.dumps(part).encode()) for part in
                                ({"alg": "RS256", "kid": "fixture"}, claims))
            signature = run("openssl", "dgst", "-sha256", "-sign", str(signing),
                            data=unsigned.encode())
            if mode == "bad-signature":
                signature = bytes([signature[0] ^ 1]) + signature[1:]
            return unsigned + "." + b64(signature)

        class Issuer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                host = self.headers.get("Host", "").split(":", 1)[0]
                if hosted and host in ("openidconnect.googleapis.com",
                                        "analyticsadmin.googleapis.com"):
                    identity = identities.get(self.headers.get("Authorization"))
                    if identity is None:
                        self.send_error(401)
                        return
                    if host == "openidconnect.googleapis.com" and self.path == "/v1/userinfo":
                        payload = {"sub": identity[0]}
                    elif (host == "analyticsadmin.googleapis.com"
                          and urlsplit(self.path).path == "/v1beta/accountSummaries"
                          and self.headers.get("x-goog-user-project") == "operator-fixture"):
                        payload = {"accountSummaries": [
                            {"propertySummaries": [{"property": "properties/42"}]}]}
                    else:
                        self.send_error(404)
                        return
                elif self.path == "/jwks" or (
                        native and host == "www.googleapis.com" and self.path == "/oauth2/v3/certs"):
                    payload = jwks
                elif self.path in ("/.well-known/openid-configuration",
                                   "/.well-known/oauth-authorization-server"):
                    payload = {
                        "issuer": issuer, "jwks_uri": issuer + "/jwks",
                        "authorization_endpoint": issuer + "/authorize",
                        "token_endpoint": issuer + "/token",
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["RS256"],
                    }
                else:
                    self.send_error(404)
                    return
                self.send_json(payload)

            def do_POST(self):
                host = self.headers.get("Host", "").split(":", 1)[0]
                if native and host == "oauth2.googleapis.com" and self.path == "/token":
                    try:
                        size = int(self.headers.get("Content-Length", "0"))
                        assert 0 < size <= 65536
                        form = {key: values[0] for key, values in
                                parse_qs(self.rfile.read(size).decode(), strict_parsing=True).items()}
                        grant = form["grant_type"]
                        auth = "Basic " + base64.b64encode(
                            (provider_client + ":fixture-only").encode()).decode()
                        assert (self.headers.get("Authorization") == auth or
                                (form.get("client_id") == provider_client and
                                 form.get("client_secret") == "fixture-only"))
                        if grant == "authorization_code":
                            mode, nonce, challenge = form["code"].split(":")
                            assert form["redirect_uri"] == native_issuer + "/oauth/provider/callback"
                            assert b64(hashlib.sha256(form["code_verifier"].encode()).digest()) == challenge
                            identity = "b" if mode == "b" else "a"
                            refresh = "fixture-refresh-" + secrets.token_hex(24)
                            with refresh_lock:
                                refresh_authorities[refresh] = identity
                            scope = google_scope + (" https://www.googleapis.com/auth/analytics.edit"
                                                    if mode == "wrong-scope" else "")
                            payload = {"access_token": "fixture-initial-access", "refresh_token": refresh,
                                       "expires_in": 300, "scope": scope, "token_type": "Bearer",
                                       "id_token": provider_id_token(mode, nonce)}
                        elif grant == "refresh_token":
                            with refresh_lock:
                                identity = refresh_authorities.pop(form["refresh_token"])
                                refresh = "fixture-refresh-" + secrets.token_hex(24)
                                refresh_authorities[refresh] = identity
                            payload = {"access_token": "fixture-google-" + identity,
                                       "refresh_token": refresh, "expires_in": 300,
                                       "scope": google_scope, "token_type": "Bearer"}
                        else:
                            raise ValueError("unexpected grant")
                    except (AssertionError, KeyError, ValueError, UnicodeError):
                        self.send_error(400)
                        return
                    self.send_json(payload)
                    return
                identity = identities.get(self.headers.get("Authorization"))
                if (not provider_mode or self.headers.get("Host", "").split(":", 1)[0]
                        != "analyticsdata.googleapis.com" or identity is None
                        or self.path != "/v1beta/properties/42:runReport"
                        or self.headers.get("x-goog-user-project") != "operator-fixture"):
                    self.send_error(403)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if not 0 < size <= 65536:
                        raise ValueError("invalid body length")
                    raw = self.rfile.read(size)
                    if len(raw) != size:
                        raise ValueError("incomplete body")
                    body = json.loads(raw)
                    if not isinstance(body, dict):
                        raise ValueError("expected JSON object")
                except (ValueError, OSError):
                    self.send_error(400)
                    return
                if (body.get("dimensions") != [{"name": "country"}]
                        or body.get("metrics") != [{"name": "activeUsers"}]):
                    self.send_error(400)
                    return
                self.send_json({
                    "dimensionHeaders": [{"name": "country"}],
                    "metricHeaders": [{"name": "activeUsers", "type": "TYPE_INTEGER"}],
                    "rows": [{"dimensionValues": [{"value": identity[1]}],
                              "metricValues": [{"value": "1"}]}],
                    "rowCount": 1})

            def send_json(self, payload):
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        # Hosted mode uses fixed Google HTTPS origins; CI invokes this with sudo -n.
        # Fail rather than silently moving to a different port if binding fails.
        issuer_server = http.server.ThreadingHTTPServer((gateway, 443 if provider_mode else 0), Issuer)
        issuer = f"https://{ISSUER_HOST}:{issuer_server.server_port}"
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        issuer_server.socket = tls.wrap_socket(issuer_server.socket, server_side=True)
        issuer_thread = threading.Thread(target=issuer_server.serve_forever, daemon=True)
        issuer_thread.start()

        def signed(subject, scope="ga4:read"):
            claims = {"iss": issuer, "aud": RESOURCE, "sub": subject,
                      "exp": int(time.time()) + 300, "scope": scope}
            unsigned = ".".join(b64(json.dumps(part).encode()) for part in
                                ({"alg": "RS256", "kid": "fixture"}, claims))
            signature = run("openssl", "dgst", "-sha256", "-sign", str(signing),
                            data=unsigned.encode())
            return unsigned + "." + b64(signature)

        # A completely fresh database, bound only to the isolated bridge.
        with socket.socket() as probe:
            probe.bind((gateway, 0))
            pg_port = probe.getsockname()[1]
        run("sudo", "-n", "chown", "postgres:postgres", str(pgdir))
        run("sudo", "-n", "-u", "postgres", str(bindir / "initdb"),
            "-D", str(pgdir), "--auth-local=trust", "--auth-host=scram-sha-256",
            timeout=60)
        run("sudo", "-n", "cp", str(cert), str(pgdir / "server.pem"))
        run("sudo", "-n", "cp", str(key), str(pgdir / "server-key.pem"))
        run("sudo", "-n", "chown", "postgres:postgres",
            str(pgdir / "server.pem"), str(pgdir / "server-key.pem"))
        run("sudo", "-n", "chmod", "0600", str(pgdir / "server-key.pem"))
        run("sudo", "-n", "tee", str(pgdir / "pg_hba.conf"),
            data=(f"local all postgres trust\n"
                  f"hostssl {DATABASE} fixture_runtime {subnet} scram-sha-256\n"
                  "host all all 0.0.0.0/0 reject\n"
                  "host all all ::/0 reject\n").encode())
        pg_ctl("-w", "-l", str(pgdir / "server.log"), "-o",
               f"-h {gateway} -p {pg_port} -k {pgdir} -c ssl=on "
               f"-c ssl_cert_file={pgdir / 'server.pem'} "
               f"-c ssl_key_file={pgdir / 'server-key.pem'}", "start")
        pg_started = True
        password = secrets.token_hex(24)
        psql(f"CREATE ROLE ga4_mcp_quota_runtime NOLOGIN;\n"
             f"CREATE ROLE fixture_runtime LOGIN PASSWORD '{password}' "
             "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;\n"
             "GRANT ga4_mcp_quota_runtime TO fixture_runtime;\n"
             f"CREATE DATABASE {DATABASE};")
        psql("GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO fixture_runtime;",
             DATABASE)
        psql(Path("deploy/postgres/ga4-read-quota.sql").read_text(), DATABASE)
        if hosted:
            psql("INSERT INTO ga4_mcp_quota.policy (max_global,max_per_principal) VALUES (100,30);",
                 DATABASE)
            psql(Path("deploy/postgres/ga4-scratchpad-shards.sql").read_text(), DATABASE)
            psql("INSERT INTO ga4_mcp_quota.scratchpad_policy "
                 "(shards,max_global,max_per_principal,ttl_seconds) VALUES (2,4,1,60);",
                 DATABASE)
        elif native:
            psql("CREATE ROLE ga4_mcp_oauth_runtime NOLOGIN; "
                 "GRANT ga4_mcp_oauth_runtime TO fixture_runtime;")
            psql(Path("deploy/postgres/ga4-native-oauth-custody.sql").read_text(), DATABASE)
            psql(Path("deploy/postgres/ga4-native-oauth-browser-custody.sql").read_text(), DATABASE)
            psql("INSERT INTO ga4_mcp_quota.policy (max_global,max_per_principal) VALUES (100,30); "
                 "INSERT INTO ga4_mcp_oauth.policy (max_grants) VALUES (16); "
                 "INSERT INTO ga4_mcp_oauth.native_state DEFAULT VALUES; "
                 "INSERT INTO ga4_mcp_oauth.browser_state DEFAULT VALUES;", DATABASE)
        else:
            psql("INSERT INTO ga4_mcp_quota.policy (max_global,max_per_principal) VALUES (3,2);",
                 DATABASE)
        cluster = psql("SELECT system_identifier FROM pg_control_system();")
        assert cluster.isdecimal()

        dsn = (f"host={gateway} port={pg_port} user=fixture_runtime password={password} "
               f"dbname={DATABASE} sslmode=verify-full sslrootcert=/fixture/ca.pem")
        context = ssl.create_default_context(cafile=str(ca))

        def request(ip, path, body=None, token=None, google=None, expect_shard=None):
            conn = http.client.HTTPSConnection(RESOURCE_HOST, 9420, timeout=10,
                                               context=context)
            # Override DNS only in the test client; TLS still checks the
            # resource hostname against the leaf and verifies the CA.
            conn._create_connection = lambda address, timeout, source_address: (
                socket.create_connection((ip, 9420), timeout, source_address)
            )
            headers = {"Accept": "application/json, text/event-stream",
                       "Connection": "close"}
            if token:
                headers["Authorization"] = "Bearer " + token
            if google is not None:
                headers["x-ga4-native-google-token" if native else
                        "x-ga4-google-authorization"] = google
            if body:
                headers.update({"Content-Type": "application/json",
                                "MCP-Protocol-Version": "2026-07-28",
                                "MCP-Method": body["method"]})
                # Named MCP operations require the matching routing header.
                if body["method"] == "tools/call":
                    headers["MCP-Name"] = body["params"]["name"]
            try:
                conn.request("POST" if body else "GET", path,
                             json.dumps(body).encode() if body else None, headers)
                response = conn.getresponse()
                raw = response.read()
                assert response.getheader("Mcp-Session-Id") is None
                if expect_shard is not None:
                    assert response.getheader("x-ga4-scratchpad-shard") == str(expect_shard)
                try:
                    payload = json.loads(raw)
                except (ValueError, UnicodeError):
                    payload = None
                return response.status, payload
            finally:
                conn.close()

        custody_keys = {name: secrets.token_bytes(32) for name in
                        ("refresh.key", "authorization.key", "browser.key")}

        def start(cluster_id=cluster, expect_failure=None, shard=None, image=IMAGE):
            variables = {
                "GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_SOURCE": "request_header",
                "GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER": "x-ga4-google-authorization",
                "GOOGLE_ANALYTICS_MCP_CAPABILITY_PROFILE": "read_only",
                "GA4_MCP_STATELESS_HTTP": "1", "GA4_MCP_BIND_ADDR": "0.0.0.0:9420",
                "GA4_MCP_ALLOW_NON_LOOPBACK": "1",
                "GA4_MCP_ALLOWED_HOSTS": RESOURCE_HOST,
                "GA4_MCP_ALLOWED_CIDRS": gateway + "/32",
                "GA4_MCP_TLS_CERT_PATH": "/fixture/server.pem",
                "GA4_MCP_TLS_KEY_PATH": "/fixture/server-key.pem",
                "GA4_MCP_AUTH_ENABLED": "1", "GA4_MCP_AUTH_MODE": "jwks",
                "GA4_MCP_AUTH_STRICT_OAUTH": "1", "GA4_MCP_AUTH_ISSUER": issuer,
                "GA4_MCP_AUTH_JWKS_URL": issuer + "/jwks",
                "GA4_MCP_AUTH_AUDIENCE": RESOURCE, "GA4_MCP_AUTH_RESOURCE_URL": RESOURCE,
                "GA4_MCP_AUTH_REQUIRED_SCOPES": "ga4:read",
                "GA4_MCP_QUOTA_DSN": dsn, "GA4_MCP_QUOTA_CLUSTER_ID": cluster_id,
                "GA4_MCP_QUOTA_DATABASE": DATABASE,
                "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
            }
            args = ["docker", "run", "-d", "--network", network,
                    "--add-host", f"{ISSUER_HOST}:{gateway}", "--read-only",
                    "--cap-drop=ALL", "--security-opt=no-new-privileges",
                    "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m"]
            if native:
                for name in list(variables):
                    if name.startswith(("GA4_MCP_AUTH_", "GA4_MCP_QUOTA_")):
                        del variables[name]
                variables.update({
                    "GOOGLE_ANALYTICS_MCP_UPSTREAM_TOKEN_HEADER": "x-ga4-native-google-token",
                    "GOOGLE_ANALYTICS_MCP_QUOTA_PROJECT": "operator-fixture",
                    "GA4_MCP_NATIVE_OAUTH_CANDIDATE_CONFIG": "/run/ga4-native-oauth/config.json",
                })
                custody = root / ("native-custody-" + secrets.token_hex(6))
                custody.mkdir(mode=0o700)
                client = {"web": {"client_id": provider_client, "client_secret": "fixture-only",
                                  "auth_uri": google_issuer + "/o/oauth2/v2/auth",
                                  "token_uri": "https://oauth2.googleapis.com/token",
                                  "redirect_uris": [native_issuer + "/oauth/provider/callback"]}}
                registration = {"issuer": native_issuer, "clients": [
                    {"client_id": "fixture-client",
                     "redirect_uris": ["http://127.0.0.1:5555/callback"]},
                    {"client_id": "fixture-noisy",
                     "redirect_uris": ["http://127.0.0.1:5556/callback"]},
                    {"client_id": "fixture-third",
                     "redirect_uris": ["http://127.0.0.1:5557/callback"]}],
                    "cluster_id": cluster_id, "database": DATABASE,
                    "environment": "fixture", "deployment": "native-oauth-custody"}
                files = {**custody_keys, "config.json": json.dumps(registration).encode(),
                         "google-client.json": json.dumps(client).encode(),
                         "database-dsn": dsn.encode()}
                for name, value in files.items():
                    file = custody / name
                    file.write_bytes(value)
                    file.chmod(0o600)
                run("sudo", "-n", "chown", "-R", "10001:10001", str(custody))
                args += ["-v", f"{custody}:/run/ga4-native-oauth:ro"]
                for host in google_hosts:
                    args += ["--add-host", f"{host}:{gateway}"]
            if shard is not None:
                assert hosted
                variables.update({
                    "GOOGLE_ANALYTICS_MCP_CAPABILITY_PROFILE": "scratchpad",
                    "GOOGLE_ANALYTICS_MCP_QUOTA_PROJECT": "operator-fixture",
                    "GOOGLE_ANALYTICS_MCP_SCRATCHPAD_MAX_SESSIONS": "2",
                    "GOOGLE_ANALYTICS_MCP_SCRATCHPAD_SESSION_TTL_SECS": "60",
                    "GA4_MCP_ENABLE_HOSTED_SCRATCHPAD": "1",
                    "GA4_MCP_HOSTED_MAX_SESSIONS_PER_PRINCIPAL": "1",
                    "GA4_MCP_SCRATCHPAD_SHARD": str(shard),
                })
                for host in ("openidconnect.googleapis.com", "analyticsadmin.googleapis.com",
                             "analyticsdata.googleapis.com"):
                    args += ["--add-host", f"{host}:{gateway}"]
            # Mount only necessary files, not the issuer or CA signing keys.
            for source, target in [(ca, "/fixture/ca.pem"), (cert, "/fixture/server.pem"),
                                   (key, "/fixture/server-key.pem"),
                                   (bundle, "/etc/ssl/certs/ca-certificates.crt")]:
                args += ["-v", f"{source}:{target}:ro"]
            for name in variables:
                args += ["-e", name]
            args += ["--entrypoint", "/usr/local/bin/ga4-mcp-http", image]
            cid = run(*args, env={**os.environ, **variables}).decode().strip()
            containers.append(cid)
            if expect_failure:
                assert run("docker", "wait", cid).decode().strip() == "1"
                logs = subprocess.run(["docker", "logs", cid], capture_output=True,
                                      check=True, timeout=10)
                assert expect_failure.encode() in logs.stderr
                return cid, None
            ip = json.loads(run("docker", "inspect", cid))[0]["NetworkSettings"]["Networks"][
                network]["IPAddress"]
            for _ in range(30):
                try:
                    status, payload = request(ip, "/health")
                    if status == 200:
                        assert payload == {"status": "ok"}
                        return cid, ip
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(1)
            logs = subprocess.run(["docker", "logs", cid], capture_output=True,
                                  check=False, timeout=10)
            # Output only service diagnostics, never the generated credentials.
            print(logs.stderr.decode(errors="replace")[-3000:])
            raise AssertionError("packaged TLS/quota replica did not become ready")

        if native:
            # No production activation: the identical release image must
            # reject native configuration. Only the disposable candidate runs.
            denied, _ = start(expect_failure="native OAuth candidate is not included")
            remove_container(denied)
            candidate = "ga4-mcp:native-qualification"
            denied, _ = start(cluster_id="1", image=candidate,
                              expect_failure="native candidate durable startup denied")
            remove_container(denied)
            a, ip_a = start(image=candidate)
            b, ip_b = start(image=candidate)
            assert ip_a != ip_b
            # No host ports are published; only the trusted bridge gateway
            # can reach the candidate via the existing CIDR guard.
            for cid in (a, b):
                info = json.loads(run("docker", "inspect", cid))[0]
                assert not any((info["NetworkSettings"].get("Ports") or {}).values())
            qualify_edge(root, cert, key, ca, (ip_a, ip_b))
            assert psql("SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a "
                        "USING (pid) WHERE s.ssl AND a.usename='fixture_runtime';") == "4"
            verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
            challenge = b64(hashlib.sha256(verifier.encode()).digest())
            redirect = "http://127.0.0.1:5555/callback"

            def browser(ip, path, query=None, form=None, cookie=None, origin=None):
                conn = http.client.HTTPSConnection(RESOURCE_HOST, 9420, timeout=15, context=context)
                conn._create_connection = lambda address, timeout, source_address: (
                    socket.create_connection((ip, 9420), timeout, source_address))
                headers = {"Connection": "close"}
                if cookie:
                    headers["Cookie"] = cookie
                if origin:
                    headers["Origin"] = origin
                if form is not None:
                    headers["Content-Type"] = "application/x-www-form-urlencoded"
                try:
                    conn.request("POST" if form is not None else "GET",
                                 path + ("?" + urlencode(query) if query else ""),
                                 urlencode(form).encode() if form is not None else None,
                                 headers)
                    response = conn.getresponse()
                    return response.status, response.getheaders(), response.read()
                finally:
                    conn.close()

            def header(headers, name):
                return next(value for key, value in headers if key.lower() == name.lower())

            def fields(url):
                return {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}

            status, _, data = browser(ip_a, "/.well-known/oauth-authorization-server")
            assert status == 200 and json.loads(data)["issuer"] == native_issuer
            status, _, data = browser(ip_b, "/.well-known/oauth-protected-resource/mcp")
            assert status == 200 and json.loads(data)["resource"] == RESOURCE
            def begin(ip, client_id, callback_uri, state):
                return browser(ip, "/oauth/authorize", query={
                    "response_type": "code", "client_id": client_id,
                    "redirect_uri": callback_uri, "resource": RESOURCE, "state": state,
                    "scope": "ga4:read", "code_challenge": challenge,
                    "code_challenge_method": "S256"})

            def capacity_denied(reply):
                status, headers, data = reply
                assert status == 503
                assert json.loads(data)["error"] == "temporarily_unavailable"
                assert not any(k.lower() in ("location", "set-cookie") for k, _ in headers)

            codes = {}
            reserved_b = None
            for mode in ("wrong-issuer", "wrong-audience", "wrong-nonce", "bad-signature",
                         "wrong-scope", "a", "b"):
                if mode == "b":
                    assert reserved_b is not None
                    status, headers, _ = reserved_b
                else:
                    status, headers, _ = begin(ip_a, "fixture-client", redirect, mode)
                assert 300 <= status < 400
                if mode == "a":
                    # Keep this legitimate transaction across both capacity caps.
                    noisy_redirect = "http://127.0.0.1:5556/callback"
                    third_redirect = "http://127.0.0.1:5557/callback"
                    replicas = (ip_a, ip_b)
                    admission_started = time.monotonic()
                    for i in range(32):
                        assert 300 <= begin(replicas[i % 2], "fixture-noisy",
                                            noisy_redirect, f"noisy-{i}")[0] < 400
                    capacity_denied(begin(ip_b, "fixture-noisy", noisy_redirect, "overflow"))
                    # Another legitimate transaction must still be admitted.
                    reserved_b = begin(ip_b, "fixture-client", redirect, "b")
                    assert 300 <= reserved_b[0] < 400
                    # 32 noisy + two legitimate occupy at least 34 of 64 slots.
                    # Earlier negative cases may have unexpired state too.
                    third_count = 0
                    for i in range(31):
                        reply = begin(replicas[i % 2], "fixture-third",
                                      third_redirect, f"third-{i}")
                        if reply[0] == 503:
                            capacity_denied(reply)
                            break
                        assert 300 <= reply[0] < 400
                        third_count += 1
                    else:
                        raise AssertionError("global admission cap did not deny")
                    assert 1 <= third_count <= 30
                    capacity_denied(begin(ip_a, "fixture-client", redirect, "global-overflow"))
                    assert time.monotonic() - admission_started < 180
                    # Both legitimate transactions must complete callback,
                    # consent and redemption through independent replicas.
                location = header(headers, "Location")
                assert urlsplit(location).hostname == "accounts.google.com"
                params = fields(location)
                cookie = header(headers, "Set-Cookie").split(";", 1)[0]
                callback = {"state": params["state"], "iss": google_issuer,
                            "code": ":".join((mode, params["nonce"], params["code_challenge"]))}
                status, headers, page = browser(ip_b, "/oauth/provider/callback",
                                                query=callback, cookie=cookie)
                if mode not in ("a", "b", "wrong-scope"):
                    assert not 200 <= status < 400, mode
                    continue
                if mode == "wrong-scope" and status != 200:
                    assert not 200 <= status < 400
                    continue
                assert status == 200
                consent = next(value.split(";", 1)[0] for key, value in headers
                               if key.lower() == "set-cookie" and value.startswith("__Host-mcp-consent-"))
                handle = page.decode().split('name="handle" value="', 1)[1].split('"', 1)[0]
                decision = {"handle": handle, "decision": "approve"}
                status, headers, _ = browser(ip_a, "/oauth/consent", form=decision,
                                              cookie=consent, origin=native_issuer)
                if mode == "wrong-scope":
                    assert not 200 <= status < 400
                    continue
                assert 300 <= status < 400
                result = fields(header(headers, "Location"))
                assert result["state"] == mode
                codes[mode] = result["code"]
                assert not 200 <= browser(ip_b, "/oauth/consent", form=decision,
                                           cookie=consent, origin=native_issuer)[0] < 400
                assert not 200 <= browser(ip_a, "/oauth/provider/callback", query=callback,
                                           cookie=cookie)[0] < 400

            # Replace the authorizing process before code redemption.
            remove_container(a)
            c, ip_c = start(image=candidate)
            grants = {}
            for mode, ip in (("a", ip_c), ("b", ip_b)):
                status, headers, data = browser(ip, "/oauth/token", form={
                    "grant_type": "authorization_code", "client_id": "fixture-client",
                    "redirect_uri": redirect, "resource": RESOURCE, "code": codes[mode],
                    "code_verifier": verifier})
                assert status == 200 and header(headers, "Cache-Control") == "no-store"
                grants[mode] = json.loads(data)
                assert grants[mode]["scope"] == "ga4:read"
                if mode == "a":
                    # Code consumption releases capacity after replacement,
                    # while the other legitimate code remains valid.
                    assert 300 <= begin(ip_c, "fixture-client", redirect,
                                        "released-slot")[0] < 400
            meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {"name": "packaged-native", "version": "1"},
                    "io.modelcontextprotocol/clientCapabilities": {}}
            report = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "_meta": meta, "name": "run_report", "arguments": {
                    "property_id": "42", "date_ranges": [
                        {"start_date": "2026-01-01", "end_date": "2026-01-01"}],
                    "dimensions": ["country"], "metrics": ["activeUsers"], "limit": 1}}}

            def verify_report(ip, token, marker):
                status, payload = request(ip, "/mcp", report, token)
                assert status == 200, f"native report HTTP {status}"
                value = payload["result"]["structuredContent"]
                assert value["ok"] and marker in json.dumps(value)
                assert ("only-b" if marker == "only-a" else "only-a") not in json.dumps(value)

            token_a, token_b = (grants[mode]["access_token"] for mode in ("a", "b"))
            verify_report(ip_c, token_a, "only-a")
            # The provider invalidates each rotated upstream refresh token.
            # The second process must recover the new token from shared custody.
            verify_report(ip_b, token_a, "only-a")
            verify_report(ip_b, token_b, "only-b")
            assert request(ip_c, "/mcp", report, token_a, "fixture-google-b")[0] == 401
            assert request(ip_b, "/mcp", report, "fixture-google-b")[0] == 401
            status, _, data = browser(ip_b, "/oauth/token", form={
                "grant_type": "refresh_token", "client_id": "fixture-client",
                "resource": RESOURCE, "refresh_token": grants["a"]["refresh_token"]})
            assert status == 200
            rotated = json.loads(data)["access_token"]
            assert rotated != token_a
            verify_report(ip_c, rotated, "only-a")
            status, _, _ = browser(ip_b, "/oauth/revoke", form={
                "client_id": "fixture-client", "token": rotated})
            assert 200 <= status < 300
            assert request(ip_c, "/mcp", report, rotated)[0] == 401
            assert request(ip_b, "/mcp", report, token_a)[0] == 401
            verify_report(ip_c, token_b, "only-b")
            # Operator changes policy only in the disposable fixture.
            psql("DELETE FROM ga4_mcp_quota.principal_usage; "
                 "UPDATE ga4_mcp_quota.policy SET window_index = -1, used = 0, "
                 "max_global = 1, max_per_principal = 1;", DATABASE)
            elapsed = int(psql("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint % 60;"))
            if elapsed > 30:
                time.sleep(61 - elapsed)
            verify_report(ip_b, token_b, "only-b")
            assert request(ip_c, "/mcp", report, token_b)[0] == 429
            pg_ctl("-w", "-m", "fast", "stop")
            pg_started = False
            assert request(ip_b, "/health")[0] == 503
            assert request(ip_c, "/mcp", report, token_b)[0] in (401, 503)
            print("Qualified packaged native OAuth: release denial, TLS custody, signed browser "
                  "PKCE and consent, independent replicas, restart, provider and MCP rotation, "
                  "revocation, identity isolation, shared quota and outage; "
                  "registered-client/global admission, preserved legitimate "
                  "transactions and capacity release after code redemption")
            return

        if hosted:
            # First prove the unmodified release image still refuses activation.
            denied, _ = start(shard=0, expect_failure="hosted scratchpad activation is blocked")
            remove_container(denied)
            candidate = "ga4-mcp:hosted-qualification"
            a, ip_a = start(shard=0, image=candidate)
            b, ip_b = start(shard=1, image=candidate)
            duplicate, _ = start(shard=0, image=candidate,
                                 expect_failure="scratchpad shard policy or exclusive ownership denied")
            remove_container(duplicate)
            assert ip_a != ip_b
            # Determine routes from the documented verified identity hash, not
            # a caller-provided shard or upstream access-token value.
            def target(subject):
                data = json.dumps(["ga4-read-quota-v1", issuer, subject],
                                  separators=(",", ":")).encode()
                return int.from_bytes(hashlib.sha256(data).digest()[:4], "big") % 2

            subjects = [f"fixture-principal-{i}" for i in range(100)]
            subject_a = next(x for x in subjects if target(x) == 0)
            subject_b = next(x for x in subjects if target(x) == 1)
            token_a, token_b = signed(subject_a), signed(subject_b)
            meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {"name": "hosted-fixture", "version": "1"},
                    "io.modelcontextprotocol/clientCapabilities": {}}

            def call_body(name, args):
                return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"_meta": meta, "name": name, "arguments": args}}

            def tool(ip, token, google, name, args):
                status, payload = request(ip, "/mcp", call_body(name, args), token, google)
                assert status == 200, f"{name}: HTTP {status}"
                assert "error" not in payload, name
                value = payload["result"]["structuredContent"]
                assert isinstance(value["ok"], bool), name
                return value

            google_a, google_b = "fixture-google-a", "fixture-google-b"
            listing = call_body("scratchpad_list_sessions", {})
            assert request(ip_b, "/mcp", listing, token_a, google_a, expect_shard=0)[0] == 409
            assert request(ip_a, "/mcp", listing, token_b, google_b, expect_shard=1)[0] == 409
            assert request(ip_a, "/mcp", listing, token_a)[0] in (401, 403)
            assert request(ip_a, "/mcp", listing, None, google_a)[0] in (401, 403)
            session = {"session_id": "same"}
            with ThreadPoolExecutor(max_workers=2) as pool:
                opened = [pool.submit(tool, ip, token, google, "scratchpad_open_session", session)
                          for ip, token, google in [(ip_a, token_a, google_a),
                                                    (ip_b, token_b, google_b)]]
                assert all(f.result()["ok"] for f in opened)
            report = {"session_id": "same", "table_name": "private_data", "property_id": "42",
                      "date_ranges": [{"start_date": "2026-01-01", "end_date": "2026-01-01"}],
                      "dimensions": ["country"], "metrics": ["activeUsers"], "limit": 1}
            query = {"session_id": "same", "sql": "SELECT country FROM private_data"}
            for ip, token, google, marker, other in [
                    (ip_a, token_a, google_a, "only-a", "only-b"),
                    (ip_b, token_b, google_b, "only-b", "only-a")]:
                assert tool(ip, token, google, "scratchpad_ingest_report", report)["ok"]
                result = tool(ip, token, google, "scratchpad_query", query)
                assert result["ok"] and marker in json.dumps(result["data"])
                assert other not in json.dumps(result["data"])
            for rotated in ("fixture-google-a-rotated", google_b):
                value = tool(ip_a, token_a, rotated, "scratchpad_list_sessions", {})
                assert value["ok"] and value["data"]["returned"] == 0
                assert not tool(ip_a, token_a, rotated, "scratchpad_open_session",
                                {"session_id": "extra"})["ok"]
            assert not tool(ip_a, token_a, google_a, "scratchpad_set_runtime_limits",
                            {"max_sessions": 99})["ok"]
            assert not tool(ip_a, token_a, google_a, "scratchpad_ingest_report",
                            {**report, "property_id": "99"})["ok"]
            remove_container(a)
            c, ip_c = start(shard=0, image=candidate)
            value = tool(ip_c, token_a, google_a, "scratchpad_list_sessions", {})
            assert value["ok"] and value["data"]["returned"] == 0
            assert tool(ip_b, token_b, google_b, "scratchpad_query", query)["ok"]
            assert tool(ip_c, token_a, google_a, "scratchpad_open_session", session)["ok"]
            # Idle expiry is exercised without touching the session during the
            # full TTL plus one sweep interval.
            time.sleep(91)
            value = tool(ip_c, token_a, google_a, "scratchpad_list_sessions", {})
            assert value["ok"] and value["data"]["returned"] == 0
            pg_ctl("-w", "-m", "fast", "stop")
            pg_started = False
            assert request(ip_b, "/health")[0] == 503
            assert request(ip_c, "/mcp", listing, token_a, google_a)[0] == 503
            print("Qualified packaged hosted candidate: containment, exclusive shards, "
                  "routing, isolated data, rotation, limits, replacement, expiry and outage")
            return

        rejected, _ = start(cluster_id="1", expect_failure="distributed quota target identity verification failed")
        remove_container(rejected)
        a, ip_a = start()
        b, ip_b = start()
        assert ip_a != ip_b
        assert request(ip_b, "/health/unknown")[0] == 404
        assert psql("SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a "
                    "USING (pid) WHERE s.ssl AND a.usename='fixture_runtime';") == "2"

        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "packaged-fixture", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {}}
        listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                   "params": {"_meta": meta}}
        report = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "_meta": meta, "name": "run_report", "arguments": {
                "property_id": "42", "date_ranges": [
                    {"start_date": "2026-01-01", "end_date": "2026-01-01"}],
                "dimensions": ["country"], "metrics": ["activeUsers"], "limit": 1}}}
        token_a, token_b = signed("principal-a"), signed("principal-b")
        assert request(ip_a, "/mcp", listing)[0] in (401, 403)
        assert request(ip_b, "/mcp", listing, signed("principal-b", "wrong:scope"))[0] in (401, 403)
        # Wait before starting if close to the next real database-clock window.
        elapsed = int(psql("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint % 60;"))
        if elapsed > 15:
            time.sleep(61 - elapsed)

        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(request, ip, "/mcp", listing, token_a)
                       for ip in (ip_a, ip_b, ip_a)]
            responses = [future.result() for future in futures]
        assert sorted(status for status, _ in responses) == [200, 200, 429]
        for status, payload in responses:
            if status == 200:
                names = {tool["name"] for tool in payload["result"]["tools"]}
                assert "run_report" in names
                assert not any("scratchpad" in name or name.startswith("create_") for name in names)
        # Second principal receives the remaining global slot, but its MCP
        # credential must never substitute for a missing Google credential.
        status, payload = request(ip_b, "/mcp", report, token_b)
        assert status == 200, f"missing Google credential: HTTP {status}"
        assert payload["result"]["structuredContent"]["ok"] is False
        assert request(ip_a, "/mcp", listing, token_b)[0] == 429

        remove_container(a)
        c, ip_c = start()
        assert request(ip_c, "/mcp", listing, token_a)[0] == 429
        pg_ctl("-w", "-m", "fast", "stop")
        pg_started = False
        assert request(ip_b, "/health")[0] == 503
        assert request(ip_c, "/mcp", listing, signed("principal-c"))[0] == 503
        print("Qualified packaged strict JWT/TLS, verified PostgreSQL TLS, "
              "shared quotas, replacement, missing upstream credential and outage denial")
    finally:
        for cid in containers:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True, timeout=30)
        if issuer_server:
            issuer_server.shutdown()
            issuer_server.server_close()
            issuer_thread.join(timeout=5)
        if pg_started:
            pg_ctl("-w", "-m", "fast", "stop")
        subprocess.run(["docker", "network", "rm", network], capture_output=True, timeout=30)
        # PostgreSQL owns its temporary data files; clean only this fixture path.
        run("sudo", "-n", "rm", "-rf", "--", str(pgdir))


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--hosted"], ["--native"]):
        sys.exit("Usage: qualify_packaged_quota.py [--hosted|--native] (candidate modes require port 443)")
    with tempfile.TemporaryDirectory(prefix="ga4-packaged-fixture-") as directory:
        main(directory, hosted=sys.argv[1:] == ["--hosted"], native=sys.argv[1:] == ["--native"])
