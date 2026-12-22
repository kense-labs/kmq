"""Live KBoot and HTTPS-only TLS 1.3 transport checks for the compiled broker."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


BIN = Path(os.environ.get("KMQ_BIN", "build/kmq")).resolve()
HOST = "127.0.0.1"


def issue_credentials(directory):
    # OpenSSL supplies independent disposable credentials and the client.
    # Server handshakes and client authentication run in the K binary.
    directory.mkdir(parents=True)

    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, cwd=directory,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)

    def key(name):
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key")

    (directory / "ca.conf").write_text("""
[req]
distinguished_name=subject
x509_extensions=extensions
prompt=no
[subject]
CN=KMQ Test CA
[extensions]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
""")
    for authority in ("ca", "other"):
        key(authority)
        openssl("req", "-new", "-x509", "-sha256", "-days", "1", "-config", "ca.conf",
                "-key", f"{authority}.key", "-out", f"{authority}.crt")
    for serial, (name, authority) in enumerate((("server", "ca"), ("client", "ca"),
                                               ("untrusted", "other")), 1):
        key(name)
        openssl("req", "-new", "-sha256", "-key", f"{name}.key", "-subj", f"/CN={name}",
                "-out", f"{name}.csr")
        usage = ("serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost"
                 if name == "server" else "clientAuth")
        (directory / "leaf.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={usage}\n"
        )
        openssl("x509", "-req", "-sha256", "-days", "1", "-set_serial", str(serial),
                "-CA", f"{authority}.crt", "-CAkey", f"{authority}.key", "-extfile", "leaf.ext",
                "-in", f"{name}.csr", "-out", f"{name}.crt")


def run(data):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    tls = data / "tls"
    issue_credentials(tls)
    base = [BIN, "server", "--data-dir", data, "--host", HOST,
            "--tcp-port", "0", "--ws-port", "0", "--with-default-root-credentials"]

    @contextlib.contextmanager
    def server(*args, reactor=None):
        env = os.environ.copy()
        if reactor:
            env["KMQ_REACTOR"] = reactor
        with (data / "transport.log").open("w+") as log:
            proc = subprocess.Popen([*base, *args], stderr=log, stdout=log, env=env)
            try:
                deadline = time.monotonic() + 10
                while True:
                    if proc.poll() is not None or time.monotonic() > deadline:
                        log.seek(0)
                        raise RuntimeError(log.read())
                    with socket.socket() as sock:
                        sock.settimeout(.5)
                        if sock.connect_ex((HOST, port)) == 0:
                            break
                    time.sleep(.05)
                yield
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                    raise
                with socket.socket() as sock:
                    sock.settimeout(.5)
                    assert sock.connect_ex((HOST, port)) != 0, "server left a listener"

    def https(name, path, body=None, token=None):
        command = ["openssl", "s_client", "-brief", "-ign_eof", "-tls1_3",
                   "-verify_return_error", "-verify_ip", HOST, "-CAfile", tls / "ca.crt",
                   "-connect", f"{HOST}:{port}"]
        if name:
            command.extend(["-cert", tls / f"{name}.crt", "-key", tls / f"{name}.key"])
        method = "POST" if body else "GET"
        request = f"{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n"
        if token:
            request += f"Authorization: Bearer {token}\r\n"
        payload = json.dumps(body) if body else ""
        if body:
            request += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        exchange = subprocess.run(command, input=(request + "\r\n" + payload).encode(),
                                  capture_output=True, timeout=8)
        assert b"TLSv1.3" in exchange.stderr and b"Verification: OK" in exchange.stderr, exchange.stderr
        if name != "client":
            assert not exchange.stdout, exchange.stdout
            return
        assert exchange.returncode == 0, exchange.stderr
        headers, result = exchange.stdout.split(b"\r\n\r\n", 1)
        return int(headers.split()[1]), result

    def exercise(conn):
        conn.request("GET", "/streams")
        resp = conn.getresponse()
        assert resp.status == 401, resp.read()
        resp.read()
        body = json.dumps({"username": "iggy", "password": "iggy"})
        conn.request("POST", "/users/login", body, {"Content-Type": "application/json"})
        resp = conn.getresponse()
        assert resp.status == 200, resp.read()
        token = json.loads(resp.read())["access_token"]["token"]
        conn.request("GET", "/streams", headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        assert resp.status == 200 and json.loads(resp.read()) == []

    denied = subprocess.run([*base, "--https-port", str(port), "--require-client-cert"],
                            capture_output=True, text=True, timeout=5)
    assert denied.returncode == 1 and "--require-client-cert requires HTTPS" in denied.stderr
    with server("--http-port", "0", "--https-port", str(port), "--require-client-cert"):
        assert https("client", "/streams")[0] == 401
        status, body = https("client", "/users/login", {"username": "iggy", "password": "iggy"})
        assert status == 200
        token = json.loads(body)["access_token"]["token"]
        assert https("client", "/streams", token=token) == (200, b"[]")
        for name in (None, "untrusted"):
            https(name, "/ping")
        assert https("client", "/ping") == (200, b"pong")
    print("PASS HTTPS-only TLS 1.3, trusted client, missing and untrusted client rejection, JWT checks")

    with server("--http-port", str(port), reactor="kboot"):
        with contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=5)) as conn:
            exercise(conn)
    print("PASS KMQ_REACTOR=kboot login, protected HTTP access and shutdown")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Python assertions must be enabled")
    for key in ("KMQ_JWT_SECRET", "KMQ_ENCRYPTION_KEY", "KMQ_REACTOR",
                "IGGY_ROOT_USERNAME", "IGGY_ROOT_PASSWORD"):
        os.environ.pop(key, None)
    with tempfile.TemporaryDirectory(prefix="kmq-transport-") as tmp:
        run(Path(tmp))
