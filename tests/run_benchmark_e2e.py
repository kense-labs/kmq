"""Exercise seeded VSR throughput against a local broker and verify stored totals."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile
import time

from loopback_ports import check_closed


ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("KMQ_BIN", ROOT / "build/kmq")).resolve()
BENCH = Path(os.environ.get("KMQ_BENCH", ROOT / "build/kmq-bench")).resolve()
HOST = "127.0.0.1"


def run(tmp):
    with socket.socket() as http_sock, socket.socket() as tcp_sock:
        http_sock.bind((HOST, 0))
        tcp_sock.bind((HOST, 0))
        http_port, tcp_port = http_sock.getsockname()[1], tcp_sock.getsockname()[1]

    def cli(*args):
        return subprocess.check_output([BIN, *args, "--tcp-port", str(tcp_port)],
                                       text=True, timeout=15)

    def exercise(mode, batch, size, iterations, topic, expected=0):
        request = [BENCH, HOST, str(tcp_port), mode, str(batch), str(size), str(iterations), "1", str(topic)]
        result = subprocess.run(request, timeout=45, text=True, capture_output=True)
        assert result.returncode == expected, (mode, result.stdout, result.stderr)
        if expected:
            assert "error:" in result.stderr and "BENCH_TCP_" not in result.stdout, result
            return
        assert f"BENCH_TCP_{mode.upper()} batch={batch} size={size} iters={iterations}" in result.stdout
        assert re.search(r"msg_s=[1-9]\d* ", result.stdout), result.stdout
        print(result.stdout.strip())

    def stats(token):
        with contextlib.closing(http.client.HTTPConnection(HOST, http_port, timeout=5)) as conn:
            conn.request("GET", "/stats", headers={"Authorization": f"Bearer {token}"})
            response = conn.getresponse()
            assert response.status == 200, response.status
            return json.loads(response.read())

    cmd = [BIN, "server", "--data-dir", tmp, "--host", HOST, "--http-port", str(http_port),
           "--tcp-port", str(tcp_port), "--ws-port", "0", "--with-default-root-credentials"]
    with (tmp / "broker.log").open("w+") as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError((tmp / "broker.log").read_text())
                with socket.socket() as sock:
                    sock.settimeout(1)
                    if sock.connect_ex((HOST, tcp_port)) == 0:
                        break
                time.sleep(0.025)
            assert "pong" in cli("ping")
            with contextlib.closing(http.client.HTTPConnection(HOST, http_port, timeout=5)) as conn:
                conn.request("POST", "/users/login", json.dumps({"username": "iggy", "password": "iggy"}),
                             {"Content-Type": "application/json"})
                response = conn.getresponse()
                assert response.status == 200
                token = json.loads(response.read())["access_token"]["token"]
            assert "created stream" in cli("stream", "create", "--name", "bench")
            assert "created topic" in cli("topic", "create", "--name", "events", "--stream", "bench")
            exercise("produce", 0, 1024, 10, 1, expected=1)
            exercise("poll", 100, 1024, 10, 1, expected=1)
            batch, size, iterations = 100, 1024, 100
            exercise("produce", batch, size, iterations, 1)
            exercise("poll", batch, size, iterations, 1)
            exercise("poll", batch, size - 1, iterations, 1, expected=1)
            # Producer warmup adds ten batches before measured iterations.
            expected = (iterations + 10) * batch
            actual = stats(token)
            assert actual["messages_count"] == expected, actual
            with contextlib.closing(sqlite3.connect(tmp / "meta.db")) as db:
                row = db.execute("SELECT messages_count, current_offset, size_bytes FROM kmq_partitions").fetchone()
                assert row == (expected, expected - 1, actual["messages_size_bytes"]), row
                assert row[2] == sum(p.stat().st_size for p in tmp.glob("streams/**/*.log"))
            rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(proc.pid)]))
            print(f"PASS {expected} VSR messages verified against SQLite WAL and log files, RSS {rss} KiB")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                raise
            check_closed([http_port, tcp_port])


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Python assertions must be enabled")
    for name in ("KMQ_PASSWORD", "KMQ_NEW_PASSWORD", "KMQ_JWT_SECRET", "KMQ_ENCRYPTION_KEY",
                 "KMQ_REACTOR", "IGGY_ROOT_USERNAME", "IGGY_ROOT_PASSWORD"):
        os.environ.pop(name, None)
    with tempfile.TemporaryDirectory(prefix="kmq-vsr-bench-") as tmp:
        run(Path(tmp))
