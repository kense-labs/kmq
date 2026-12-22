"""Exercise KMQ restart failures against real encrypted logs and SQLite WAL."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time


BIN = Path(os.environ.get("KMQ_BIN", "build/kmq")).resolve()
KEY = "recovery-e2e-test-key"
HOST = "127.0.0.1"


def run(data):
    with socket.socket() as sock, socket.socket() as http_sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        http_sock.bind((HOST, 0))
        http_port = http_sock.getsockname()[1]

    def request(token=None, path="/streams"):
        conn = http.client.HTTPConnection(HOST, http_port, timeout=5)
        try:
            if token:
                conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
            else:
                body = json.dumps({"username": "iggy", "password": "iggy"})
                conn.request("POST", "/users/login", body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            if token:
                response.read()
                return response.status
            assert response.status == 200, response.status
            return json.loads(response.read())["access_token"]["token"]
        finally:
            conn.close()

    def send_idempotent(token):
        body = json.dumps({
            "partitioning": {"kind": "partition_id", "value": "0"},
            "producer_id": 21, "epoch": 1, "base_sequence": 0,
            "messages": [{"id": 733, "payload": "cmVwbGF5"}],
        })
        with contextlib.closing(http.client.HTTPConnection(HOST, http_port, timeout=5)) as conn:
            conn.request("POST", "/streams/orders/topics/updates/messages", body,
                         {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, json.loads(response.read())

    def cli(*args):
        return subprocess.check_output(
            [BIN, *args, "--tcp-port", str(port)], text=True, timeout=5
        )

    def start(key=KEY, mode="always", extra=(), jwt=None):
        args = [BIN, "server", "--data-dir", data, "--host", HOST,
                "--tcp-port", str(port), "--http-port", str(http_port), "--ws-port", "0",
                "--with-default-root-credentials", "--fsync-mode", mode]
        if key is not None:
            args.extend(["--encryption-key", key])
        env = os.environ.copy()
        if jwt is not None:
            env["KMQ_JWT_SECRET"] = jwt
        return subprocess.Popen([*args, *extra], stderr=subprocess.PIPE, text=True, env=env)

    def stopped():
        for listener in (http_port, port):
            with socket.socket() as sock:
                sock.settimeout(1)
                assert sock.connect_ex((HOST, listener)) != 0, f"leaked listener {listener}"

    @contextlib.contextmanager
    def broker(**kwargs):
        proc = start(**kwargs)
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read())
                with socket.socket() as sock:
                    sock.settimeout(1)
                    if sock.connect_ex((HOST, port)) == 0:
                        break
                time.sleep(0.025)
            assert "pong" in cli("ping")
            yield
        finally:
            proc.kill()
            proc.communicate(timeout=5)
            stopped()

    def snapshot():
        files = {p.name: p.read_bytes() for p in partition.iterdir() if p.is_file()}
        with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
            assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
            rows = [db.execute(f"SELECT * FROM kmq_{name}").fetchall()
                    for name in ("segments", "partitions")]
        return files, rows

    def reject(reason, **kwargs):
        before = snapshot()
        proc = start(**kwargs)
        try:
            _, error = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=5)
            raise AssertionError(f"broker accepted {reason}, storage changed={snapshot() != before}")
        stopped()
        assert proc.returncode == 1 and reason in error, (proc.returncode, error)
        assert KEY not in error
        assert snapshot() == before, "failed recovery changed durable state"

    target = ["--stream", "orders", "--topic", "updates"]
    partition = data / "streams/1/topics/1/partitions/0"
    with broker():
        # Check exclusion independently of any port-binding conflicts.
        duplicate = subprocess.run([BIN, "server", "--data-dir", data, "--host", HOST,
                                    "--http-port", "0", "--ws-port", "0", "--tcp-port", "0",
                                    "--with-default-root-credentials", "--encryption-key", KEY],
                                   text=True, capture_output=True, timeout=3)
        assert duplicate.returncode == 1 and "data directory lock" in duplicate.stderr, duplicate
        token = request()
        assert request(token) == 200
        missing = subprocess.run([BIN, "user", "create", "--name", "unconfigured",
                                  "--tcp-port", str(port)], capture_output=True, text=True, timeout=5)
        assert missing.returncode != 0 and "new-password" in missing.stderr, missing
        assert "created stream" in cli("stream", "create", "--name", "orders")
        assert "created topic" in cli("topic", "create", "--stream", "orders", "--name", "updates")
        for i in range(2):
            if i == 1:
                # Force an actual marker rename failure after append+fsync.
                log = next(partition.glob("*.log"))
                saved = log.read_bytes()
                marker = log.with_suffix(".log.commit")
                original_marker = marker.read_bytes()
                marker.unlink()
                marker.mkdir()
                failed = subprocess.run(
                    [BIN, "message", "send", *target, "--payload", "rejected",
                     "--tcp-port", str(port)], capture_output=True, text=True, timeout=5
                )
                assert failed.returncode == 1 and "send failed code=4005" in failed.stderr, failed
                assert log.read_bytes() == saved, "failed append leaked into the log"
                marker.rmdir()
                marker.write_bytes(original_marker)
                with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
                    db.execute("""CREATE TRIGGER reject_checkpoint BEFORE UPDATE ON kmq_partitions
                                  BEGIN SELECT RAISE(ABORT,'checkpoint'); END""")
            result = cli("message", "send", *target, "--payload", f"event-{i}")
            assert f"sent offset={i}" in result, result
        reads = ("/stats", "/metrics", "/streams", "/streams/orders", "/streams/orders/topics",
                 "/streams/orders/topics/updates")
        for route in reads:
            status = request(token, route)
            assert status == 500, (route, status)
        with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
            db.execute("DROP TRIGGER reject_checkpoint")
            for route in reads:
                status = request(token, route)
                assert status == 200, (route, status)
            assert db.execute("SELECT messages_count FROM kmq_partitions").fetchone() == (2,)

    log = next(partition.glob("*.log"))
    index = log.with_suffix(".index")
    marker = log.with_suffix(".log.commit")
    intact = log.read_bytes()
    assert b"event-0" not in intact
    assert struct.unpack("<QQ", marker.read_bytes()) == (1, len(intact))

    recovery_error = "segment recovery failed"
    with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
        db.execute("""CREATE TRIGGER reject_topology BEFORE INSERT ON kmq_cluster_nodes
                      WHEN NEW.node_id=2 BEGIN SELECT RAISE(ABORT,'topology'); END""")
        nodes = db.execute("SELECT * FROM kmq_cluster_nodes").fetchall()
        reject("failed committing cluster topology", extra=("--peers", "2=localhost:1251"))
        assert db.execute("SELECT * FROM kmq_cluster_nodes").fetchall() == nodes
        db.execute("DROP TRIGGER reject_topology")
    reject(recovery_error, key=None)
    reject(recovery_error, key="incorrect-encryption-key")
    reject("encryption key", key="short")
    reject("encryption key", key="x" * 128)
    reject("fsync mode", mode="unknown")
    reject("JWT signing key", jwt="too-short")
    reject("JWT signing key", jwt="s" * 128)
    reject("invalid node", extra=("--node-id", "128"))
    reject("invalid node", extra=("--role", "unknown"))
    reject("invalid peer", extra=("--peers", "2=h:1,2=h:2"))
    reject("invalid peer", extra=("--auto-failover", "--peers", "2=h:1,3=h:2", "--quorum", "1"))
    reject("invalid data", extra=("--https-port", "65536"))

    for corruption in (intact[:-1], intact[:-1] + bytes([intact[-1] ^ 1]),
                       intact[:8] + b"\xff" * 8 + intact[16:]):
        log.write_bytes(corruption)
        reject(recovery_error)
    log.unlink()
    reject(recovery_error)
    log.write_bytes(intact)

    # Let SQLite abort the second half of a real reconciliation transaction.
    with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
        db.executescript("""
            UPDATE kmq_segments SET size_bytes=0, messages_count=0, end_offset=0;
            UPDATE kmq_partitions SET size_bytes=0, messages_count=0, current_offset=0, has_messages=0;
            CREATE TRIGGER abort_repair BEFORE UPDATE ON kmq_partitions
              BEGIN SELECT RAISE(ABORT, 'e2e abort'); END;
        """)
    # The derived index may legitimately be rebuilt before SQL is attempted.
    with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
        before = db.execute("SELECT * FROM kmq_segments").fetchall()
        proc = start()
        try:
            _, error = proc.communicate(timeout=3)
        finally:
            proc.kill()
            proc.wait(timeout=5)
        stopped()
        assert proc.returncode == 1 and recovery_error in error, error
        assert db.execute("SELECT * FROM kmq_segments").fetchall() == before
        assert log.read_bytes() == intact
        db.execute("DROP TRIGGER abort_repair")

    # A short, uncommitted suffix is recoverable. An index of the right
    # length with invalid entries must still be reconstructed.
    log.write_bytes(intact + b"KMQE1SEG")
    index.write_bytes(b"\xff" * 48)
    for _ in range(2):
        with broker():
            assert request(token) == 401, "ephemeral signing key persisted across a restart"
            assert log.read_bytes() == intact
            assert len(index.read_bytes()) == 48
            assert struct.unpack_from("<Q", index.read_bytes(), 24) == (1,)
            assert "event-1" in cli("message", "poll", *target, "--offset", "1", "--count", "1")
            with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
                row = db.execute("SELECT current_offset, messages_count, size_bytes FROM kmq_partitions").fetchone()
                assert row == (1, 2, len(intact)), row
    signing_key = os.urandom(32).hex()
    with broker(jwt=signing_key):
        persisted = request()
    with broker(jwt=signing_key):
        assert request(persisted) == 200, "configured signing key ignored"
    with broker(jwt=os.urandom(32).hex()):
        assert request(persisted) == 401, "previous signing key still accepted"
    with broker():
        token = request()
        with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
            db.execute("""CREATE TRIGGER reject_producer BEFORE INSERT ON kmq_producer_state
                          BEGIN SELECT RAISE(ABORT, 'producer'); END""")
            status, _ = send_idempotent(token)
            assert status == 500 and log.read_bytes() == intact, (status, len(log.read_bytes()))
            db.execute("DROP TRIGGER reject_producer")
        status, reply = send_idempotent(token)
        assert status == 201 and reply["base_offset"] == 2, (status, reply)
    appended = log.read_bytes()
    assert appended.startswith(intact) and len(appended) > len(intact)
    # A durable frame may precede producer-state COMMIT at a crash. Restore
    # the previous metadata checkpoint while preserving the new frame.
    with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
        with db:
            assert db.execute("DELETE FROM kmq_producer_state WHERE producer_id=21").rowcount == 1
            db.execute("UPDATE kmq_segments SET size_bytes=?, messages_count=2, end_offset=1", (len(intact),))
            db.execute("UPDATE kmq_partitions SET size_bytes=?, messages_count=2, current_offset=1", (len(intact),))
    with broker():
        status, reply = send_idempotent(request())
        assert status == 201 and reply["base_offset"] == 2, (status, reply)
        assert log.read_bytes() == appended, "replayed producer appended duplicate frame"
    # Exercise failed SQL writes using the running broker's actual WAL.
    # Each rejection must leave both the metadata graph and the files intact.
    with broker():
        token = request()
        route = "/streams/orders/topics/updates"
        def change(method, path, args=None):
            with contextlib.closing(http.client.HTTPConnection(HOST, http_port, timeout=5)) as conn:
                conn.request(method, path, json.dumps(args) if args else None,
                             {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
                response = conn.getresponse()
                response.read()
                return response.status

        def topology(db):
            tables = ("meta_state", "streams", "topics", "partitions", "segments",
                      "producer_state", "consumer_offsets", "meta_changes")
            return [db.execute(f"SELECT * FROM kmq_{name} ORDER BY rowid").fetchall() for name in tables]

        with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
            before = topology(db)
            for clause, method, path, args in (
                ("INSERT ON kmq_partitions", "POST", route + "/partitions", {"partitions_count": 2}),
                ("INSERT ON kmq_segments", "POST", route + "/partitions", {"partitions_count": 2}),
                ("UPDATE OF partitions_count ON kmq_topics", "POST", route + "/partitions", {"partitions_count": 2}),
                ("DELETE ON kmq_segments", "DELETE", route, None),
                ("DELETE ON kmq_topics", "DELETE", "/streams/orders", None),
            ):
                db.execute(f"CREATE TRIGGER reject_change BEFORE {clause} BEGIN SELECT RAISE(ABORT,'change'); END")
                try:
                    status = change(method, path, args)
                    assert status == 500, (clause, status)
                    assert topology(db) == before and log.read_bytes() == appended, clause
                finally:
                    db.execute("DROP TRIGGER reject_change")
            assert change("POST", route + "/partitions", {"partitions_count": 1}) == 201
            db.execute("""CREATE TRIGGER ignore_partition BEFORE DELETE ON kmq_partitions
                          BEGIN SELECT RAISE(IGNORE); END""")
            before = topology(db)
            delete_tail = route + "/partitions?partitions_count=1"
            assert change("DELETE", delete_tail) == 500
            assert topology(db) == before
            db.execute("DROP TRIGGER ignore_partition")
            assert change("DELETE", delete_tail) == 204
            assert change("POST", route + "/partitions", {"partitions_count": 1}) == 201
            assert db.execute("SELECT messages_count FROM kmq_partitions ORDER BY partition_id").fetchall() == [(3,), (0,)]
            assert change("DELETE", delete_tail) == 204
            archive = "/streams/orders/topics/archive"
            assert change("POST", "/streams/orders/topics",
                          {"name": "archive", "partitions_count": 1, "segment_size": 512}) == 201
            for i in range(2):
                sent = cli("message", "send", "--stream", "orders", "--topic", "archive",
                           "--payload", f"archive-{i}")
                assert f"sent offset={i}" in sent, sent
            assert request(token, archive) == 200
            folder = data / "streams/1/topics/2/partitions/0"
            sealed, active = sorted(folder.glob("*.log"))
            retire = archive + "/partitions/0/segments?segments_count=1"
            before = topology(db)
            db.execute("""CREATE TRIGGER reject_retention BEFORE UPDATE OF segments_count ON kmq_partitions
                          BEGIN SELECT RAISE(ABORT,'retention'); END""")
            assert change("DELETE", retire) == 500
            assert topology(db) == before and sealed.exists() and active.exists()
            db.execute("DROP TRIGGER reject_retention")
            # Force the window between actual file removal and acknowledgment
            # of the tombstone. Reopening the WAL must retry idempotently.
            db.execute("""CREATE TRIGGER reject_cleanup BEFORE DELETE ON kmq_pending_deletions
                          BEGIN SELECT RAISE(ABORT,'cleanup'); END""")
            assert change("DELETE", retire) == 204
            assert not sealed.exists() and active.exists()
            assert db.execute("SELECT start_offset FROM kmq_pending_deletions").fetchall() == [(0,)]
            assert change("POST", archive + "/partitions", {"partitions_count": 1}) == 500
    reject("pending file cleanup failed")
    with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
        db.execute("DROP TRIGGER reject_cleanup")
    with broker():
        with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
            assert db.execute("SELECT COUNT(*) FROM kmq_pending_deletions").fetchone() == (0,)
        assert "archive-1" in cli("message", "poll", "--stream", "orders", "--topic", "archive",
                                  "--offset", "1", "--count", "1")
        assert log.read_bytes() == appended
    with broker():
        with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
            state = "SELECT next_client_id, op, commit_op FROM kmq_meta_state"
            for cause in ("INSERT ON kmq_clients", "UPDATE OF next_client_id ON kmq_meta_state"):
                before = db.execute(state).fetchone()
                db.execute(f"CREATE TRIGGER reject_session BEFORE {cause} BEGIN SELECT RAISE(ABORT, 'register'); END")
                result = subprocess.run([BIN, "stream", "list", "--tcp-port", str(port)],
                                        text=True, capture_output=True, timeout=5)
                db.execute("DROP TRIGGER reject_session")
                assert result.returncode == 1, (cause, result.returncode)
                assert db.execute(state).fetchone() == before
                assert db.execute("SELECT COUNT(*) FROM kmq_clients").fetchone() == (0,)
            db.execute("""CREATE TRIGGER reject_disconnect BEFORE DELETE ON kmq_clients
                          BEGIN SELECT RAISE(ABORT, 'disconnect'); END""")
            assert cli("stream", "list").strip() == "streams_count=1"
            assert request(request(), "/streams/orders") == 200
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                row = db.execute("SELECT authenticated, evicted FROM kmq_clients").fetchall()
                if row == [(0, 1)]:
                    break
                time.sleep(0.025)
            assert row == [(0, 1)], row
    reject("session cleanup failed")
    with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
        db.execute("DROP TRIGGER reject_disconnect")
    with broker():
        with contextlib.closing(sqlite3.connect(data / "meta.db")) as db:
            assert db.execute("SELECT COUNT(*) FROM kmq_clients").fetchone() == (0,)
    print("PASS session registration rollback and interrupted disconnect cleanup")
    print("PASS sealed-segment rollback, crash between unlink and acknowledgment, retry with active log preserved")
    print("PASS topology creation, rollback, unchanged-row detection and partition reuse")
    print("PASS producer write fault and replay between fsync and SQLite commit")
    print("PASS failed SQLite checkpoints reject stale metadata reads and retry on recovery")
    print("PASS startup guards, ephemeral and configured JWT keys, key rotation")
    print("PASS encrypted restart, key rejection, corruption, rollback, index repair and idempotent replay")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Python assertions must be enabled")
    for name in ("KMQ_PASSWORD", "KMQ_NEW_PASSWORD", "KMQ_JWT_SECRET", "KMQ_ENCRYPTION_KEY",
                 "KMQ_REACTOR", "IGGY_ROOT_USERNAME", "IGGY_ROOT_PASSWORD"):
        os.environ.pop(name, None)
    with tempfile.TemporaryDirectory(prefix="kmq-recovery-") as directory:
        run(Path(directory))
