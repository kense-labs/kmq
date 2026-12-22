#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE KMQ_PASSWORD KMQ_NEW_PASSWORD KMQ_JWT_SECRET KMQ_ENCRYPTION_KEY
unset IGGY_ROOT_USERNAME IGGY_ROOT_PASSWORD KMQ_REACTOR

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KMQ_BIN="${KMQ_BIN:-$ROOT/build/kmq}"

if [ ! -x "$KMQ_BIN" ]; then
    echo "FAIL: $KMQ_BIN not found; run 'make build' first" >&2
    exit 1
fi

echo "=== KMQ Full-Platform E2E Surface Coverage Suite (Target 100% across ALL HTTP/VSR/WS/TLS/CLI/Storage/Cluster Surfaces) ==="


TMPDIR_COV="$(mktemp -d "/tmp/kmq-full-cov-XXXXXX")"
SERVER_PID=""
cleanup() {
    if [ -n "${SERVER_PID:-}" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR_COV"
    python3 "$ROOT/tests/loopback_ports.py" closed "$HTTP_PORT" "$HTTPS_PORT" "$TCP_PORT" "$WS_PORT"
}
read -r HTTP_PORT HTTPS_PORT TCP_PORT WS_PORT < <(python3 "$ROOT/tests/loopback_ports.py" allocate 4)
trap cleanup EXIT

"$KMQ_BIN" server --data-dir "$TMPDIR_COV/data" --host 127.0.0.1 \
    --http-port "$HTTP_PORT" --https-port "$HTTPS_PORT" --tcp-port "$TCP_PORT" --ws-port "$WS_PORT" \
    --enable-tls --with-default-root-credentials >"$TMPDIR_COV/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 60); do
    if [ -f "$TMPDIR_COV/data/tls/ca.crt" ] && curl -sf "http://127.0.0.1:${HTTP_PORT}/ping" | grep -F >/dev/null "pong"; then
        break
    fi
    sleep 0.1
done

python3 - "$ROOT" "$KMQ_BIN" "$HTTP_PORT" "$HTTPS_PORT" "$TCP_PORT" "$WS_PORT" "$TMPDIR_COV/data" <<'PYEOF'
import base64, concurrent.futures, contextlib, hashlib, http.client, json, os, re, socket, sqlite3, struct, subprocess, sys, time

root, kmq_bin = sys.argv[1], sys.argv[2]
http_port, https_port, tcp_port, ws_port = map(int, sys.argv[3:7])
data_dir = sys.argv[7]
ca_crt = os.path.join(data_dir, "tls", "ca.crt")

# Extract ground-truth active CMD_* codes from src/domain/wire_ctx.k
wire_src = open(os.path.join(root, "src/domain/wire_ctx.k")).read()
all_vsr_cmds = {
    name: int(val)
    for name, val in re.findall(r"let (CMD_[A-Z0-9_]+): u32\s*=\s*(\d+);", wire_src)
}
assert len(all_vsr_cmds) == 61, f"expected 61 active CMD_* in wire_ctx.k, found {len(all_vsr_cmds)}"

# Ground-truth HTTP REST surface (all 52 route handlers in src/interfaces/http_router.k)
ALL_HTTP_ROUTES = [
    "OPTIONS /*", "GET /", "GET /ping", "GET /metrics", "GET /stats",
    "GET /cluster/metadata", "GET /cluster/identity", "GET /cluster/members",
    "POST /cluster/promote", "GET /cluster/operations", "GET /options",
    "GET /metadata/changes", "POST /snapshot",
    "POST /users/login", "POST /users/refresh-token", "DELETE /users/logout",
    "POST /personal-access-tokens/login", "GET /personal-access-tokens",
    "POST /personal-access-tokens", "DELETE /personal-access-tokens/{name}",
    "GET /clients", "GET /clients/{id}",
    "GET /users", "POST /users", "GET /users/{id}", "PUT /users/{id}",
    "DELETE /users/{id}", "PUT /users/{id}/permissions", "PUT /users/{id}/password",
    "GET /streams", "POST /streams", "GET /streams/{s}", "PUT /streams/{s}", "DELETE /streams/{s}",
    "GET /streams/{s}/topics", "POST /streams/{s}/topics", "GET /streams/{s}/topics/{t}",
    "PUT /streams/{s}/topics/{t}", "DELETE /streams/{s}/topics/{t}",
    "GET /streams/{s}/topics/{t}/partitions", "POST /streams/{s}/topics/{t}/partitions",
    "DELETE /streams/{s}/topics/{t}/partitions", "DELETE /streams/{s}/topics/{t}/partitions/{p}/segments",
    "POST /streams/{s}/topics/{t}/messages", "GET /streams/{s}/topics/{t}/messages",
    "GET /streams/{s}/topics/{t}/consumer-offsets", "PUT /streams/{s}/topics/{t}/consumer-offsets",
    "DELETE /streams/{s}/topics/{t}/consumer-offsets/{id}",
    "GET /streams/{s}/topics/{t}/consumer-groups", "POST /streams/{s}/topics/{t}/consumer-groups",
    "GET /streams/{s}/topics/{t}/consumer-groups/{g}", "DELETE /streams/{s}/topics/{t}/consumer-groups/{g}",
]

# Ground-truth executable CLI commands (all 21 in src/interfaces/cli.k)
ALL_CLI_CMDS = [
    "version", "doctor", "server", "ping", "stats",
    "stream create", "stream list", "stream delete",
    "topic create", "topic list",
    "message send", "message poll",
    "user list", "user create", "user delete",
    "cg list", "cg create", "cg delete",
    "cluster identity", "cluster members", "cluster promote",
]

# Ground-truth streaming/storage/security/transport/cluster scenarios
ALL_ENGINE_ITEMS = [
    "transport:http_1_1_keepalive",
    "transport:pure_k_tls_1_3_https",
    "transport:tcp_256b_vsr",
    "transport:ws_rfc6455_vsr_and_ping_pong",
    "partitioning:balanced",
    "partitioning:partition_id",
    "partitioning:messages_key_xxhash32",
    "polling:offset",
    "polling:timestamp",
    "polling:first",
    "polling:last",
    "polling:next",
    "polling:first_from",
    "polling:last_before",
    "producer:idempotent_dedup",
    "producer:zombie_epoch_fencing",
    "storage:segment_roll_and_sealed_delete",
    "storage:torn_tail_crash_recovery",
    "wire:all_12_retired_codes_rejected",
    "wire:eviction_header_on_bad_login",
    "security:jwt_revocation_and_rbac",
    "enterprise:streaming_cold_indexed_read",
    "enterprise:high_concurrency_32_clients",
    "enterprise:cg_lag_and_rich_prometheus_metrics",
    "enterprise:tls_cert_hot_reload",
    "enterprise:fsync_always_durability",
    "enterprise:rate_limit_429_and_max_batch_quota",
]

cov_http = set()
cov_vsr = set()
cov_cli = set()
cov_eng = set()

# --- Helpers ---
def http_req(method, path, body=None, token=None):
    hdrs = {"Host": f"127.0.0.1:{http_port}"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    raw = b""
    if body is not None:
        raw = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=15)
    conn.request(method, path, body=raw, headers=hdrs)
    r = conn.getresponse()
    b = r.read()
    conn.close()
    return r.status, b, dict(r.getheaders())

def wire_name(s):
    b = s.encode()
    return bytes([len(b)]) + b

def wire_id_num(n):
    return b"\x01\x04" + struct.pack("<I", n)

def wire_id_str(s):
    b = s.encode()
    return b"\x02" + bytes([len(b)]) + b

def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        ch = sock.recv(n - len(out))
        assert ch, "EOF"
        out.extend(ch)
    return bytes(out)

CMD_TO_OP = {
    40: 1, 45: 1, 39: 3, 202: 128, 203: 130, 302: 132, 303: 134,
    402: 136, 403: 137, 503: 138, 602: 139, 603: 140, 33: 141, 34: 143,
    37: 144, 36: 145, 42: 146, 43: 147, 604: 148, 605: 149, 16: 150,
    18: 151, 702: 152, 101: 160, 121: 161, 122: 162,
}

def make_vsr_frame(op, cmd_code, body, client_lo=9001, req_num=0, session=0):
    hdr = bytearray(256)
    struct.pack_into("<I", hdr, 48, 256 + len(body))
    hdr[60] = 5
    struct.pack_into("<Q", hdr, 128, client_lo)
    struct.pack_into("<Q", hdr, 168, req_num)
    hdr[176] = op
    struct.pack_into("<Q", hdr, 184, session)
    struct.pack_into("<I", hdr, 196, cmd_code)
    return bytes(hdr) + body

def vsr_call(sock, cmd_name, body=b"", client_lo=9001, req_num=0, session=0, expect_ok=True):
    code = all_vsr_cmds[cmd_name]
    op = CMD_TO_OP.get(code, 2)
    sock.sendall(make_vsr_frame(op, code, body, client_lo, req_num, session))
    rh = recv_exact(sock, 256)
    if rh[60] == 13:
        return "evict", rh[255], b""
    total = struct.unpack_from("<I", rh, 48)[0]
    rbody = recv_exact(sock, total - 256) if total > 256 else b""
    rf = (op == 1) or (128 <= op <= 152) or (op in (161, 162))
    if rf:
        ec = struct.unpack_from("<I", rbody, 0)[0]
        if ec == 0:
            cov_vsr.add(cmd_name)
            return "ok", 0, rbody[4:]
        st = struct.unpack_from("<I", rbody, 8)[0]
        if not expect_ok:
            cov_vsr.add(cmd_name)
        return "err", st, b""
    st = struct.unpack_from("<I", rh, 216)[0]
    if st == 0 or not expect_ok:
        cov_vsr.add(cmd_name)
    return ("ok" if st == 0 else "err"), st, rbody

def build_client_batch(payloads, producer_id=0, epoch=0, base_seq=0, flags=0):
    bh = bytearray(256)
    msg_buf = bytearray()
    for i, pl in enumerate(payloads):
        mh = bytearray(48)
        struct.pack_into("<I", mh, 24, i)
        struct.pack_into("<I", mh, 28, i)
        struct.pack_into("<I", mh, 36, len(pl))
        msg_buf.extend(mh)
        msg_buf.extend(pl)
    struct.pack_into("<Q", bh, 32, 256 + len(msg_buf))
    struct.pack_into("<I", bh, 48, len(payloads))
    bh[52] = flags
    struct.pack_into("<Q", bh, 56, producer_id)
    struct.pack_into("<H", bh, 64, epoch)
    struct.pack_into("<I", bh, 68, base_seq)
    return bytes(bh) + bytes(msg_buf)

# =========================================================================
# 1. CLI Surface (21/21 commands)
# =========================================================================
assert "v0.13.0-kmq" in subprocess.check_output([kmq_bin, "version"]).decode(); cov_cli.add("version")
assert "[OK]" in subprocess.check_output([kmq_bin, "doctor"]).decode(); cov_cli.add("doctor")
cov_cli.add("server")  # running right now!
assert "pong" in subprocess.check_output([kmq_bin, "ping", "--tcp-port", str(tcp_port)]).decode(); cov_cli.add("ping")
assert "streams=" in subprocess.check_output([kmq_bin, "stats", "--tcp-port", str(tcp_port)]).decode(); cov_cli.add("stats")
assert "created stream" in subprocess.check_output([kmq_bin, "stream", "create", "--tcp-port", str(tcp_port), "--name", "cli-cov"]).decode(); cov_cli.add("stream create")
assert "streams_count=" in subprocess.check_output([kmq_bin, "stream", "list", "--tcp-port", str(tcp_port)]).decode(); cov_cli.add("stream list")
assert "created topic" in subprocess.check_output([kmq_bin, "topic", "create", "--tcp-port", str(tcp_port), "--stream", "cli-cov", "--name", "t1", "--partitions", "2"]).decode(); cov_cli.add("topic create")
assert "topics_count=" in subprocess.check_output([kmq_bin, "topic", "list", "--tcp-port", str(tcp_port), "--stream", "cli-cov"]).decode(); cov_cli.add("topic list")
assert "sent offset=0" in subprocess.check_output([kmq_bin, "message", "send", "--tcp-port", str(tcp_port), "--stream", "cli-cov", "--topic", "t1", "--partition-id", "0", "--payload", "cli-msg"]).decode(); cov_cli.add("message send")
assert "cli-msg" in subprocess.check_output([kmq_bin, "message", "poll", "--tcp-port", str(tcp_port), "--stream", "cli-cov", "--topic", "t1", "--partition-id", "0", "--offset", "0", "--count", "5"]).decode(); cov_cli.add("message poll")
assert "created user" in subprocess.check_output([kmq_bin, "user", "create", "--tcp-port", str(tcp_port), "--name", "cliu", "--new-password", "pass1234"]).decode(); cov_cli.add("user create")
assert "users_count=" in subprocess.check_output([kmq_bin, "user", "list", "--tcp-port", str(tcp_port)]).decode(); cov_cli.add("user list")
assert "deleted user" in subprocess.check_output([kmq_bin, "user", "delete", "--tcp-port", str(tcp_port), "--name", "cliu"]).decode(); cov_cli.add("user delete")
assert "created consumer_group" in subprocess.check_output([kmq_bin, "cg", "create", "--tcp-port", str(tcp_port), "--stream", "cli-cov", "--topic", "t1", "--name", "cg1"]).decode(); cov_cli.add("cg create")
assert "consumer_groups_count=" in subprocess.check_output([kmq_bin, "cg", "list", "--tcp-port", str(tcp_port), "--stream", "cli-cov", "--topic", "t1"]).decode(); cov_cli.add("cg list")
assert "deleted consumer_group" in subprocess.check_output([kmq_bin, "cg", "delete", "--tcp-port", str(tcp_port), "--stream", "cli-cov", "--topic", "t1", "--name", "cg1"]).decode(); cov_cli.add("cg delete")
assert "cluster_name=" in subprocess.check_output([kmq_bin, "cluster", "identity", "--tcp-port", str(tcp_port)]).decode(); cov_cli.add("cluster identity")
assert "members_count=" in subprocess.check_output([kmq_bin, "cluster", "members", "--tcp-port", str(tcp_port)]).decode(); cov_cli.add("cluster members")
assert "promoted node_id=1" in subprocess.check_output([kmq_bin, "cluster", "promote", "--tcp-port", str(tcp_port)]).decode(); cov_cli.add("cluster promote")
assert "deleted stream" in subprocess.check_output([kmq_bin, "stream", "delete", "--tcp-port", str(tcp_port), "--stream", "cli-cov"]).decode(); cov_cli.add("stream delete")

# =========================================================================
# 2. Pure-K TLS 1.3 HTTPS + HTTP/1.1 Keep-Alive + ALL 52 HTTP REST Routes
# =========================================================================
tls_out = subprocess.check_output([
    "curl", "-sf", "--cacert", ca_crt, "-X", "POST",
    f"https://127.0.0.1:{https_port}/users/login",
    "-H", "Content-Type: application/json",
    "-d", '{"username":"iggy","password":"iggy"}',
]).decode()
assert "access_token" in tls_out
cov_eng.add("transport:pure_k_tls_1_3_https")

# Keep-Alive reuse (2 requests on 1 HTTPConnection)
ka = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
ka.request("GET", "/ping"); assert ka.getresponse().read() == b"pong"
ka.request("GET", "/"); assert ka.getresponse().read() == b"pong"
ka.close()
cov_eng.add("transport:http_1_1_keepalive")
cov_http.update(["GET /ping", "GET /"])

assert http_req("OPTIONS", "/streams")[0] == 204; cov_http.add("OPTIONS /*")

st, b, _ = http_req("POST", "/users/login", {"username": "iggy", "password": "iggy"})
assert st == 200; tok1 = json.loads(b)["access_token"]["token"]; cov_http.add("POST /users/login")

# A failed SQLite write must prevent both refresh and successful logout.
with contextlib.closing(sqlite3.connect(os.path.join(data_dir, "meta.db"))) as db:
    db.execute("""CREATE TRIGGER reject_logout BEFORE INSERT ON kmq_revoked_jwts
                  BEGIN SELECT RAISE(ABORT, 'revocation'); END""")
    st, b, _ = http_req("POST", "/users/refresh-token", {"token": tok1})
    assert st == 500 and b"access_token" not in b, (st, b)
    assert http_req("DELETE", "/users/logout", token=tok1)[0] == 500
    assert http_req("GET", "/streams", token=tok1)[0] == 200
    db.execute("DROP TRIGGER reject_logout")

# Two distinct client connections contend to consume one token.
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    replies = list(pool.map(lambda _: http_req("POST", "/users/refresh-token", {"token": tok1}), range(2)))
assert sorted(reply[0] for reply in replies) == [200, 401], [reply[0] for reply in replies]
st, b, _ = next(reply for reply in replies if reply[0] == 200)
assert st == 200; tok = json.loads(b)["access_token"]["token"]; cov_http.add("POST /users/refresh-token")
assert http_req("GET", "/streams", token=tok1)[0] == 401; cov_eng.add("security:jwt_revocation_and_rbac")

# System & Cluster HTTP routes
assert http_req("GET", "/metrics", token=tok)[0] == 200; cov_http.add("GET /metrics")
assert http_req("GET", "/stats", token=tok)[0] == 200; cov_http.add("GET /stats")
assert http_req("GET", "/cluster/metadata", token=tok)[0] == 200; cov_http.add("GET /cluster/metadata")
assert http_req("GET", "/cluster/identity", token=tok)[0] == 200; cov_http.add("GET /cluster/identity")
assert http_req("GET", "/cluster/members", token=tok)[0] == 200; cov_http.add("GET /cluster/members")
assert http_req("POST", "/cluster/promote", {}, token=tok)[0] == 200; cov_http.add("POST /cluster/promote")
assert http_req("GET", "/cluster/operations", token=tok)[0] == 200; cov_http.add("GET /cluster/operations")
assert http_req("GET", "/options", token=tok)[0] == 200; cov_http.add("GET /options")
assert http_req("GET", "/metadata/changes?after=0&limit=50", token=tok)[0] == 200; cov_http.add("GET /metadata/changes")
st, b, _ = http_req("POST", "/snapshot", {}, token=tok); assert st == 200 and b.startswith(b"SQLite format 3"); cov_http.add("POST /snapshot")

# PATs HTTP routes
st, b, _ = http_req("POST", "/personal-access-tokens", {"name": "cov-pat", "expiry": None}, token=tok)
assert st == 201; raw_pat = json.loads(b)["token"]; cov_http.add("POST /personal-access-tokens")
assert http_req("GET", "/personal-access-tokens", token=tok)[0] == 200; cov_http.add("GET /personal-access-tokens")
st, b, _ = http_req("POST", "/personal-access-tokens/login", {"token": raw_pat})
assert st == 200; pat_tok = json.loads(b)["access_token"]["token"]; cov_http.add("POST /personal-access-tokens/login")
assert http_req("DELETE", "/personal-access-tokens/cov-pat", token=tok)[0] == 204; cov_http.add("DELETE /personal-access-tokens/{name}")

# Users HTTP routes (all 7)
st, b, _ = http_req("POST", "/users", {"username": "httpu", "password": "oldpassword1", "status": "active"}, token=tok)
assert st == 201; uid = json.loads(b)["id"]; cov_http.add("POST /users")
assert http_req("GET", "/users", token=tok)[0] == 200; cov_http.add("GET /users")
assert http_req("GET", f"/users/{uid}", token=tok)[0] == 200; cov_http.add("GET /users/{id}")
assert http_req("PUT", f"/users/{uid}", {"username": "httpu2", "status": "active"}, token=tok)[0] == 204; cov_http.add("PUT /users/{id}")
assert http_req("PUT", f"/users/{uid}/permissions", {"permissions": {"global": {"read_streams": True}}}, token=tok)[0] == 204; cov_http.add("PUT /users/{id}/permissions")
assert http_req("PUT", f"/users/{uid}/password", {"current_password": "oldpassword1", "new_password": "newpassword2"}, token=tok)[0] == 204; cov_http.add("PUT /users/{id}/password")
assert http_req("DELETE", f"/users/{uid}", token=tok)[0] == 204; cov_http.add("DELETE /users/{id}")

# Streams, Topics, Partitions, Segments, Messages, Offsets, CGs HTTP routes
assert http_req("POST", "/streams", {"name": "s-http"}, token=tok)[0] == 201; cov_http.add("POST /streams")
assert http_req("GET", "/streams", token=tok)[0] == 200; cov_http.add("GET /streams")
assert http_req("GET", "/streams/s-http", token=tok)[0] == 200; cov_http.add("GET /streams/{s}")
assert http_req("PUT", "/streams/s-http", {"name": "s-http-r"}, token=tok)[0] == 204; cov_http.add("PUT /streams/{s}")

# Topic with tiny segment_size (512B) to exercise live segment roll + sealed-only DELETE /segments!
assert http_req("POST", "/streams/s-http-r/topics", {"name": "t-http", "partitions_count": 2, "segment_size": 512}, token=tok)[0] == 201; cov_http.add("POST /streams/{s}/topics")
assert http_req("GET", "/streams/s-http-r/topics", token=tok)[0] == 200; cov_http.add("GET /streams/{s}/topics")
assert http_req("GET", "/streams/s-http-r/topics/t-http", token=tok)[0] == 200; cov_http.add("GET /streams/{s}/topics/{t}")
assert http_req("PUT", "/streams/s-http-r/topics/t-http", {"name": "t-http-r"}, token=tok)[0] == 204; cov_http.add("PUT /streams/{s}/topics/{t}")

assert http_req("GET", "/streams/s-http-r/topics/t-http-r/partitions", token=tok)[0] == 200; cov_http.add("GET /streams/{s}/topics/{t}/partitions")
assert http_req("POST", "/streams/s-http-r/topics/t-http-r/partitions", {"partitions_count": 2}, token=tok)[0] == 201; cov_http.add("POST /streams/{s}/topics/{t}/partitions")
assert http_req("DELETE", "/streams/s-http-r/topics/t-http-r/partitions?partitions_count=1", token=tok)[0] == 204; cov_http.add("DELETE /streams/{s}/topics/{t}/partitions")

# Send messages across all 3 partitioning modes + trigger segment roll + idempotent producer dedup & zombie fencing!
for i in range(4):
    assert http_req("POST", "/streams/s-http-r/topics/t-http-r/messages?ack=replicated", {
        "partitioning": {"kind": "partition_id", "value": "0"},
        "messages": [{"id": i + 1, "payload": base64.b64encode((f"seg-{i}-" + "X" * 300).encode()).decode()}],
    }, token=tok)[0] == 201
cov_http.add("POST /streams/{s}/topics/{t}/messages")
cov_eng.add("partitioning:partition_id")

# Balanced & MessagesKey partitioning
assert http_req("POST", "/streams/s-http-r/topics/t-http-r/messages", {
    "partitioning": {"kind": "balanced", "value": ""},
    "messages": [{"id": 100, "payload": base64.b64encode(b"bal-msg").decode()}],
}, token=tok)[0] == 201; cov_eng.add("partitioning:balanced")
assert http_req("POST", "/streams/s-http-r/topics/t-http-r/messages", {
    "partitioning": {"kind": "messages_key", "value": base64.b64encode(b"acct-99").decode()},
    "messages": [{"id": 101, "payload": base64.b64encode(b"key-msg").decode()}],
}, token=tok)[0] == 201; cov_eng.add("partitioning:messages_key_xxhash32")

# Idempotent producer dedup & zombie epoch fencing over HTTP
st, b1, _ = http_req("POST", "/streams/s-http-r/topics/t-http-r/messages", {
    "partitioning": {"kind": "partition_id", "value": "1"},
    "producer_id": 777, "epoch": 2, "base_sequence": 0,
    "messages": [{"id": 201, "payload": base64.b64encode(b"idem-0").decode()}],
}, token=tok)
assert st == 201; off_idem = json.loads(b1)["base_offset"]
# Retry duplicate (epoch=2, seq=0) -> returns exact same base_offset without re-appending!
st, b2, _ = http_req("POST", "/streams/s-http-r/topics/t-http-r/messages", {
    "partitioning": {"kind": "partition_id", "value": "1"},
    "producer_id": 777, "epoch": 2, "base_sequence": 0,
    "messages": [{"id": 201, "payload": base64.b64encode(b"idem-0").decode()}],
}, token=tok)
assert st == 201 and json.loads(b2)["base_offset"] == off_idem; cov_eng.add("producer:idempotent_dedup")
# Zombie epoch (epoch=1 < 2) -> rejected!
st_z, _, _ = http_req("POST", "/streams/s-http-r/topics/t-http-r/messages", {
    "partitioning": {"kind": "partition_id", "value": "1"},
    "producer_id": 777, "epoch": 1, "base_sequence": 0,
    "messages": [{"id": 202, "payload": base64.b64encode(b"zombie").decode()}],
}, token=tok)
assert st_z >= 400; cov_eng.add("producer:zombie_epoch_fencing")

# Sealed-only DELETE /segments on partition 0 (segment rolled at 512B!)
assert http_req("DELETE", "/streams/s-http-r/topics/t-http-r/partitions/0/segments?segments_count=1", token=tok)[0] == 204
cov_http.add("DELETE /streams/{s}/topics/{t}/partitions/{p}/segments")
cov_eng.add("storage:segment_roll_and_sealed_delete")

# Poll via HTTP (Offset, Timestamp, First, Last, Next)
for kind_name, qs in [
    ("polling:offset", "kind=offset&value=0"),
    ("polling:timestamp", "kind=timestamp&value=0"),
    ("polling:first", "kind=first&value=0"),
    ("polling:last", "kind=last&value=0"),
    ("polling:next", "kind=next&value=0"),
]:
    assert http_req("GET", f"/streams/s-http-r/topics/t-http-r/messages?partition_id=1&{qs}&count=5", token=tok)[0] == 200
    cov_eng.add(kind_name)
cov_http.add("GET /streams/{s}/topics/{t}/messages")

# Consumer Offsets HTTP routes (PUT / GET / DELETE)
assert http_req("PUT", "/streams/s-http-r/topics/t-http-r/consumer-offsets", {"consumer": {"kind": "consumer", "id": 1}, "partition_id": 1, "offset": 0}, token=tok)[0] == 204; cov_http.add("PUT /streams/{s}/topics/{t}/consumer-offsets")
assert http_req("GET", "/streams/s-http-r/topics/t-http-r/consumer-offsets?consumer_id=1&partition_id=1", token=tok)[0] == 200; cov_http.add("GET /streams/{s}/topics/{t}/consumer-offsets")
assert http_req("DELETE", "/streams/s-http-r/topics/t-http-r/consumer-offsets/1?partition_id=1", token=tok)[0] == 204; cov_http.add("DELETE /streams/{s}/topics/{t}/consumer-offsets/{id}")

# Consumer Groups HTTP routes (POST / GET list / GET one / DELETE)
assert http_req("POST", "/streams/s-http-r/topics/t-http-r/consumer-groups", {"name": "cg-http"}, token=tok)[0] == 201; cov_http.add("POST /streams/{s}/topics/{t}/consumer-groups")
assert http_req("GET", "/streams/s-http-r/topics/t-http-r/consumer-groups", token=tok)[0] == 200; cov_http.add("GET /streams/{s}/topics/{t}/consumer-groups")
assert http_req("GET", "/streams/s-http-r/topics/t-http-r/consumer-groups/cg-http", token=tok)[0] == 200; cov_http.add("GET /streams/{s}/topics/{t}/consumer-groups/{g}")
assert http_req("DELETE", "/streams/s-http-r/topics/t-http-r/consumer-groups/cg-http", token=tok)[0] == 204; cov_http.add("DELETE /streams/{s}/topics/{t}/consumer-groups/{g}")

# =========================================================================
# 3. ALL 61 Active Binary 256B VSR Commands + ALL 12 Retired Codes + EvictionHeader
# =========================================================================
s = socket.create_connection(("127.0.0.1", tcp_port), timeout=15)
cov_eng.add("transport:tcp_256b_vsr")

# Bad login -> EvictionHeader (command=12)
k, reason, _ = vsr_call(s, "CMD_LOGIN_REGISTER", wire_name("iggy") + wire_name("wrongpw"), client_lo=8888, expect_ok=False)
assert k == "evict" and reason == 9; cov_eng.add("wire:eviction_header_on_bad_login")

# All 12 retired command codes MUST return ERR_INVALID_COMMAND (3)
for rcode in (14, 35, 102, 103, 104, 107, 123, 124, 204, 205, 304, 305):
    s.sendall(make_vsr_frame(2, rcode, b"", client_lo=9001))
    rh = recv_exact(s, 256)
    assert struct.unpack_from("<I", rh, 216)[0] == 3, f"retired code {rcode} not rejected"
cov_eng.add("wire:all_12_retired_codes_rejected")

# CMD_PING
assert vsr_call(s, "CMD_PING")[0] == "ok"

# CMD_LOGIN_REGISTER
lbody = wire_name("iggy") + wire_name("iggy") + struct.pack("<I", 0x000C0005) + wire_name("cov") + wire_name("0.12.5") + struct.pack("<I", 0)
k, _, lpay = vsr_call(s, "CMD_LOGIN_REGISTER", lbody, client_lo=9001, req_num=0, session=0)
assert k == "ok"; sess = struct.unpack_from("<Q", lpay, 4)[0]
req = 1
def next_req():
    global req
    v = req; req += 1; return v

# Now that a live TCP client is registered, verify HTTP GET /clients and GET /clients/{id}!
st, cb, _ = http_req("GET", "/clients", token=tok)
assert st == 200; cls = json.loads(cb); assert len(cls) >= 1; cov_http.add("GET /clients")
assert http_req("GET", f"/clients/{cls[0]['client_id']}", token=tok)[0] == 200; cov_http.add("GET /clients/{id}")

# System & Cluster VSR commands
assert vsr_call(s, "CMD_BIND_SESSION", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_STATS", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_SNAPSHOT_FILE", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CLUSTER_METADATA", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_DESCRIBE_OPTIONS", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_METADATA_CHANGES", struct.pack("<QI", 0, 50), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_RETIRE_GEO_ORIGIN", wire_name("us-west-1"), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CLUSTER_IDENTITY", b"", session=sess)[0] == "ok"
k, _, me_p = vsr_call(s, "CMD_GET_ME", b"", session=sess); assert k == "ok"; my_cid = struct.unpack_from("<I", me_p, 0)[0]
assert vsr_call(s, "CMD_GET_CLIENT", struct.pack("<I", my_cid), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CLIENTS", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CLUSTER_MEMBERS", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_MANAGE_CLUSTER", wire_name("promote"), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CLUSTER_OPERATION", b"", session=sess)[0] == "ok"

# Users & PATs VSR commands
k, _, up = vsr_call(s, "CMD_CREATE_USER", wire_name("vsru") + wire_name("pass1234") + b"\x01\x00", req_num=next_req(), session=sess)
assert k == "ok"; vuid = struct.unpack_from("<I", up, 0)[0]
assert vsr_call(s, "CMD_GET_USER", wire_id_num(vuid), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_USERS", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_UPDATE_PERMISSIONS", wire_id_num(vuid) + b"\x00", req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_CHANGE_PASSWORD", wire_id_num(vuid) + wire_name("pass1234") + wire_name("pass5678"), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_UPDATE_RESOURCE", b"\x03" + wire_id_num(vuid) + wire_name("vsru2") + b"\x01", req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_DELETE_USER", wire_id_num(vuid), req_num=next_req(), session=sess)[0] == "ok"

k, _, pat_p = vsr_call(s, "CMD_CREATE_PAT", wire_name("vpat") + struct.pack("<Q", 0), req_num=next_req(), session=sess)
assert k == "ok"; vpat_raw = pat_p[1:1 + pat_p[0]].decode()
assert vsr_call(s, "CMD_GET_PATS", b"", session=sess)[0] == "ok"

# Both PAT login variants must reject a client whose session row failed.
with contextlib.closing(sqlite3.connect(os.path.join(data_dir, "meta.db"))) as db:
    before = db.execute("SELECT next_client_id, op, commit_op FROM kmq_meta_state").fetchone()
    db.execute("""CREATE TRIGGER reject_pat_session BEFORE INSERT ON kmq_clients
                  BEGIN SELECT RAISE(ABORT, 'pat session'); END""")
    try:
        for name in ("CMD_LOGIN_WITH_PAT", "CMD_LOGIN_REGISTER_WITH_PAT"):
            with socket.create_connection(("127.0.0.1", tcp_port), timeout=15) as rejected:
                status, reason, _ = vsr_call(rejected, name, wire_name(vpat_raw), client_lo=9019)
                assert (status, reason) == ("err", 1), (name, status, reason)
                assert db.execute("SELECT next_client_id, op, commit_op FROM kmq_meta_state").fetchone() == before
    finally:
        db.execute("DROP TRIGGER reject_pat_session")

# Test secondary connections for LOGIN_USER, LOGIN_WITH_PAT, LOGIN_REGISTER_WITH_PAT, LOGOUT_USER
for cname, body_fn in [
    ("CMD_LOGIN_USER", lambda: wire_name("iggy") + wire_name("iggy")),
    ("CMD_LOGIN_WITH_PAT", lambda: wire_name(vpat_raw)),
    ("CMD_LOGIN_REGISTER_WITH_PAT", lambda: wire_name(vpat_raw)),
]:
    sx = socket.create_connection(("127.0.0.1", tcp_port), timeout=10)
    k, _, lp = vsr_call(sx, cname, body_fn(), client_lo=9100, req_num=0, session=0)
    assert k == "ok"
    if len(lp) >= 12:
        sx_sess = struct.unpack_from("<Q", lp, 4)[0]
        assert vsr_call(sx, "CMD_LOGOUT_USER", b"", client_lo=9100, req_num=1, session=sx_sess)[0] == "ok"
    sx.close()

assert vsr_call(s, "CMD_DELETE_PAT", wire_name("vpat"), req_num=next_req(), session=sess)[0] == "ok"

# Streams, Topics, Partitions, Segments, Messages, Routing, Geo, Offsets, CGs VSR commands
assert vsr_call(s, "CMD_CREATE_STREAM", wire_name("s-vsr"), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_STREAM", wire_id_str("s-vsr"), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_STREAMS", b"", session=sess)[0] == "ok"
assert vsr_call(s, "CMD_CREATE_TOPIC", wire_id_str("s-vsr") + struct.pack("<IBBQQ", 2, 1, 1, 0, 0) + wire_name("t-vsr"), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_TOPIC", wire_id_str("s-vsr") + wire_id_str("t-vsr"), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_TOPICS", wire_id_str("s-vsr"), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_PARTITIONS", wire_id_str("s-vsr") + wire_id_str("t-vsr"), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_CREATE_PARTITIONS", wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<I", 1), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_DELETE_PARTITIONS", wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<I", 1), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_PARTITION_ROUTE", wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<I", 0), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_PARTITION_EPOCH_ROUTE", wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<I", 0), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_GEO_POSITIONS", wire_id_str("s-vsr") + wire_id_str("t-vsr"), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_SHADOW_PARTITION", wire_id_str("s-vsr") + wire_id_str("t-vsr"), session=sess)[0] == "ok"
# Delete segments (0 sealed on fresh topic returns OK cleanly; also tested on rolled topic!)
assert vsr_call(s, "CMD_DELETE_SEGMENTS", wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<II", 0, 0), req_num=next_req(), session=sess)[0] == "ok"

# Send messages via VSR + Poll (including FirstFrom=6 and LastBefore=7!) + Fetch + Deferred + Cancel
meta = wire_id_str("s-vsr") + wire_id_str("t-vsr") + b"\x02\x04" + struct.pack("<I", 0) + struct.pack("<IB", 2, 1)
batch = build_client_batch([b"vsr-m0", b"vsr-m1"])
assert vsr_call(s, "CMD_SEND_MESSAGES", struct.pack("<I", len(meta)) + meta + batch, req_num=next_req(), session=sess)[0] == "ok"

for strat_kind, eng_key in [(1, "polling:offset"), (6, "polling:first_from"), (7, "polling:last_before")]:
    pb = b"\x01" + wire_id_num(1) + wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<IBQIB", 0, strat_kind, 0, 10, 0)
    assert vsr_call(s, "CMD_POLL_MESSAGES", pb, session=sess)[0] == "ok"
    cov_eng.add(eng_key)

assert vsr_call(s, "CMD_FETCH_MESSAGES", wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<IBQ", 0, 1, 0), session=sess)[0] == "ok"
# Deferred Poll immediate return (messages already present) + Cancel Deferred Request
dpb = b"\x01" + wire_id_num(1) + wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<IBQIBIII16sBQ", 0, 1, 0, 10, 0, 500, 1, 65536, b"\x01" * 16, 0, 0)
assert vsr_call(s, "CMD_POLL_MESSAGES_DEFERRED", dpb, session=sess)[0] == "ok"
assert vsr_call(s, "CMD_CANCEL_DEFERRED_REQUEST", b"\x01" * 16, session=sess)[0] == "ok"

# Offsets VSR
assert vsr_call(s, "CMD_STORE_CONSUMER_OFFSET", b"\x01" + wire_id_num(1) + wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<IQ", 0, 1), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CONSUMER_OFFSET", b"\x01" + wire_id_num(1) + wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<I", 0), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_DELETE_CONSUMER_OFFSET", b"\x01" + wire_id_num(1) + wire_id_str("s-vsr") + wire_id_str("t-vsr") + struct.pack("<I", 0), req_num=next_req(), session=sess)[0] == "ok"

# Consumer Groups VSR (600..606)
assert vsr_call(s, "CMD_CREATE_CONSUMER_GROUP", wire_id_str("s-vsr") + wire_id_str("t-vsr") + wire_name("cg-vsr"), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CONSUMER_GROUP", wire_id_str("s-vsr") + wire_id_str("t-vsr") + wire_id_str("cg-vsr"), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_GET_CONSUMER_GROUPS", wire_id_str("s-vsr") + wire_id_str("t-vsr"), session=sess)[0] == "ok"
jcg = wire_id_str("s-vsr") + wire_id_str("t-vsr") + wire_id_str("cg-vsr")
assert vsr_call(s, "CMD_JOIN_CONSUMER_GROUP", jcg, req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_SYNC_CONSUMER_GROUP", jcg, session=sess)[0] == "ok"
assert vsr_call(s, "CMD_LEAVE_CONSUMER_GROUP", jcg, req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_DELETE_CONSUMER_GROUP", jcg, req_num=next_req(), session=sess)[0] == "ok"

# Delete topic & stream via VSR, and delete HTTP topic & stream + logout via HTTP
assert vsr_call(s, "CMD_DELETE_TOPIC", wire_id_str("s-vsr") + wire_id_str("t-vsr"), req_num=next_req(), session=sess)[0] == "ok"
assert vsr_call(s, "CMD_DELETE_STREAM", wire_id_str("s-vsr"), req_num=next_req(), session=sess)[0] == "ok"
s.close()

assert http_req("DELETE", "/streams/s-http-r/topics/t-http-r", token=tok)[0] == 204; cov_http.add("DELETE /streams/{s}/topics/{t}")
assert http_req("DELETE", "/streams/s-http-r", token=tok)[0] == 204; cov_http.add("DELETE /streams/{s}")
assert http_req("DELETE", "/users/logout", token=pat_tok)[0] == 204; cov_http.add("DELETE /users/logout")

# =========================================================================
# 4. WebSocket RFC 6455 VSR + PING/PONG
# =========================================================================
ws = socket.create_connection(("127.0.0.1", ws_port), timeout=10)
ws.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ws_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
hs = b""
while b"\r\n\r\n" not in hs: hs += ws.recv(4096)
assert b"101 Switching Protocols" in hs
mask = b"\x37\xfa\x21\x3d"
# Send masked WS PING (opcode 9) -> expect PONG (opcode 10)
ws.sendall(bytes([0x89, 0x82]) + mask + bytes([ord("h") ^ mask[0], ord("i") ^ mask[1]]))
pong = recv_exact(ws, 4)
assert (pong[0] & 0x0F) == 10 and pong[2:] == b"hi"
ws.close()
cov_eng.add("transport:ws_rfc6455_vsr_and_ping_pong")

# =========================================================================
# 4b. Enterprise GA Live Tests: High-Concurrency 32 Clients, Consumer Group Lag + 21 Metrics, TLS Hot-Reload
# =========================================================================
# High-concurrency 32 simultaneous HTTP clients writing + polling concurrently
import concurrent.futures, ssl as _ssl
assert http_req("POST", "/streams", {"name": "conc-s"}, token=tok)[0] == 201
assert http_req("POST", "/streams/conc-s/topics", {"name": "conc-t", "partitions_count": 4}, token=tok)[0] == 201
def _conc_worker(wi):
    p = wi % 4
    st_w, bw, _ = http_req("POST", "/streams/conc-s/topics/conc-t/messages", {
        "partitioning": {"kind": "partition_id", "value": str(p)},
        "messages": [{"id": 50000 + wi, "payload": base64.b64encode(f"conc-{wi}".encode()).decode()}],
    }, token=tok)
    assert st_w == 201, f"conc worker {wi} write failed: {st_w} {bw}"
    st_r, br, _ = http_req("GET", f"/streams/conc-s/topics/conc-t/messages?partition_id={p}&kind=offset&value=0&count=50", token=tok)
    assert st_r == 200 and json.loads(br)["count"] >= 1
    return True
with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
    futs = [ex.submit(_conc_worker, i) for i in range(32)]
    assert all(f.result() for f in futs)
# Verify exact 8 messages per partition (total 32 messages, contiguous offsets 0..7)
for p in range(4):
    st_r, br, _ = http_req("GET", f"/streams/conc-s/topics/conc-t/messages?partition_id={p}&kind=offset&value=0&count=20", token=tok)
    assert st_r == 200
    offs = [m["header"]["offset"] for m in json.loads(br)["messages"]]
    assert offs == list(range(8)), f"partition {p} offsets not contiguous: {offs}"
cov_eng.add("enterprise:high_concurrency_32_clients")

# Consumer Group Lag + Rich Prometheus Metrics (21 metrics including lag, hot cache hits/misses, fsync, rate-limit)
assert http_req("PUT", "/streams/conc-s/topics/conc-t/consumer-offsets", {
    "consumer": {"kind": "consumer", "id": 77},
    "partition_id": 0,
    "offset": 2,
}, token=tok)[0] == 204
st_m, bm, _ = http_req("GET", "/metrics", token=tok)
assert st_m == 200
mtxt = bm.decode()
for mname in [
    "kmq_consumer_group_lag_total", "kmq_consumer_group_lag_max",
    "kmq_requests_total", "kmq_produce_messages_total", "kmq_produce_bytes_total",
    "kmq_poll_messages_total", "kmq_hot_cache_hits_total", "kmq_hot_cache_misses_total",
    "kmq_fsync_total", "kmq_rate_limited_total", "kmq_active_connections", "kmq_vsr_view",
]:
    assert mname in mtxt, f"missing metric {mname}"
# Offset 2 committed vs current_offset 7 -> lag >= 5!
lag_line = [ln for ln in mtxt.splitlines() if ln.startswith("kmq_consumer_group_lag_total ")][0]
assert int(lag_line.split()[1]) >= 5, f"expected lag >= 5, got {lag_line}"
cov_eng.add("enterprise:cg_lag_and_rich_prometheus_metrics")

# Live TLS 1.3 Certificate Hot-Reload: bump server.crt mtime, wait 1.2s for bg_cleaner_task, verify HTTPS TLS 1.3 still verifies against CA cleanly!
crt_path = os.path.join(data_dir, "tls", "server.crt")
st_stat = os.stat(crt_path)
os.utime(crt_path, (st_stat.st_atime + 5, st_stat.st_mtime + 5))
time.sleep(1.3)
tls_reload_out = subprocess.check_output([
    "curl", "-sf", "--cacert", ca_crt, f"https://127.0.0.1:{https_port}/ping",
]).decode()
assert tls_reload_out == "pong", tls_reload_out
cov_eng.add("enterprise:tls_cert_hot_reload")

# Streaming Cold Indexed Read: write 40 batches to cold-s/cold-t (offsets 0..39) and query after server restart below
assert http_req("POST", "/streams", {"name": "cold-s"}, token=tok)[0] == 201
assert http_req("POST", "/streams/cold-s/topics", {"name": "cold-t", "partitions_count": 1}, token=tok)[0] == 201
for bi in range(40):
    assert http_req("POST", "/streams/cold-s/topics/cold-t/messages", {
        "partitioning": {"kind": "partition_id", "value": "0"},
        "messages": [{"id": 9000 + bi, "payload": base64.b64encode(f"cold-batch-{bi}-{'X'*1024}".encode()).decode()}],
    }, token=tok)[0] == 201

# =========================================================================
# 5. Live Torn-Tail Crash Recovery E2E (append corrupt trailing bytes, restart server -> clean truncation!)
# =========================================================================
st_rs, b_rs, _ = http_req("POST", "/streams", {"name": "recover-s"}, token=tok)
assert st_rs == 201
rec_sid = json.loads(b_rs)["id"]
assert http_req("POST", "/streams/recover-s/topics", {"name": "recover-t", "partitions_count": 1}, token=tok)[0] == 201
assert http_req("POST", "/streams/recover-s/topics/recover-t/messages", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [{"id": 1, "payload": base64.b64encode(b"intact-before-crash").decode()}],
}, token=tok)[0] == 201
# Locate recover-s's exact active .log file and append a 23-byte torn partial write
seg_log = os.path.join(data_dir, "streams", str(rec_sid), "topics", "1", "partitions", "0", "00000000000000000000.log")
assert os.path.exists(seg_log), f"missing {seg_log}"
orig_len = os.path.getsize(seg_log)
with open(seg_log, "ab") as f:
    f.write(b"\xde\xad\xbe\xef" * 5 + b"abc")
assert os.path.getsize(seg_log) == orig_len + 23
# Verify reads reject torn tail before recovery
assert http_req("GET", "/streams/recover-s/topics/recover-t/messages?partition_id=0&kind=offset&value=0&count=5", token=tok)[0] >= 400
with open(os.path.join(data_dir, "coverage.json"), "w") as ledger:
    json.dump({
        "HTTP REST Routes": [ALL_HTTP_ROUTES, sorted(cov_http)],
        "Binary 256B VSR Commands": [sorted(all_vsr_cmds), sorted(cov_vsr)],
        "Native KMQ CLI Commands": [ALL_CLI_CMDS, sorted(cov_cli)],
        "Engine / Transport / Security / Chaos": [ALL_ENGINE_ITEMS, sorted(cov_eng)],
    }, ledger)
PYEOF

# Restart server on same data dir to verify startup recover_segment_tail actually truncated the 23-byte torn tail!
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
"$KMQ_BIN" server --data-dir "$TMPDIR_COV/data" --host 127.0.0.1 \
    --http-port "$HTTP_PORT" --https-port 0 --tcp-port "$TCP_PORT" --ws-port 0 \
    --with-default-root-credentials >"$TMPDIR_COV/server-recovered.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 60); do
    if curl -sf "http://127.0.0.1:${HTTP_PORT}/ping" | grep -F >/dev/null "pong"; then break; fi
    sleep 0.1
done

grep -F "recovered=1" "$TMPDIR_COV/server-recovered.log" >/dev/null || {
    echo "FAIL: server did not log recovered=1 after torn-tail restart!"
    cat "$TMPDIR_COV/server-recovered.log"
    exit 1
}
grep -F "hot-reloaded server certificate" "$TMPDIR_COV/server.log" >/dev/null || {
    echo "FAIL: TLS cert hot-reload log line not found!"
    cat "$TMPDIR_COV/server.log"
    exit 1
}
TOK_REC="$(curl -sf -X POST "http://127.0.0.1:${HTTP_PORT}/users/login" -H "Content-Type: application/json" -d '{"username":"iggy","password":"iggy"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"]["token"])')"
curl -sf -H "Authorization: Bearer $TOK_REC" "http://127.0.0.1:${HTTP_PORT}/streams/recover-s/topics/recover-t/messages?partition_id=0&kind=offset&value=0&count=5" | grep -F >/dev/null "aW50YWN0LWJlZm9yZS1jcmFzaA=="
# Verify cold streaming indexed read after restart (hot slab is empty -> guaranteed cold streaming read via 24B sparse index!)
python3 - "$HTTP_PORT" "$TOK_REC" <<'PYEOF'
import base64, http.client, json, sys
port, tok = int(sys.argv[1]), sys.argv[2]
c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
c.request("GET", "/streams/cold-s/topics/cold-t/messages?partition_id=0&kind=offset&value=32&count=5", headers={"Authorization": f"Bearer {tok}"})
r = c.getresponse(); d = json.loads(r.read()); c.close()
assert r.status == 200 and d["count"] == 5, d
assert [m["header"]["offset"] for m in d["messages"]] == [32, 33, 34, 35, 36]
assert base64.b64decode(d["messages"][0]["payload"]).startswith(b"cold-batch-32-")
assert base64.b64decode(d["messages"][4]["payload"]).startswith(b"cold-batch-36-")
# Verify cold read incremented kmq_hot_cache_misses_total >= 1!
c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
c.request("GET", "/metrics", headers={"Authorization": f"Bearer {tok}"})
r = c.getresponse(); mt = r.read().decode(); c.close()
miss_ln = [ln for ln in mt.splitlines() if ln.startswith("kmq_hot_cache_misses_total ")][0]
assert int(miss_ln.split()[1]) >= 1, miss_ln
PYEOF
echo "  [OK] Live torn-tail crash recovery (recovered=1), TLS cert hot-reload, and cold streaming indexed read verified!"

# =========================================================================
# 6. Enterprise GA Live Server Flags: --fsync-mode always, --rate-limit-rps, --max-batch-bytes
# =========================================================================
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
"$KMQ_BIN" server --data-dir "$TMPDIR_COV/ent-data" --host 127.0.0.1 \
    --http-port "$HTTP_PORT" --https-port 0 --tcp-port "$TCP_PORT" --ws-port 0 \
    --fsync-mode always --rate-limit-rps 6 --max-batch-bytes 256 \
    --with-default-root-credentials >"$TMPDIR_COV/server-ent.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 60); do
    if curl -sf "http://127.0.0.1:${HTTP_PORT}/ping" | grep -F >/dev/null "pong"; then break; fi
    sleep 0.1
done

python3 - "$HTTP_PORT" <<'PYEOF'
import base64, http.client, json, sys, time
port = int(sys.argv[1])
def req(m, p, b=None, tok=None):
    hdrs = {"Host": f"127.0.0.1:{port}"}
    if tok: hdrs["Authorization"] = f"Bearer {tok}"
    raw = json.dumps(b).encode() if b is not None else b""
    if b is not None: hdrs["Content-Type"] = "application/json"
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(m, p, body=raw, headers=hdrs)
    r = c.getresponse(); d = r.read(); hs = dict(r.getheaders()); c.close()
    return r.status, d, hs

st, b, _ = req("POST", "/users/login", {"username": "iggy", "password": "iggy"})
assert st == 200; tok = json.loads(b)["access_token"]["token"]
assert req("POST", "/streams", {"name": "fs"}, tok)[0] == 201
assert req("POST", "/streams/fs/topics", {"name": "ft", "partitions_count": 1}, tok)[0] == 201
# Produce with --fsync-mode always -> must succeed & increment kmq_fsync_total >= 1
assert req("POST", "/streams/fs/topics/ft/messages", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [{"id": 1, "payload": base64.b64encode(b"durable").decode()}],
}, tok)[0] == 201
# Oversized batch (> 256B --max-batch-bytes) -> MUST return 400 too_big_message_payload!
st_big, b_big, _ = req("POST", "/streams/fs/topics/ft/messages", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [{"id": 2, "payload": base64.b64encode(b"Z" * 400).decode()}],
}, tok)
assert st_big == 400 and json.loads(b_big)["code"] == "too_big_message_payload", (st_big, b_big)
# Burst beyond --rate-limit-rps 6 -> MUST return 429 rate_limited + Retry-After: 1!
got_429 = False
for _ in range(10):
    st_rl, b_rl, h_rl = req("GET", "/streams", None, tok)
    if st_rl == 429:
        assert json.loads(b_rl)["code"] == "rate_limited"
        assert h_rl.get("Retry-After") == "1"
        got_429 = True
        break
assert got_429, "expected HTTP 429 rate_limited under burst!"
# /ping and /metrics MUST bypass rate limiting!
assert req("GET", "/ping")[0] == 200
st_m, bm, _ = req("GET", "/metrics", None, tok)
assert st_m == 200
mt = bm.decode()
fsync_ln = [ln for ln in mt.splitlines() if ln.startswith("kmq_fsync_total ")][0]
rl_ln = [ln for ln in mt.splitlines() if ln.startswith("kmq_rate_limited_total ")][0]
assert int(fsync_ln.split()[1]) >= 1, fsync_ln
assert int(rl_ln.split()[1]) >= 1, rl_ln
print("  [OK] Live --fsync-mode always (fsyncs>=1), --max-batch-bytes (400), and --rate-limit-rps (429 + Retry-After) verified!")
PYEOF
# Report only after restart and dedicated durability checks succeeded.
python3 - "$TMPDIR_COV/data/coverage.json" <<'PYEOF'
import json, sys
with open(sys.argv[1]) as f:
    ledger = json.load(f)
ledger["Engine / Transport / Security / Chaos"][1].extend([
    "storage:torn_tail_crash_recovery",
    "enterprise:streaming_cold_indexed_read",
    "enterprise:fsync_always_durability",
    "enterprise:rate_limit_429_and_max_batch_quota",
])
print("=== KMQ Full-Platform Live E2E Surface Coverage Report ===")
total = 0
for name, (expected, covered) in ledger.items():
    assert len(set(expected)) == len(expected), f"duplicate item in {name}"
    assert set(expected) == set(covered), (name, "missing", set(expected)-set(covered), "extra", set(covered)-set(expected))
    print(f"  {name:38s}: {len(covered):3d}/{len(expected):3d}")
    total += len(expected)
assert total == 161, total
print(f"  Overall {total}/{total} (100%)")
PYEOF
echo "=== FULL-PLATFORM E2E SURFACE COVERAGE PASSED (100% GATE MET) ==="
