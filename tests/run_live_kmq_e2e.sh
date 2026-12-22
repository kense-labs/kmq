#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE KMQ_PASSWORD KMQ_NEW_PASSWORD KMQ_JWT_SECRET KMQ_ENCRYPTION_KEY
unset IGGY_ROOT_USERNAME IGGY_ROOT_PASSWORD KMQ_REACTOR

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KMQ_BIN="${KMQ_BIN:-$ROOT/build/kmq}"
RUNS="${RUNS:-3}"

if [[ ! "$RUNS" =~ ^[1-9][0-9]*$ ]]; then
    echo "Expected a positive number of live runs" >&2
    exit 1
fi

if [ ! -x "$KMQ_BIN" ]; then
    echo "FATAL: kmq binary not found at $KMQ_BIN (run make build first)" >&2
    exit 1
fi

echo "=== KMQ Live End-to-End Suite (HTTP + Pure-K TLS 1.3 + TCP 256B VSR + WebSocket VSR + CLI + Chaos, runs=$RUNS) ==="
echo "kmq:  $KMQ_BIN ($("$KMQ_BIN" version))"
echo "curl: $(curl --version | head -n 1)"

run_one() {
    local run_id="$1"
    local http_port https_port tcp_port ws_port
    read -r http_port https_port tcp_port ws_port < <(python3 "$ROOT/tests/loopback_ports.py" allocate 4)
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/kmq-e2e-r${run_id}-XXXXXX")"
    local data_dir="$tmpdir/data"
    local srv_log="$tmpdir/server.log"
    local enc_key="kmq-e2e-master-encryption-key-r${run_id}!"
    local jwt_secret="kmq-e2e-jwt-signing-secret-key-run-${run_id}!!"
    local server_pid=""

    cleanup_run() {
        trap - RETURN EXIT
        if [ -n "${server_pid:-}" ]; then
            kill "$server_pid" 2>/dev/null || true
            wait "$server_pid" 2>/dev/null || true
        fi
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
        python3 "$ROOT/tests/loopback_ports.py" closed "$http_port" "$https_port" "$tcp_port" "$ws_port"
    }
    trap cleanup_run RETURN EXIT

    mkdir -p "$data_dir"
    echo ""
    echo "--- [Run $run_id/$RUNS] http=$http_port https=$https_port tcp=$tcp_port ws=$ws_port ---"

    # 1. CLI doctor & First-Boot Root Credential Guard (MUST refuse start without creds/flag!)
    "$KMQ_BIN" doctor | grep -F >/dev/null "[OK]   XxHash32 & XxHash3_64"
    if "$KMQ_BIN" server --data-dir "$tmpdir/empty-no-creds" --http-port "$http_port" --tcp-port "$tcp_port" --ws-port "$ws_port" >/dev/null 2>&1; then
        echo "FAIL: server started on first boot with empty root credentials!" >&2
        exit 1
    fi
    echo "  [OK] CLI doctor passed & first-boot empty-credential refusal verified"

    # 2. Launch KMQ multi-protocol server (HTTP + Pure-K TLS 1.3 + TCP 256B VSR + WS 256B VSR + Encryption-at-Rest)
    "$KMQ_BIN" server \
        --data-dir "$data_dir" \
        --http-port "$http_port" \
        --https-port "$https_port" \
        --enable-tls \
        --tcp-port "$tcp_port" \
        --ws-port "$ws_port" \
        --with-default-root-credentials \
        --jwt-secret "$jwt_secret" \
        --encryption-key "$enc_key" >"$srv_log" 2>&1 &
    server_pid=$!

    local ca_crt="$data_dir/tls/ca.crt"
    for _ in $(seq 1 80); do
        if [ -f "$ca_crt" ] && curl -sf "http://127.0.0.1:${http_port}/ping" | grep -F >/dev/null "pong"; then
            break
        fi
        sleep 0.05
    done
    curl -sf "http://127.0.0.1:${http_port}/ping" | grep -F >/dev/null "pong" || { cat "$srv_log"; echo "FAIL: HTTP /ping"; exit 1; }
    curl -sf --cacert "$ca_crt" "https://127.0.0.1:${https_port}/ping" | grep -F >/dev/null "pong" || { cat "$srv_log"; echo "FAIL: TLS 1.3 /ping"; exit 1; }
    echo "  [OK] Server booted: HTTP, Pure-K TLS 1.3 HTTPS, TCP VSR, WebSocket VSR ready"

    # 3. Real curl login over verified Pure-K TLS 1.3 HTTPS
    local tls_login
    tls_login="$(curl -sf --cacert "$ca_crt" -X POST "https://127.0.0.1:${https_port}/users/login" \
        -H "Content-Type: application/json" \
        -d '{"username":"iggy","password":"iggy"}')"
    echo "$tls_login" | grep -F >/dev/null '"access_token"' || { echo "FAIL: TLS login: $tls_login"; exit 1; }
    echo "  [OK] Real curl POST /users/login over verified Pure-K TLS 1.3 HTTPS verified"

    # 4. Native KMQ CLI E2E over TCP VSR Binary Protocol
    "$KMQ_BIN" ping --tcp-port "$tcp_port" | grep -F >/dev/null "pong"
    "$KMQ_BIN" stream create --tcp-port "$tcp_port" --name cli-stream | grep -F >/dev/null "created stream"
    "$KMQ_BIN" topic create --tcp-port "$tcp_port" --stream cli-stream --name cli-topic --partitions 2 | grep -F >/dev/null "created topic"
    "$KMQ_BIN" message send --tcp-port "$tcp_port" --stream cli-stream --topic cli-topic --partition-id 0 --payload "hello-from-kmq-cli" | grep -F >/dev/null "sent offset=0"
    "$KMQ_BIN" message poll --tcp-port "$tcp_port" --stream cli-stream --topic cli-topic --partition-id 0 --offset 0 --count 5 | grep -F >/dev/null "hello-from-kmq-cli"
    "$KMQ_BIN" user create --tcp-port "$tcp_port" --name cli-user --new-password "clipass123" | grep -F >/dev/null "created user"
    "$KMQ_BIN" user list --tcp-port "$tcp_port" | grep -F >/dev/null "users_count=2"
    "$KMQ_BIN" user delete --tcp-port "$tcp_port" --name cli-user | grep -F >/dev/null "deleted user"
    "$KMQ_BIN" cg create --tcp-port "$tcp_port" --stream cli-stream --topic cli-topic --name cli-cg | grep -F >/dev/null "created consumer_group"
    "$KMQ_BIN" cg list --tcp-port "$tcp_port" --stream cli-stream --topic cli-topic | grep -F >/dev/null "consumer_groups_count=1"
    "$KMQ_BIN" cg delete --tcp-port "$tcp_port" --stream cli-stream --topic cli-topic --name cli-cg | grep -F >/dev/null "deleted consumer_group"
    "$KMQ_BIN" cluster identity --tcp-port "$tcp_port" | grep -F >/dev/null "cluster_name=kmq-cluster"
    "$KMQ_BIN" cluster members --tcp-port "$tcp_port" | grep -F >/dev/null "members_count=1"
    "$KMQ_BIN" stats --tcp-port "$tcp_port" | grep -F >/dev/null "streams=1"
    echo "  [OK] Native KMQ CLI E2E (ping, stream, topic, message, user, cg, cluster, stats) verified"

    # 5. Comprehensive Python Live E2E: HTTP REST + TCP 256B VSR + WebSocket VSR + Deferred Poll + CG Fencing + Concurrency + Chaos
    python3 - "$http_port" "$https_port" "$tcp_port" "$ws_port" "$ca_crt" "$data_dir" <<'PYEOF'
import base64, concurrent.futures, hashlib, http.client, json, os, socket, ssl, struct, sys, threading, time

http_port, https_port, tcp_port, ws_port = map(int, sys.argv[1:5])
ca_crt, data_dir = sys.argv[5], sys.argv[6]

# --- Helper: HTTP REST client ---
def http_req(method, path, body=None, token=None, use_tls=False):
    hdrs = {"Host": f"127.0.0.1:{https_port if use_tls else http_port}"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    raw = b""
    if body is not None:
        if isinstance(body, (dict, list)):
            raw = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        else:
            raw = body
    if use_tls:
        ctx = ssl.create_default_context(cafile=ca_crt)
        conn = http.client.HTTPSConnection("127.0.0.1", https_port, context=ctx, timeout=15)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=15)
    try:
        conn.request(method, path, body=raw, headers=hdrs)
        r = conn.getresponse()
        data = r.read()
        rh = {k.lower(): v for k, v in r.getheaders()}
        return r.status, rh, data
    finally:
        conn.close()

# --- A. HTTP Auth, JWT Refresh/Revocation, PATs, Users & RBAC ---
assert http_req("GET", "/streams")[0] == 401
st, rh, b = http_req("POST", "/users/login", {"username": "iggy", "password": "iggy"})
assert st == 200 and "iggy-view" in rh
tok1 = json.loads(b)["access_token"]["token"]

# Refresh rotates token & revokes old token immediately!
st, _, b = http_req("POST", "/users/refresh-token", {"token": tok1})
assert st == 200
tok = json.loads(b)["access_token"]["token"]
assert http_req("GET", "/streams", token=tok1)[0] == 401
assert http_req("GET", "/streams", token=tok)[0] == 200

# PAT create -> PAT login -> PAT list -> PAT delete -> login fails
st, _, b = http_req("POST", "/personal-access-tokens", {"name": "e2e-pat"}, token=tok)
assert st == 201
raw_pat = json.loads(b)["token"]
assert raw_pat.startswith("iggy_pat_")
st, _, b = http_req("POST", "/personal-access-tokens/login", {"token": raw_pat})
assert st == 200
pat_jwt = json.loads(b)["access_token"]["token"]
assert http_req("GET", "/personal-access-tokens", token=pat_jwt)[0] == 200
assert http_req("DELETE", "/personal-access-tokens/e2e-pat", token=tok)[0] == 204
assert http_req("POST", "/personal-access-tokens/login", {"token": raw_pat})[0] == 401

# RBAC: create readonly user, verify read allowed & write denied, root protected, deactivate revokes JWT
assert http_req("DELETE", "/users/0", token=tok)[0] == 403
st, _, b = http_req("POST", "/users", {
    "username": "reader_u", "password": "pass123", "status": "active",
    "permissions": {"global": {"read_streams": True, "poll_messages": True}}
}, token=tok)
assert st == 201
reader_id = json.loads(b)["id"]
rtok = json.loads(http_req("POST", "/users/login", {"username": "reader_u", "password": "pass123"})[2])["access_token"]["token"]
assert http_req("GET", "/streams", token=rtok)[0] == 200
assert http_req("POST", "/streams", {"name": "forbidden-s"}, token=rtok)[0] == 403
# Deactivate user -> existing JWT immediately rejected!
assert http_req("PUT", f"/users/{reader_id}", {"status": "inactive"}, token=tok)[0] == 204
assert http_req("GET", "/streams", token=rtok)[0] in (401, 403)
print("  [OK] HTTP Auth, JWT Refresh/Revocation, PATs, Users & RBAC verified")

# --- B. Streams, Topics, Partitions, Pagination, Messages, Offsets, Consumer Groups, Observability ---
assert http_req("POST", "/streams", {"name": "orders"}, token=tok)[0] == 201
assert http_req("POST", "/streams", {"name": "analytics"}, token=tok)[0] == 201
# ListReply pagination (limit=1 -> {"items": [...], "next": "pg1_..."})
st, _, b = http_req("GET", "/streams?limit=1", token=tok)
assert st == 200
pg1 = json.loads(b)
assert len(pg1["items"]) == 1 and pg1["next"].startswith("pg1_")
st, _, b = http_req("GET", f"/streams?limit=1&cursor={pg1['next']}", token=tok)
assert st == 200 and len(json.loads(b)["items"]) == 1

st, _, b = http_req("POST", "/streams/orders/topics", {
    "name": "events", "partitions_count": 3, "compression_algorithm": "none", "replication_factor": 1
}, token=tok)
assert st == 201 and json.loads(b)["partitions_count"] == 3

# Add 1 partition -> 4 partitions, then delete 1 -> 3 partitions
assert http_req("POST", "/streams/orders/topics/events/partitions", {"partitions_count": 1}, token=tok)[0] == 201
assert len(json.loads(http_req("GET", "/streams/orders/topics/events/partitions", token=tok)[2])) == 4
assert http_req("DELETE", "/streams/orders/topics/events/partitions?partitions_count=1", token=tok)[0] == 204
assert len(json.loads(http_req("GET", "/streams/orders/topics/events/partitions", token=tok)[2])) == 3

# Send messages (PartitionId, Balanced, MessagesKey, ack=replicated vs ack=none)
secret_marker = b"ULTRA_SECRET_KMQ_PLAINTEXT_MARKER_8899"
st, rh, b = http_req("POST", "/streams/orders/topics/events/messages?ack=replicated", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [{"id": 100, "payload": base64.b64encode(secret_marker).decode()}]
}, token=tok)
assert st == 201 and rh.get("iggy-durability") == "replicated" and json.loads(b)["base_offset"] == 0

st, rh, _ = http_req("POST", "/streams/orders/topics/events/messages?ack=none", {
    "partitioning": {"kind": "messages_key", "value": base64.b64encode(b"customer-42").decode()},
    "messages": [{"id": 101, "payload": base64.b64encode(b"keyed-event").decode()}]
}, token=tok)
assert st == 202 and rh.get("iggy-durability") == "none"

# Poll over HTTP (auto_commit=true rejected 400, consumer_group rejected 400)
assert http_req("GET", "/streams/orders/topics/events/messages?partition_id=0&kind=offset&value=0&count=10&auto_commit=true", token=tok)[0] == 400
assert http_req("GET", "/streams/orders/topics/events/messages?partition_id=0&consumer_kind=consumer_group&consumer_id=1&kind=offset&value=0&count=10", token=tok)[0] == 400
st, _, b = http_req("GET", "/streams/orders/topics/events/messages?partition_id=0&kind=offset&value=0&count=10", token=tok)
assert st == 200
polled = json.loads(b)
assert polled["count"] == 1 and base64.b64decode(polled["messages"][0]["payload"]) == secret_marker

# Consumer offsets (consumer + external_group for Kafka gateway parity)
assert http_req("PUT", "/streams/orders/topics/events/consumer-offsets", {
    "consumer": {"kind": "external_group", "id": "kafka-grp-1"}, "partition_id": 0, "offset": 0
}, token=tok)[0] == 204
st, _, b = http_req("GET", "/streams/orders/topics/events/consumer-offsets?consumer_kind=external_group&consumer_id=kafka-grp-1&partition_id=0", token=tok)
assert st == 200 and json.loads(b)["stored_offset"] == 0
assert http_req("DELETE", "/streams/orders/topics/events/consumer-offsets/kafka-grp-1?consumer_kind=external_group&partition_id=0", token=tok)[0] == 204
assert http_req("GET", "/streams/orders/topics/events/consumer-offsets?consumer_kind=external_group&consumer_id=kafka-grp-1&partition_id=0", token=tok)[0] == 404

# Observability: /metrics, /stats, /cluster/*, /metadata/changes, /snapshot
assert b"kmq_messages_total" in http_req("GET", "/metrics", token=tok)[2]
assert json.loads(http_req("GET", "/stats", token=tok)[2])["streams_count"] >= 3
assert "nodes" in json.loads(http_req("GET", "/cluster/metadata", token=tok)[2])
assert len(json.loads(http_req("GET", "/metadata/changes?after=0&limit=50", token=tok)[2])["items"]) >= 5
st, _, snap = http_req("POST", "/snapshot", {}, token=tok)
assert st == 200 and len(snap) > 4096 and snap[:16] == b"SQLite format 3\x00"
print("  [OK] HTTP Streams/Topics/Partitions/Pagination/Messages/Offsets/Metrics/Snapshot verified")

# --- C. Concurrent 8-Thread Append Race -> Zero Gaps, Zero Duplicates (Partition 1) ---
def send_batch(i):
    offs = []
    for k in range(5):
        st, _, b = http_req("POST", "/streams/orders/topics/events/messages?ack=replicated", {
            "partitioning": {"kind": "partition_id", "value": "1"},
            "messages": [{"id": i * 100 + k, "payload": base64.b64encode(f"t{i}-m{k}".encode()).decode()}]
        }, token=tok)
        assert st == 201, f"race send failed: {st} {b}"
        offs.append(json.loads(b)["base_offset"])
    return offs

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    all_offs = sorted(o for sub in ex.map(send_batch, range(8)) for o in sub)
assert all_offs == list(range(40)), f"CONCURRENT OFFSET GAP/DUP: {all_offs}"
print("  [OK] 8-thread concurrent append race (40 msgs -> strictly contiguous offsets 0..39) verified")

# --- D. Live TCP 256-Byte VSR Binary Protocol: Auth, CG Cooperative Rebalance & Fencing, Deferred Poll + Cancel ---
def vsr_req_frame(op, cmd_code, body, client_lo=1, req_num=0, session=0, owner_gen=0):
    hdr = bytearray(256)
    struct.pack_into("<I", hdr, 48, 256 + len(body))
    hdr[60] = 5 # Command::Request
    struct.pack_into("<Q", hdr, 128, client_lo)
    struct.pack_into("<Q", hdr, 168, req_num)
    hdr[176] = op
    struct.pack_into("<Q", hdr, 184, session)
    struct.pack_into("<I", hdr, 196, cmd_code)
    struct.pack_into("<Q", hdr, 208, owner_gen)
    return bytes(hdr) + body

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        ch = sock.recv(n - len(buf))
        if not ch: raise EOFError("socket closed")
        buf.extend(ch)
    return bytes(buf)

def vsr_call(sock, op, cmd_code, body, client_lo=1, req_num=0, session=0, owner_gen=0):
    sock.sendall(vsr_req_frame(op, cmd_code, body, client_lo, req_num, session, owner_gen))
    rh = recv_exact(sock, 256)
    cmd = rh[60]
    sz = struct.unpack_from("<I", rh, 48)[0]
    rb = recv_exact(sock, sz - 256) if sz > 256 else b""
    status = struct.unpack_from("<I", rh, 216)[0]
    if cmd == 13: # Eviction
        return ("evict", rh[255], b"")
    # Result-framed ops: 1, 128..152, 161, 162
    if op == 1 or (128 <= op <= 152) or op in (161, 162):
        ecnt = struct.unpack_from("<I", rb, 0)[0]
        if ecnt == 0:
            return ("ok", 0, rb[4:])
        return ("err", struct.unpack_from("<I", rb, 8)[0], b"")
    return ("ok" if status == 0 else "err", status, rb)

def wire_name(s: str) -> bytes:
    b = s.encode()
    return bytes([len(b)]) + b

def wire_id_str(s: str) -> bytes:
    return b"\x02" + wire_name(s)

def wire_id_num(n: int) -> bytes:
    return b"\x01\x04" + struct.pack("<I", n)

def tcp_login(client_lo):
    s = socket.create_connection(("127.0.0.1", tcp_port), timeout=10)
    kind, code, pay = vsr_call(s, 1, 40, wire_name("iggy") + wire_name("iggy"), client_lo=client_lo)
    assert kind == "ok" and code == 0 and len(pay) >= 32
    uid, sess = struct.unpack_from("<IQ", pay, 0)
    return s, sess

sA, sessA = tcp_login(1001)
sB, sessB = tcp_login(1002)

# Retired code 205 rejected
kind, code, _ = vsr_call(sA, 2, 205, b"", client_lo=1001, session=sessA)
assert kind == "err" and code == 3

# Create CG over TCP VSR (op 139, cmd 602) on orders/events (3 partitions)
cg_body = wire_id_str("orders") + wire_id_str("events") + wire_name("live-cg")
kind, code, pay = vsr_call(sA, 139, 602, cg_body, client_lo=1001, req_num=1, session=sessA)
assert kind == "ok"
gid = struct.unpack_from("<I", pay, 0)[0]

# Client A joins CG -> syncs gen=2, owns all 3 partitions [0,1,2]
jbody = wire_id_str("orders") + wire_id_str("events") + wire_id_num(gid)
assert vsr_call(sA, 148, 604, jbody, client_lo=1001, req_num=2, session=sessA)[0] == "ok"
_, _, spA1 = vsr_call(sA, 2, 606, jbody, client_lo=1001, session=sessA)
genA1, stateA1, acntA1 = struct.unpack_from("<IBI", spA1, 0)
assert genA1 == 2 and acntA1 == 3

# Client B joins CG -> gen=3 cooperative rebalance! Client A stale gen=2 poll MUST be fenced (5006)!
assert vsr_call(sB, 148, 604, jbody, client_lo=1002, req_num=1, session=sessB)[0] == "ok"
poll_stale = b"\x02" + wire_id_num(gid) + wire_id_str("orders") + wire_id_str("events") + struct.pack("<IBQIB", 0, 1, 0, 5, 0)
kind, code, _ = vsr_call(sA, 2, 100, poll_stale, client_lo=1001, session=sessA, owner_gen=genA1)
assert kind == "err" and code == 5006, f"expected stale CG generation 5006, got {kind} {code}"

# Client A & B sync -> disjoint partition sets covering all 3 partitions!
_, _, spA2 = vsr_call(sA, 2, 606, jbody, client_lo=1001, session=sessA)
_, _, spB2 = vsr_call(sB, 2, 606, jbody, client_lo=1002, session=sessB)
genA2, _, acA2 = struct.unpack_from("<IBI", spA2, 0)
genB2, _, acB2 = struct.unpack_from("<IBI", spB2, 0)
partsA = set(struct.unpack_from(f"<{acA2}I", spA2, 9))
partsB = set(struct.unpack_from(f"<{acB2}I", spB2, 9))
assert genA2 == genB2 == 3 and partsA.isdisjoint(partsB) and (partsA | partsB) == {0, 1, 2}

# Live Deferred Polling (BDD Scenario 1: Wake on Send + On-Read Commit; Scenario 4: Cancel!)
assert http_req("POST", "/streams/orders/topics", {
    "name": "deferred", "partitions_count": 1, "compression_algorithm": "none", "replication_factor": 1
}, token=tok)[0] == 201
defer_tok1 = struct.pack("<QQ", 0xAAAA, 0xBBBB)
dpoll_body = (
    b"\x01" + wire_id_num(77) + wire_id_str("orders") + wire_id_str("deferred") +
    struct.pack("<IBQIBIII16sBQ", 0, 1, 0, 10, 0, 3000, 1, 65536, defer_tok1, 1, 0)
)
res_holder = []
t0 = time.monotonic()
def run_deferred_wake():
    res_holder.append(vsr_call(sA, 2, 106, dpoll_body, client_lo=1001, session=sessA))
th = threading.Thread(target=run_deferred_wake)
th.start()
time.sleep(0.15)
# Send a message to orders/deferred partition 0 via HTTP -> MUST wake parked TCP deferred poll immediately!
assert http_req("POST", "/streams/orders/topics/deferred/messages?ack=replicated", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [{"id": 555, "payload": base64.b64encode(b"woke-deferred-poll").decode()}]
}, token=tok)[0] == 201
th.join(timeout=5)
elapsed = time.monotonic() - t0
assert res_holder and res_holder[0][0] == "ok" and elapsed < 1.5, f"deferred wake failed: {elapsed}s {res_holder}"
dp_pay = res_holder[0][2]
dp_cnt = struct.unpack_from("<I", dp_pay, 36)[0]
assert dp_cnt == 1 and b"woke-deferred-poll" in dp_pay

# Deferred Cancel (BDD Scenario 4: CANCEL_DEFERRED_REQUEST aborts without committing!)
defer_tok2 = struct.pack("<QQ", 0xCCCC, 0xDDDD)
dpoll_cancel = (
    b"\x01" + wire_id_num(88) + wire_id_str("orders") + wire_id_str("deferred") +
    struct.pack("<IBQIBIII16sBQ", 0, 1, 1, 10, 1, 4000, 1, 65536, defer_tok2, 1, 1)
)
res_cancel = []
tc0 = time.monotonic()
th2 = threading.Thread(target=lambda: res_cancel.append(vsr_call(sA, 2, 106, dpoll_cancel, client_lo=1001, session=sessA)))
th2.start()
time.sleep(0.12)
assert vsr_call(sB, 2, 108, defer_tok2, client_lo=1002, session=sessB)[0] == "ok"
th2.join(timeout=5)
assert res_cancel and res_cancel[0][0] == "ok" and (time.monotonic() - tc0) < 1.5
assert struct.unpack_from("<I", res_cancel[0][2], 36)[0] == 0
# Cancelled deferred poll MUST NOT have committed offset for consumer 88!
assert http_req("GET", "/streams/orders/topics/deferred/consumer-offsets?consumer_id=88&partition_id=0", token=tok)[0] == 404

sB.close()
time.sleep(0.15)
# After sB disconnects, sA automatically regains all 3 partitions!
_, _, spA3 = vsr_call(sA, 2, 606, jbody, client_lo=1001, session=sessA)
genA3, _, acA3 = struct.unpack_from("<IBI", spA3, 0)
assert genA3 == 4 and acA3 == 3

# Newly wired binary VSR commands: GET_PARTITIONS (404), GET_METADATA_CHANGES (17), FETCH_MESSAGES (109), GET_USERS (32)
k_gp, st_gp, p_gp = vsr_call(sA, 2, 404, wire_id_str("orders") + wire_id_str("events"), client_lo=1001, session=sessA)
assert k_gp == "ok" and struct.unpack_from("<I", p_gp, 0)[0] == 3
k_mc, _, p_mc = vsr_call(sA, 2, 17, struct.pack("<QI", 0, 50), client_lo=1001, session=sessA)
assert k_mc == "ok" and struct.unpack_from("<I", p_mc, 0)[0] >= 3
k_fm, _, p_fm = vsr_call(sA, 2, 109, wire_id_str("orders") + wire_id_str("deferred") + struct.pack("<IBQ", 0, 1, 0), client_lo=1001, session=sessA)
assert k_fm == "ok" and b"woke-deferred-poll" in p_fm
k_gu, _, p_gu = vsr_call(sA, 2, 32, b"", client_lo=1001, session=sessA)
assert k_gu == "ok" and struct.unpack_from("<I", p_gu, 1)[0] >= 1

sA.close()
print("  [OK] Live TCP 256B VSR (Auth, CG Rebalance + Stale Fencing, Deferred Wake/Cancel, Partitions/MetaChanges/Fetch/Users) verified")

# --- E. Live WebSocket 256B VSR Binary Transport (:8092) ---
ws = socket.create_connection(("127.0.0.1", ws_port), timeout=10)
ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
ws.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ws_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
hs = b""
while b"\r\n\r\n" not in hs:
    hs += ws.recv(4096)
assert b"101 Switching Protocols" in hs and b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in hs

def ws_send_masked(sock, opcode, payload):
    mask = b"\x37\xfa\x21\x3d"
    hdr = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126: hdr.append(0x80 | n)
    elif n <= 65535: hdr.append(0x80 | 126); hdr.extend(struct.pack("!H", n))
    else: hdr.append(0x80 | 127); hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(hdr) + masked)

def ws_recv_frame(sock):
    b0, b1 = recv_exact(sock, 2)
    plen = b1 & 0x7F
    if plen == 126: plen = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif plen == 127: plen = struct.unpack("!Q", recv_exact(sock, 8))[0]
    return b0 & 0x0F, recv_exact(sock, plen)

# WS Binary VSR PING
ws_send_masked(ws, 0x2, vsr_req_frame(2, 1, b"", client_lo=2001))
op_r, pay_r = ws_recv_frame(ws)
assert op_r == 0x2 and len(pay_r) == 256 and pay_r[60] == 8 and struct.unpack_from("<I", pay_r, 216)[0] == 0
# WS PING -> PONG
ws_send_masked(ws, 0x9, b"hi-ws")
op_p, pay_p = ws_recv_frame(ws)
assert op_p == 0xA and pay_p == b"hi-ws"
ws.close()
print("  [OK] Live WebSocket 256B VSR Binary Transport (RFC 6455 handshake, masked VSR frame, WS PING/PONG) verified")

# --- F. Zero-Plaintext-On-Disk & Live Bitrot Detection Chaos ---
log_files = []
for r, _, files in os.walk(os.path.join(data_dir, "streams")):
    for fn in files:
        if fn.endswith(".log"):
            p = os.path.join(r, fn)
            raw = open(p, "rb").read()
            assert secret_marker not in raw, f"PLAINTEXT LEAKED ON DISK in {p}!"
            if len(raw) > 0:
                log_files.append(p)
assert len(log_files) >= 3

# Corrupt partition 0 of orders/events -> live GET /messages MUST reject cleanly!
target_log = os.path.join(data_dir, "streams", "2", "topics", "1", "partitions", "0", "00000000000000000000.log")
orig_bytes = open(target_log, "rb").read()
corrupt_bytes = bytearray(orig_bytes)
corrupt_bytes[-5] ^= 0xFF
open(target_log, "wb").write(corrupt_bytes)
st, _, err_b = http_req("GET", "/streams/orders/topics/events/messages?partition_id=0&kind=offset&value=0&count=10", token=tok)
assert st == 400, f"expected bitrot rejection 400, got {st} {err_b}"
# Restore intact log -> readable again!
open(target_log, "wb").write(orig_bytes)
st, _, ok_b = http_req("GET", "/streams/orders/topics/events/messages?partition_id=0&kind=offset&value=0&count=10", token=tok)
assert st == 200 and base64.b64decode(json.loads(ok_b)["messages"][0]["payload"]) == secret_marker
print("  [OK] Zero-plaintext encryption-at-rest + Live bitrot detection & rejection verified")
PYEOF

    # 6. Server Restart Persistence Check
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    server_pid=""

    "$KMQ_BIN" server \
        --data-dir "$data_dir" \
        --http-port "$http_port" \
        --tcp-port "$tcp_port" \
        --ws-port "$ws_port" \
        --jwt-secret "$jwt_secret" \
        --encryption-key "$enc_key" >"$srv_log" 2>&1 &
    server_pid=$!
    for _ in $(seq 1 50); do
        if curl -sf "http://127.0.0.1:${http_port}/ping" | grep -F >/dev/null "pong"; then break; fi
        sleep 0.05
    done
    "$KMQ_BIN" message poll --tcp-port "$tcp_port" --stream cli-stream --topic cli-topic --partition-id 0 --offset 0 --count 5 | grep -F >/dev/null "hello-from-kmq-cli"
    echo "  [OK] Server restart persistence verified (encrypted segments + SQLite WAL metadata intact)"

    echo "=== [Run $run_id/$RUNS] PASS ==="
}

for r in $(seq 1 "$RUNS"); do
    run_one "$r"
done

echo ""
echo "ALL $RUNS LIVE E2E RUNS PASSED (HTTP + Pure-K TLS 1.3 + TCP 256B VSR + WebSocket VSR + CLI + Deferred Poll + CG Fencing + Chaos)!"
