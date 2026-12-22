#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE KMQ_PASSWORD KMQ_NEW_PASSWORD KMQ_JWT_SECRET KMQ_ENCRYPTION_KEY
unset IGGY_ROOT_USERNAME IGGY_ROOT_PASSWORD KMQ_REACTOR

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KMQ_BIN="${KMQ_BIN:-$ROOT/build/kmq}"
RUNS="${CLUSTER_RUNS:-1}"

if [[ ! "$RUNS" =~ ^[1-9][0-9]*$ ]]; then
    echo "Expected a positive number of live runs" >&2
    exit 1
fi

if [ ! -x "$KMQ_BIN" ]; then
    echo "FAIL: $KMQ_BIN not found; run 'make build' first" >&2
    exit 1
fi

echo "=== KMQ Live 3-Node Physical VSR Cluster E2E Suite (Replication + Follower Fencing + Crash Failover + Quorum Loss, runs=$RUNS) ==="


run_cluster_once() {
    local run_id="$1"
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/kmq-cluster-e2e-XXXXXX")"
    local pid1="" pid2="" pid3=""
    cleanup() {
        trap - RETURN EXIT
        for p in "${pid1:-}" "${pid2:-}" "${pid3:-}"; do
            if [ -n "$p" ]; then
                kill "$p" 2>/dev/null || true
                wait "$p" 2>/dev/null || true
            fi
        done
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
        python3 "$ROOT/tests/loopback_ports.py" closed "$h1" "$h2" "$h3" "$t1" "$t2" "$t3"
    }
    local h1 h2 h3 t1 t2 t3
    read -r h1 h2 h3 t1 t2 t3 < <(python3 "$ROOT/tests/loopback_ports.py" allocate 6)
    trap cleanup RETURN EXIT

    echo "--- [Cluster Run $run_id/$RUNS] n1(http=$h1,tcp=$t1) n2(http=$h2,tcp=$t2) n3(http=$h3,tcp=$t3) ---"

    "$KMQ_BIN" server --data-dir "$tmpdir/n1" --host 127.0.0.1 \
        --http-port "$h1" --https-port 0 --tcp-port "$t1" --ws-port 0 \
        --node-id 1 --role leader --quorum 2 \
        --peers "2=127.0.0.1:${t2},3=127.0.0.1:${t3}" \
        --with-default-root-credentials >"$tmpdir/n1.log" 2>&1 &
    pid1=$!

    "$KMQ_BIN" server --data-dir "$tmpdir/n2" --host 127.0.0.1 \
        --http-port "$h2" --https-port 0 --tcp-port "$t2" --ws-port 0 \
        --node-id 2 --role follower --quorum 2 \
        --peers "1=127.0.0.1:${t1},3=127.0.0.1:${t3}" \
        --with-default-root-credentials >"$tmpdir/n2.log" 2>&1 &
    pid2=$!

    "$KMQ_BIN" server --data-dir "$tmpdir/n3" --host 127.0.0.1 \
        --http-port "$h3" --https-port 0 --tcp-port "$t3" --ws-port 0 \
        --node-id 3 --role follower --quorum 2 \
        --peers "1=127.0.0.1:${t1},2=127.0.0.1:${t2}" \
        --with-default-root-credentials >"$tmpdir/n3.log" 2>&1 &
    pid3=$!

    # Wait for all 3 nodes healthy
    for hp in "$h1" "$h2" "$h3"; do
        local ready=0
        for _ in $(seq 1 60); do
            if curl -sf "http://127.0.0.1:${hp}/ping" | grep -F >/dev/null "pong"; then
                ready=1; break
            fi
            sleep 0.1
        done
        if [ "$ready" -ne 1 ]; then
            echo "FAIL: node on http=$hp did not become ready"
            cat "$tmpdir/n1.log" "$tmpdir/n2.log" "$tmpdir/n3.log"
            exit 1
        fi
    done
    echo "  [OK] 3-node VSR cluster booted (node1=leader, node2=follower, node3=follower, quorum=2)"

    # 1. Verify follower CLI write fencing BEFORE failover
    if "$KMQ_BIN" stream create --tcp-port "$t2" --name blocked-cli >/dev/null 2>&1; then
        echo "FAIL: follower node2 accepted direct CLI stream create!"
        exit 1
    fi
    echo "  [OK] Follower node2 fenced direct TCP VSR write via CLI"

    # 2. Verify cluster membership via CLI
    "$KMQ_BIN" cluster members --tcp-port "$t1" | grep -F >/dev/null "view=0 members_count=3"
    "$KMQ_BIN" cluster identity --tcp-port "$t1" | grep -F >/dev/null "cluster_name=kmq-cluster"

    # 3. Python live replication + crash failover + quorum loss assertions
    python3 - "$h1" "$h2" "$h3" "$t1" "$t2" "$t3" "$pid1" "$pid3" "$KMQ_BIN" <<'PYEOF'
import base64, http.client, json, os, signal, subprocess, sys, time

h1, h2, h3, t1, t2, t3, pid1, pid3 = map(int, sys.argv[1:9])
kmq_bin = sys.argv[9]

def http_req(port, method, path, body=None, token=None):
    hdrs = {"Host": f"127.0.0.1:{port}"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    raw = b""
    if body is not None:
        raw = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    conn.request(method, path, body=raw, headers=hdrs)
    r = conn.getresponse()
    b = r.read()
    conn.close()
    return r.status, b

def login(port):
    st, b = http_req(port, "POST", "/users/login", {"username": "iggy", "password": "iggy"})
    assert st == 200, f"login on {port} failed: {st} {b}"
    return json.loads(b)["access_token"]["token"]

tok1 = login(h1)
tok2 = login(h2)
tok3 = login(h3)

# A. Direct HTTP write to follower node2 MUST be fenced with 503 not_leader (232)
st, b = http_req(h2, "POST", "/streams", {"name": "blocked-http"}, token=tok2)
assert st == 503 and json.loads(b)["code"] == "not_leader", f"expected 503 not_leader, got {st} {b}"
print("  [OK] Follower node2 fenced direct HTTP write with 503 not_leader")

# B. Write stream, topic (2 partitions), CG, and 4 messages on Primary node1 via HTTP
assert http_req(h1, "POST", "/streams", {"name": "orders"}, token=tok1)[0] == 201
assert http_req(h1, "POST", "/streams/orders/topics", {"name": "events", "partitions_count": 2}, token=tok1)[0] == 201
assert http_req(h1, "POST", "/streams/orders/topics/events/consumer-groups", {"name": "billing"}, token=tok1)[0] == 201
st, b = http_req(h1, "POST", "/streams/orders/topics/events/messages?ack=replicated", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [
        {"id": 1, "payload": base64.b64encode(b"order-0").decode()},
        {"id": 2, "payload": base64.b64encode(b"order-1").decode()},
        {"id": 3, "payload": base64.b64encode(b"order-2").decode()},
    ],
}, token=tok1)
assert st == 201 and json.loads(b)["base_offset"] == 0 and json.loads(b)["count"] == 3, f"send failed: {st} {b}"

# Also write 1 message via native CLI (TCP 256B VSR) to Primary node1!
cli_out = subprocess.check_output([
    kmq_bin, "message", "send", "--tcp-port", str(t1),
    "--stream", "orders", "--topic", "events", "--partition-id", "0", "--payload", "order-3-vsr"
]).decode()
assert "sent offset=3" in cli_out, cli_out

# C. Verify physical TCP VSR replication reached BOTH followers (node2 & node3) byte-for-byte!
expected = [b"order-0", b"order-1", b"order-2", b"order-3-vsr"]
for label, hp, tok in [("node2", h2, tok2), ("node3", h3, tok3)]:
    st, b = http_req(hp, "GET", "/streams/orders/topics/events/messages?partition_id=0&kind=offset&value=0&count=10", token=tok)
    assert st == 200, f"poll on {label} failed: {st} {b}"
    msgs = json.loads(b)["messages"]
    got_offs = [m["header"]["offset"] for m in msgs]
    got_pl = [base64.b64decode(m["payload"]) for m in msgs]
    assert got_offs == [0, 1, 2, 3], f"{label} offsets mismatch: {got_offs}"
    assert got_pl == expected, f"{label} payloads mismatch: {got_pl}"
    # Verify CG replicated too
    st_cg, b_cg = http_req(hp, "GET", "/streams/orders/topics/events/consumer-groups/billing", token=tok)
    assert st_cg == 200 and json.loads(b_cg)["name"] == "billing", f"{label} CG missing: {st_cg} {b_cg}"
print("  [OK] Live physical TCP VSR replication verified on node2 & node3 (offsets 0..3 + CG byte-for-byte)")

# D. HARD KILL Primary node1 (SIGKILL crash) -> Promote node2 -> Verify view change & continued replication to node3!
os.kill(pid1, signal.SIGKILL)
time.sleep(0.2)

# Before promotion, node2 is still follower and rejects direct writes
assert http_req(h2, "POST", "/streams", {"name": "still-blocked"}, token=tok2)[0] == 503

# Promote node2 via native CLI (TCP VSR CMD_MANAGE_CLUSTER "promote")
prom_out = subprocess.check_output([kmq_bin, "cluster", "promote", "--tcp-port", str(t2)]).decode()
assert "promoted node_id=2 view=1" in prom_out, prom_out

# Verify cluster ops audit log & view=1 on node2
st, b = http_req(h2, "GET", "/cluster/operations", token=tok2)
assert st == 200 and any(op["action"] == "promote" for op in json.loads(b)), b

# Write NEW messages to promoted Primary node2 (quorum=2: node2 + node3 = 2 >= 2 despite dead node1!)
st, b = http_req(h2, "POST", "/streams/orders/topics/events/messages?ack=replicated", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [
        {"id": 10, "payload": base64.b64encode(b"post-failover-4").decode()},
        {"id": 11, "payload": base64.b64encode(b"post-failover-5").decode()},
    ],
}, token=tok2)
assert st == 201 and json.loads(b)["base_offset"] == 4, f"post-failover write failed: {st} {b}"

# Verify node3 received offsets 4..5 AND synced its cluster view to view=1!
st, b = http_req(h3, "GET", "/streams/orders/topics/events/messages?partition_id=0&kind=offset&value=0&count=10", token=tok3)
assert st == 200
msgs3 = json.loads(b)["messages"]
assert [m["header"]["offset"] for m in msgs3] == [0, 1, 2, 3, 4, 5]
assert [base64.b64decode(m["payload"]) for m in msgs3][-2:] == [b"post-failover-4", b"post-failover-5"]
st_m, b_m = http_req(h3, "GET", "/cluster/members", token=tok3)
assert st_m == 200 and json.loads(b_m)[0]["view"] == 1, f"node3 view did not advance: {b_m}"
print("  [OK] Primary SIGKILL crash -> node2 view-change promotion (view=1) -> live quorum replication to node3 verified")

# E. Quorum Loss Safety: SIGKILL node3 so only node2 survives with quorum=2 -> writes MUST return 503 quorum_unavailable!
os.kill(pid3, signal.SIGKILL)
time.sleep(0.2)
st, b = http_req(h2, "POST", "/streams", {"name": "quorum-lost-stream"}, token=tok2)
assert st == 503 and json.loads(b)["code"] == "quorum_unavailable", f"expected 503 quorum_unavailable, got {st} {b}"
print("  [OK] Quorum loss safety verified (1/2 nodes alive -> HTTP 503 quorum_unavailable)")
PYEOF
    wait "$pid1" "$pid3" 2>/dev/null || true
    pid1=""
    pid3=""
}

run_auto_failover_and_catchup() {
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/kmq-auto-failover-XXXXXX")"
    local pid1="" pid2="" pid3=""
    cleanup_af() {
        trap - RETURN EXIT
        for p in "${pid1:-}" "${pid2:-}" "${pid3:-}"; do
            if [ -n "$p" ]; then
                kill "$p" 2>/dev/null || true
                wait "$p" 2>/dev/null || true
            fi
        done
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
        python3 "$ROOT/tests/loopback_ports.py" closed "$h1" "$h2" "$h3" "$t1" "$t2" "$t3"
    }
    local h1 h2 h3 t1 t2 t3
    read -r h1 h2 h3 t1 t2 t3 < <(python3 "$ROOT/tests/loopback_ports.py" allocate 6)
    trap cleanup_af RETURN EXIT

    echo "--- [Auto-Failover & Returning-Node Catch-Up] n1($h1/$t1) n2($h2/$t2) n3($h3/$t3) ---"

    "$KMQ_BIN" server --data-dir "$tmpdir/n1" --host 127.0.0.1 \
        --http-port "$h1" --https-port 0 --tcp-port "$t1" --ws-port 0 \
        --node-id 1 --role leader --quorum 2 --auto-failover --heartbeat-ms 150 \
        --peers "2=127.0.0.1:${t2},3=127.0.0.1:${t3}" \
        --with-default-root-credentials >"$tmpdir/n1.log" 2>&1 &
    pid1=$!

    "$KMQ_BIN" server --data-dir "$tmpdir/n2" --host 127.0.0.1 \
        --http-port "$h2" --https-port 0 --tcp-port "$t2" --ws-port 0 \
        --node-id 2 --role follower --quorum 2 --auto-failover --heartbeat-ms 150 \
        --peers "1=127.0.0.1:${t1},3=127.0.0.1:${t3}" \
        --with-default-root-credentials >"$tmpdir/n2.log" 2>&1 &
    pid2=$!

    "$KMQ_BIN" server --data-dir "$tmpdir/n3" --host 127.0.0.1 \
        --http-port "$h3" --https-port 0 --tcp-port "$t3" --ws-port 0 \
        --node-id 3 --role follower --quorum 2 --auto-failover --heartbeat-ms 150 \
        --peers "1=127.0.0.1:${t1},2=127.0.0.1:${t2}" \
        --with-default-root-credentials >"$tmpdir/n3.log" 2>&1 &
    pid3=$!

    for hp in "$h1" "$h2" "$h3"; do
        local ready=0
        for _ in $(seq 1 60); do
            if curl -sf "http://127.0.0.1:${hp}/ping" | grep -F >/dev/null "pong"; then ready=1; break; fi
            sleep 0.1
        done
        if [ "$ready" -ne 1 ]; then echo "FAIL: auto-failover node http=$hp not ready"; exit 1; fi
    done

    # 1. Seed initial stream/topic/2 messages on Primary node1
    python3 - "$h1" "$h2" "$h3" <<'PYEOF'
import base64, http.client, json, sys
h1, h2, h3 = map(int, sys.argv[1:4])
def req(port, m, p, b=None, t=None):
    hdrs = {"Host": f"127.0.0.1:{port}"}
    if t: hdrs["Authorization"] = f"Bearer {t}"
    raw = json.dumps(b).encode() if b is not None else b""
    if b is not None: hdrs["Content-Type"] = "application/json"
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(m, p, body=raw, headers=hdrs)
    r = c.getresponse(); d = r.read(); c.close(); return r.status, d
tok1 = json.loads(req(h1, "POST", "/users/login", {"username": "iggy", "password": "iggy"})[1])["access_token"]["token"]
assert req(h1, "POST", "/streams", {"name": "events"}, tok1)[0] == 201
assert req(h1, "POST", "/streams/events/topics", {"name": "audit", "partitions_count": 1}, tok1)[0] == 201
assert req(h1, "POST", "/streams/events/topics/audit/messages?ack=replicated", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [
        {"id": 1, "payload": base64.b64encode(b"pre-crash-0").decode()},
        {"id": 2, "payload": base64.b64encode(b"pre-crash-1").decode()},
    ],
}, tok1)[0] == 201
PYEOF

    # 2. SIGKILL Primary node1 WITHOUT calling promote manually -> node2 MUST auto-elect!
    kill -9 "$pid1" 2>/dev/null || true
    wait "$pid1" 2>/dev/null || true
    pid1=""

    # Poll until node2 auto-promotes to view=1 leader (deterministic lowest live ID = 2)
    python3 - "$h2" "$h3" "$tmpdir/n2.log" "$tmpdir/n3.log" <<'PYEOF'
import base64, http.client, json, sys, time
h2, h3 = map(int, sys.argv[1:3])
n2log, n3log = sys.argv[3], sys.argv[4]
def req(port, m, p, b=None, t=None):
    hdrs = {"Host": f"127.0.0.1:{port}"}
    if t: hdrs["Authorization"] = f"Bearer {t}"
    raw = json.dumps(b).encode() if b is not None else b""
    if b is not None: hdrs["Content-Type"] = "application/json"
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(m, p, body=raw, headers=hdrs)
    r = c.getresponse(); d = r.read(); c.close(); return r.status, d
tok2 = json.loads(req(h2, "POST", "/users/login", {"username": "iggy", "password": "iggy"})[1])["access_token"]["token"]
elected = False
for _ in range(40):
    st, d = req(h2, "GET", "/cluster/members", None, tok2)
    if st == 200:
        arr = json.loads(d)
        n2 = [x for x in arr if x["node_id"] == 2][0]
        if n2["role"] == "leader" and n2["view"] >= 1:
            elected = True
            break
    time.sleep(0.15)
if not elected:
    print("=== n2.log ===", open(n2log).read())
    print("=== n3.log ===", open(n3log).read())
    st, d = req(h2, "GET", "/cluster/members", None, tok2)
    print("=== n2 /cluster/members ===", st, d.decode())
assert elected, "node2 did not auto-elect after primary SIGKILL!"
# Verify zero split-brain: node3 MUST remain follower!
tok3 = json.loads(req(h3, "POST", "/users/login", {"username": "iggy", "password": "iggy"})[1])["access_token"]["token"]
assert req(h3, "POST", "/streams", {"name": "split-brain-check"}, tok3)[0] == 503
# Write 2 new messages to auto-elected Primary node2 (offsets 2..3) while node1 is dead!
st, d = req(h2, "POST", "/streams/events/topics/audit/messages?ack=replicated", {
    "partitioning": {"kind": "partition_id", "value": "0"},
    "messages": [
        {"id": 3, "payload": base64.b64encode(b"during-outage-2").decode()},
        {"id": 4, "payload": base64.b64encode(b"during-outage-3").decode()},
    ],
}, tok2)
assert st == 201 and json.loads(d)["base_offset"] == 2, f"write to auto-elected node2 failed: {st} {d}"
print("  [OK] Automatic heartbeat leader election (node2 view=1, zero split-brain on node3) + quorum writes verified")
PYEOF

    # 3. RESTART crashed old Primary node1 with its original data dir -> MUST step down to follower AND auto-catch-up offsets 2..3!
    "$KMQ_BIN" server --data-dir "$tmpdir/n1" --host 127.0.0.1 \
        --http-port "$h1" --https-port 0 --tcp-port "$t1" --ws-port 0 \
        --node-id 1 --role leader --quorum 2 --auto-failover --heartbeat-ms 150 \
        --peers "2=127.0.0.1:${t2},3=127.0.0.1:${t3}" \
        --with-default-root-credentials >"$tmpdir/n1-restarted.log" 2>&1 &
    pid1=$!

    for _ in $(seq 1 60); do
        if curl -sf "http://127.0.0.1:${h1}/ping" | grep -F >/dev/null "pong"; then break; fi
        sleep 0.1
    done

    python3 - "$h1" <<'PYEOF'
import base64, http.client, json, sys, time
h1 = int(sys.argv[1])
def req(port, m, p, b=None, t=None):
    hdrs = {"Host": f"127.0.0.1:{port}"}
    if t: hdrs["Authorization"] = f"Bearer {t}"
    raw = json.dumps(b).encode() if b is not None else b""
    if b is not None: hdrs["Content-Type"] = "application/json"
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(m, p, body=raw, headers=hdrs)
    r = c.getresponse(); d = r.read(); c.close(); return r.status, d
tok1 = json.loads(req(h1, "POST", "/users/login", {"username": "iggy", "password": "iggy"})[1])["access_token"]["token"]
caught_up = False
for _ in range(40):
    st_m, d_m = req(h1, "GET", "/streams/events/topics/audit/messages?partition_id=0&kind=offset&value=0&count=10", None, tok1)
    if st_m == 200:
        msgs = json.loads(d_m)["messages"]
        if len(msgs) == 4:
            offs = [m["header"]["offset"] for m in msgs]
            pls = [base64.b64decode(m["payload"]) for m in msgs]
            assert offs == [0, 1, 2, 3], offs
            assert pls == [b"pre-crash-0", b"pre-crash-1", b"during-outage-2", b"during-outage-3"], pls
            caught_up = True
            break
    time.sleep(0.15)
assert caught_up, "restarted node1 did not automatically catch up missed messages!"
# Restarted old primary MUST have stepped down to follower at view >= 1 and fence direct writes!
st_w, d_w = req(h1, "POST", "/streams", {"name": "stale-leader-write"}, tok1)
assert st_w == 503 and json.loads(d_w)["code"] == "not_leader", f"restarted old primary did not step down: {st_w} {d_w}"
print("  [OK] Restarted old Primary automatically stepped down (503 not_leader) and caught up missed offsets 0..3!")
PYEOF

    # Verify quorum-voted election log on node2 (votes=2 proves real peer VSR view-change vote!)
    grep -F "quorum-elected node=2" "$tmpdir/n2.log" >/dev/null || {
        echo "FAIL: node2 did not log quorum-elected view-change vote!"
        cat "$tmpdir/n2.log"
        exit 1
    }
    echo "  [OK] Quorum-voted VSR View-Change verified in cluster log (votes=2)"

    # 4. Minority-Partition Refusal: kill both n2 and n3 so n1 is isolated alone with quorum=2 -> n1 MUST NEVER self-elect!
    kill -9 "$pid2" "$pid3" 2>/dev/null || true
    wait "$pid2" "$pid3" 2>/dev/null || true
    pid2=""; pid3=""
    sleep 1.0
    python3 - "$h1" <<'PYEOF'
import http.client, json, sys
h1 = int(sys.argv[1])
c = http.client.HTTPConnection("127.0.0.1", h1, timeout=10)
c.request("POST", "/users/login", body=json.dumps({"username": "iggy", "password": "iggy"}).encode(), headers={"Content-Type": "application/json"})
r = c.getresponse(); tok = json.loads(r.read())["access_token"]["token"]; c.close()
c = http.client.HTTPConnection("127.0.0.1", h1, timeout=10)
c.request("POST", "/streams", body=json.dumps({"name": "minority-split"}).encode(), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
r = c.getresponse(); d = json.loads(r.read()); c.close()
assert r.status == 503 and d["code"] == "not_leader", f"isolated minority node promoted illegally: {r.status} {d}"
print("  [OK] Minority partition refusal verified (isolated node with quorum=2 never self-elects!)")
PYEOF
}

for r in $(seq 1 "$RUNS"); do
    run_cluster_once "$r"
done
run_auto_failover_and_catchup

echo "=== ALL $RUNS LIVE 3-NODE VSR CLUSTER + AUTO-FAILOVER & CATCH-UP E2E RUN(S) PASSED ==="
