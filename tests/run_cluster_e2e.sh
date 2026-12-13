#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KMQ_BIN="${KMQ_BIN:-$ROOT/build/kmq}"
RUNS="${CLUSTER_RUNS:-1}"

if [ ! -x "$KMQ_BIN" ]; then
    echo "FAIL: $KMQ_BIN not found; run 'make build' first" >&2
    exit 1
fi

echo "=== KMQ Live 3-Node Physical VSR Cluster E2E Suite (Replication + Follower Fencing + Crash Failover + Quorum Loss, runs=$RUNS) ==="

pick_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); print(p)'
}

run_cluster_once() {
    local run_id="$1"
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/kmq-cluster-e2e-XXXXXX")"
    local pid1="" pid2="" pid3=""
    cleanup() {
        for p in "${pid1:-}" "${pid2:-}" "${pid3:-}"; do
            if [ -n "$p" ]; then
                kill "$p" 2>/dev/null || true
                wait "$p" 2>/dev/null || true
            fi
        done
        if [ -n "${tmpdir:-}" ]; then rm -rf "$tmpdir"; fi
    }
    trap cleanup RETURN

    local h1 h2 h3 t1 t2 t3
    h1="$(pick_port)"; h2="$(pick_port)"; h3="$(pick_port)"
    t1="$(pick_port)"; t2="$(pick_port)"; t3="$(pick_port)"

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
    pid1=""
    pid3=""
}

for r in $(seq 1 "$RUNS"); do
    run_cluster_once "$r"
done

echo "=== ALL $RUNS LIVE 3-NODE VSR CLUSTER E2E RUN(S) PASSED ==="
