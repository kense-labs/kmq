#!/usr/bin/env bash
set -euo pipefail

unset PYTHONOPTIMIZE KMQ_PASSWORD KMQ_NEW_PASSWORD KMQ_JWT_SECRET KMQ_ENCRYPTION_KEY
unset IGGY_ROOT_USERNAME IGGY_ROOT_PASSWORD KMQ_REACTOR
KMQ_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IGGY_DIR="${IGGY_DIR:-$KMQ_DIR/../iggy}"
KMQ_BIN="$KMQ_DIR/build/kmq"
KMQ_BENCH="$KMQ_DIR/build/kmq-bench"
IGGY_BIN="$IGGY_DIR/target/release/iggy-server"
IGGY_BENCH="$IGGY_DIR/target/release/iggy-bench"

if [[ ! -x "$KMQ_BIN" || ! -x "$KMQ_BENCH" ]]; then
  echo "Building kmq & kmq-bench..."
  make -C "$KMQ_DIR" build
fi
if [[ ! -x "$IGGY_BIN" || ! -x "$IGGY_BENCH" ]]; then
  echo "ERROR: iggy-server / iggy-bench release binaries not found in $IGGY_DIR/target/release" >&2
  exit 1
fi

# Warm binaries in OS page cache so Gatekeeper/AMFI scan doesn't skew cold-boot measurements
"$KMQ_BIN" version >/dev/null 2>&1 || true
"$IGGY_BIN" --version >/dev/null 2>&1 || true

echo "=== 1. Binary Sizes ==="
ls -lh "$KMQ_BIN" "$IGGY_BIN" "$KMQ_BENCH" "$IGGY_BENCH"

echo ""
echo "=== 2. Head-to-Head HTTP REST + Boot + RSS Benchmark (Exact Same Python Client) ==="
python3 - "$KMQ_BIN" "$IGGY_BIN" <<'PY'
import os, sys, time, json, base64, subprocess, tempfile, shutil, http.client

kmq_bin, iggy_bin = sys.argv[1], sys.argv[2]

def get_rss_mb(pid):
    try:
        return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)]).decode().strip()) / 1024.0
    except Exception:
        return 0.0

def run_http_suite(name, cmd, env, http_port, is_iggy=False):
    td = tempfile.mkdtemp(prefix=f"bench_{name}_")
    p = None
    try:
        full_env = os.environ.copy()
        full_env.update(env)
        if is_iggy:
            full_env["IGGY_PATH"] = os.path.join(td, "data")
        else:
            cmd = cmd + ["--data-dir", td]
        p = subprocess.Popen(cmd, env=full_env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        t0 = time.perf_counter()
        while True:
            if time.perf_counter() - t0 > 30:
                raise TimeoutError(f"{name} did not become ready")
            if p.poll() is not None:
                raise RuntimeError(f"{name} exited early ({p.returncode}): {p.stderr.read().decode()}")
            try:
                c = http.client.HTTPConnection("127.0.0.1", http_port, timeout=1)
                c.request("GET", "/ping")
                r = c.getresponse(); r.read(); c.close()
                if r.status == 200: break
            except Exception:
                time.sleep(0.002)
        boot_ms = (time.perf_counter() - t0) * 1000.0
        idle_rss = get_rss_mb(p.pid)

        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=15)
        def req(m, path, body=None, tok=None):
            h = {"Content-Type": "application/json"}
            if tok: h["Authorization"] = f"Bearer {tok}"
            conn.request(m, path, body=json.dumps(body) if body is not None else None, headers=h)
            r = conn.getresponse(); b = r.read()
            assert r.status in (200, 201, 202, 204), f"{name} {m} {path} -> {r.status} {b}"
            return b

        tok = json.loads(req("POST", "/users/login", {"username": "iggy", "password": "iggy"}))["access_token"]["token"]
        req("POST", "/streams", {"name": "bench"}, tok)
        req("POST", "/streams/bench/topics", {"name": "t1", "partitions_count": 1}, tok)
        req("POST", "/streams/bench/topics", {"name": "t100", "partitions_count": 1}, tok)

        hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"}

        # A. HTTP send 1x256B
        pl256 = base64.b64encode(b"A" * 256).decode()
        pid0_b64 = base64.b64encode((0).to_bytes(4, "little")).decode()
        body1 = json.dumps({
            "partitioning": {"kind": "partition_id", "value": pid0_b64},
            "messages": [{"id": 0, "payload": pl256}],
        }).encode()
        for _ in range(50):
            conn.request("POST", "/streams/bench/topics/t1/messages", body=body1, headers=hdrs)
            r = conn.getresponse(); r.read(); assert r.status in (200, 201, 204)
        N1 = 1500; lats = []; ts = time.perf_counter()
        for _ in range(N1):
            a = time.perf_counter()
            conn.request("POST", "/streams/bench/topics/t1/messages", body=body1, headers=hdrs)
            r = conn.getresponse(); r.read(); assert r.status in (200, 201, 204)
            lats.append((time.perf_counter() - a) * 1000)
        dt1 = time.perf_counter() - ts; lats.sort()
        r1 = (N1 / dt1, lats[len(lats)//2], lats[int(len(lats)*0.99)])

        # B. HTTP send 100x1KB
        pl1k = base64.b64encode(b"B" * 1024).decode()
        body100 = json.dumps({
            "partitioning": {"kind": "partition_id", "value": pid0_b64},
            "messages": [{"id": 0, "payload": pl1k} for _ in range(100)],
        }).encode()
        for _ in range(10):
            conn.request("POST", "/streams/bench/topics/t100/messages", body=body100, headers=hdrs)
            r = conn.getresponse(); r.read(); assert r.status in (200, 201, 204)
        N2 = 300; lats = []; ts = time.perf_counter()
        for _ in range(N2):
            a = time.perf_counter()
            conn.request("POST", "/streams/bench/topics/t100/messages", body=body100, headers=hdrs)
            r = conn.getresponse(); r.read(); assert r.status in (200, 201, 204)
            lats.append((time.perf_counter() - a) * 1000)
        dt2 = time.perf_counter() - ts; lats.sort()
        r2 = (N2 * 100 / dt2, N2 * 100 / 1024 / dt2, lats[len(lats)//2], lats[int(len(lats)*0.99)])

        # C. HTTP poll 100x1KB
        N3 = 300; lats = []; ts = time.perf_counter()
        for i in range(N3):
            a = time.perf_counter()
            conn.request("GET", f"/streams/bench/topics/t100/messages?consumer_id=1&partition_id=0&kind=offset&value={i*100}&count=100", headers=hdrs)
            r = conn.getresponse(); b = r.read(); assert r.status == 200 and len(b) > 100000
            lats.append((time.perf_counter() - a) * 1000)
        dt3 = time.perf_counter() - ts; lats.sort()
        r3 = (N3 * 100 / dt3, N3 * 100 / 1024 / dt3, lats[len(lats)//2], lats[int(len(lats)*0.99)])
        peak_rss = get_rss_mb(p.pid)
        conn.close()

        print(f"[{name:11s}] Boot={boot_ms:5.1f}ms | IdleRSS={idle_rss:5.1f}MB PeakRSS={peak_rss:5.1f}MB")
        print(f"  HTTP send 1x256B:  {r1[0]:9,.0f} msg/s | p50={r1[1]:.3f}ms p99={r1[2]:.3f}ms")
        print(f"  HTTP send 100x1KB: {r2[0]:9,.0f} msg/s ({r2[1]:6.1f} MB/s) | p50={r2[2]:.3f}ms p99={r2[3]:.3f}ms")
        print(f"  HTTP poll 100x1KB: {r3[0]:9,.0f} msg/s ({r3[1]:6.1f} MB/s) | p50={r3[2]:.3f}ms p99={r3[3]:.3f}ms")
    finally:
        if p is not None:
            p.terminate()
            try: p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
        shutil.rmtree(td, ignore_errors=True)

run_http_suite("kmq",
    [kmq_bin, "server", "--host", "127.0.0.1", "--http-port", "18400", "--https-port", "0", "--tcp-port", "18490", "--ws-port", "0", "--with-default-root-credentials"],
    {}, 18400, is_iggy=False)

run_http_suite("iggy-server",
    [iggy_bin, "--with-default-root-credentials"],
    {
        "IGGY_HTTP_ADDRESS": "127.0.0.1:18401",
        "IGGY_TCP_ADDRESS": "127.0.0.1:18491",
        "IGGY_QUIC_ENABLED": "false",
        "IGGY_WEBSOCKET_ENABLED": "false",
        "IGGY_LOGGING_LEVEL": "error",
    }, 18401, is_iggy=True)
PY

echo ""
echo "=== 3. Head-to-Head Native Compiled TCP Binary Benchmark (kmq-bench vs iggy-bench) ==="

# 3a. KMQ Native TCP
cleanup_benchmark() {
  if [[ -n "${KMQ_PID:-}" ]]; then
    kill "$KMQ_PID" 2>/dev/null || true
    wait "$KMQ_PID" 2>/dev/null || true
  fi
  if [[ -n "${IGGY_PID:-}" ]]; then
    kill "$IGGY_PID" 2>/dev/null || true
    wait "$IGGY_PID" 2>/dev/null || true
  fi
  if [[ -n "${KMQ_TD:-}" ]]; then rm -rf "$KMQ_TD"; fi
  if [[ -n "${IGGY_TD:-}" ]]; then rm -rf "$IGGY_TD"; fi
}
KMQ_PID="" IGGY_PID="" KMQ_TD="" IGGY_TD=""
trap cleanup_benchmark EXIT
KMQ_TD=$(mktemp -d)
"$KMQ_BIN" server --host 127.0.0.1 --http-port 18410 --https-port 0 --tcp-port 18492 --ws-port 0 --data-dir "$KMQ_TD" --with-default-root-credentials >/dev/null 2>&1 &
KMQ_PID=$!
for _ in $(seq 1 50); do curl -sf http://127.0.0.1:18410/ping >/dev/null && break; sleep 0.02; done
"$KMQ_BIN" stream create --tcp-port 18492 --name bench >/dev/null
"$KMQ_BIN" topic create --tcp-port 18492 --stream bench --name t100 --partitions 1 >/dev/null
"$KMQ_BIN" topic create --tcp-port 18492 --stream bench --name t1000 --partitions 1 >/dev/null
echo "[kmq TCP]"
"$KMQ_BENCH" 127.0.0.1 18492 produce 100 1024 400 1 1
"$KMQ_BENCH" 127.0.0.1 18492 poll 100 1024 400 1 1
"$KMQ_BENCH" 127.0.0.1 18492 produce 1000 1024 60 1 2
ps -o rss= -p "$KMQ_PID" | awk '{printf "  KMQ TCP Peak RSS: %.1f MB\n", $1/1024}'
kill "$KMQ_PID" 2>/dev/null || true
wait "$KMQ_PID" 2>/dev/null || true
KMQ_PID=""
rm -rf "$KMQ_TD"
KMQ_TD=""

# 3b. Iggy Native TCP (iggy-bench)
IGGY_TD=$(mktemp -d)
IGGY_PATH="$IGGY_TD/data" IGGY_HTTP_ADDRESS="127.0.0.1:18411" IGGY_TCP_ADDRESS="127.0.0.1:18493" \
  IGGY_QUIC_ENABLED="false" IGGY_WEBSOCKET_ENABLED="false" IGGY_LOGGING_LEVEL="error" \
  "$IGGY_BIN" --with-default-root-credentials >/dev/null 2>&1 &
IGGY_PID=$!
for _ in $(seq 1 100); do curl -sf http://127.0.0.1:18411/ping >/dev/null && break; sleep 0.05; done
echo "[iggy-server TCP (iggy-bench)]"
echo "  -- 100x1KB produce --"
"$IGGY_BENCH" --messages-per-batch 100 --message-batches 400 --message-size 1024 pinned-producer --producers 1 --streams 1 tcp --server-address 127.0.0.1:18493 2>&1 | grep -E "Total throughput|Average throughput|p50|p95|p99|throughput" | head -n 6
echo "  -- 100x1KB poll --"
"$IGGY_BENCH" --messages-per-batch 100 --message-batches 400 --message-size 1024 pinned-consumer --consumers 1 --streams 1 tcp --server-address 127.0.0.1:18493 2>&1 | grep -E "Total throughput|Average throughput|p50|p95|p99|throughput" | head -n 6
echo "  -- 1000x1KB produce --"
"$IGGY_BENCH" --messages-per-batch 1000 --message-batches 60 --message-size 1024 pinned-producer --producers 1 --streams 1 tcp --server-address 127.0.0.1:18493 2>&1 | grep -E "Total throughput|Average throughput|p50|p95|p99|throughput" | head -n 6
ps -o rss= -p "$IGGY_PID" | awk '{printf "  Iggy TCP Peak RSS: %.1f MB\n", $1/1024}'
kill "$IGGY_PID" 2>/dev/null || true
wait "$IGGY_PID" 2>/dev/null || true
IGGY_PID=""
rm -rf "$IGGY_TD"
IGGY_TD=""
