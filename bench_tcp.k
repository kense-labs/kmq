// Standalone Pure-K TCP VSR Benchmark Client (counterpart to Apache Iggy's iggy-bench)
// Usage: kmq-bench <host> <port> <mode:produce|poll> <batch> <size> <iters> <stream_id> <topic_id>

import std;
import os;
import binary;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.wire_ctx;
import src.interfaces.client_sdk;

fn parse_i64_arg(s: const u8[:], fallback: i64) -> i64 {
    let v, ok = parse_int(s, 10);
    return if ok { v } else { fallback };
}

fn run_bench() -> i64 {
    let av = args();
    if av.len < 7 {
        write_stderr("usage: kmq-bench <host> <port> <produce|poll> <batch> <size> <iters> [stream_id] [topic_id]\n");
        return 1;
    }
    let host = av[1];
    let port = parse_i64_arg(av[2], 8090) as! i32;
    let mode = av[3];
    let batch_i = parse_i64_arg(av[4], 100);
    let size_i = parse_i64_arg(av[5], 1024);
    let iters_i = parse_i64_arg(av[6], 300);
    let sid_u = (if av.len > 7 { parse_i64_arg(av[7], 1) } else { 1 }) as! u32;
    let tid_u = (if av.len > 8 { parse_i64_arg(av[8], 1) } else { 1 }) as! u32;
    let sid = stream_ctx::id_numeric(sid_u);
    let tid = stream_ctx::id_numeric(tid_u);

    var c = client_sdk::TcpClient { .. };
    if !client_sdk::connect(host, port, c) {
        write_stderr("error: connect failed\n"); return 1;
    }
    defer client_sdk::close_client(c);
    if !client_sdk::login(c, "iggy", "iggy") {
        write_stderr("error: login failed\n"); return 1;
    }

    var lats: i64[4096] = [0; 4096];
    var lats_n: i64 = 0;
    var st: u32 = 0;
    var pay: u8[>..] = [];

    if mode == "produce" {
        var meta: u8[>..] = [];
        wire_ctx::write_wire_identifier(meta, sid);
        wire_ctx::write_wire_identifier(meta, tid);
        let part = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: 0, .. };
        wire_ctx::write_wire_partitioning(meta, part);
        binary::write_u32le(meta, batch_i as! u32);
        meta.push(1);

        var pl: u8[>..] = [];
        for _ in size_i { pl.push('X'); }
        var mlist = message_ctx::MessageList { .. };
        for i in batch_i {
            message_ctx::msg_list_push(mlist, 0, 0, 0, 0, (i + 1) as! u64, 0, pl[..], "");
        }
        var batch: u8[>..] = [];
        let _ = message_ctx::build_canonical_batch(0, 0, 0, 0, 0, 0, 0, mlist, batch);
        var body: u8[>..] = [];
        binary::write_u32le(body, meta.len as! u32);
        body.append(meta[..]);
        body.append(batch[..]);

        for _ in 10 {
            if !client_sdk::call_vsr(c, wire_ctx::CMD_SEND_MESSAGES, body[..], st, pay) || st != 0 {
                write_stderr(str("error: warmup send failed st=", st, "\n")); return 1;
            }
        }
        let t0 = clock_ns();
        for _ in iters_i {
            let a = clock_ns();
            if !client_sdk::call_vsr(c, wire_ctx::CMD_SEND_MESSAGES, body[..], st, pay) || st != 0 {
                write_stderr(str("error: send failed st=", st, "\n")); return 1;
            }
            if lats_n < 4096 { lats[lats_n] = (clock_ns() - a) / 1000; lats_n += 1; }
        }
        let dt_us = (clock_ns() - t0) / 1000;
        let tot = iters_i * batch_i;
        let msg_s = (tot * 1000000) / (if dt_us > 0 { dt_us } else { 1 });
        let mb_x10 = (tot * size_i * 10000000) / (1048576 * (if dt_us > 0 { dt_us } else { 1 }));
        for i in 1..lats_n {
            let key = lats[i];
            var j = i - 1;
            while j >= 0 && lats[j] > key { lats[j + 1] = lats[j]; j -= 1; }
            lats[j + 1] = key;
        }
        let p50 = lats[lats_n / 2];
        let p95 = lats[(lats_n * 95) / 100];
        let p99 = lats[(lats_n * 99) / 100];
        print("BENCH_TCP_PRODUCE batch=", batch_i, " size=", size_i, " iters=", iters_i,
              " msg_s=", msg_s, " mb_s=", mb_x10 / 10, ".", mb_x10 % 10,
              " p50_us=", p50, " p95_us=", p95, " p99_us=", p99);
        return 0;
    }

    if mode == "poll" {
        let cref = message_ctx::ConsumerRef { kind: message_ctx::CONSUMER_INDIVIDUAL, id: stream_ctx::id_numeric(1) };
        var body: u8[>..] = [];
        for wi in 5 {
            body.clear();
            wire_ctx::write_wire_consumer(body, cref);
            wire_ctx::write_wire_identifier(body, sid);
            wire_ctx::write_wire_identifier(body, tid);
            binary::write_u32le(body, 0);
            let wstrat = message_ctx::PollingStrategy { kind: message_ctx::POLL_OFFSET, value: (wi * batch_i) as! u64 };
            wire_ctx::write_wire_polling_strategy(body, wstrat);
            binary::write_u32le(body, batch_i as! u32);
            body.push(0);
            if !client_sdk::call_vsr(c, wire_ctx::CMD_POLL_MESSAGES, body[..], st, pay) || st != 0 {
                write_stderr(str("error: warmup poll failed st=", st, "\n")); return 1;
            }
        }
        let t0 = clock_ns();
        for ii in iters_i {
            body.clear();
            wire_ctx::write_wire_consumer(body, cref);
            wire_ctx::write_wire_identifier(body, sid);
            wire_ctx::write_wire_identifier(body, tid);
            binary::write_u32le(body, 0);
            let pstrat = message_ctx::PollingStrategy { kind: message_ctx::POLL_OFFSET, value: (ii * batch_i) as! u64 };
            wire_ctx::write_wire_polling_strategy(body, pstrat);
            binary::write_u32le(body, batch_i as! u32);
            body.push(0);
            let a = clock_ns();
            if !client_sdk::call_vsr(c, wire_ctx::CMD_POLL_MESSAGES, body[..], st, pay) || st != 0 || pay.len < 64 {
                write_stderr(str("error: poll failed st=", st, " len=", pay.len, "\n")); return 1;
            }
            if lats_n < 4096 { lats[lats_n] = (clock_ns() - a) / 1000; lats_n += 1; }
        }
        let dt_us = (clock_ns() - t0) / 1000;
        let tot = iters_i * batch_i;
        let msg_s = (tot * 1000000) / (if dt_us > 0 { dt_us } else { 1 });
        let mb_x10 = (tot * size_i * 10000000) / (1048576 * (if dt_us > 0 { dt_us } else { 1 }));
        for i in 1..lats_n {
            let key = lats[i];
            var j = i - 1;
            while j >= 0 && lats[j] > key { lats[j + 1] = lats[j]; j -= 1; }
            lats[j + 1] = key;
        }
        let p50 = lats[lats_n / 2];
        let p95 = lats[(lats_n * 95) / 100];
        let p99 = lats[(lats_n * 99) / 100];
        print("BENCH_TCP_POLL batch=", batch_i, " size=", size_i, " iters=", iters_i,
              " msg_s=", msg_s, " mb_s=", mb_x10 / 10, ".", mb_x10 % 10,
              " p50_us=", p50, " p95_us=", p95, " p99_us=", p99);
        return 0;
    }
    return 1;
}

fn main() {
    let rc = run_bench();
    if rc != 0 { exit(rc as! i32); }
}
