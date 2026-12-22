// Standalone Pure-K TCP VSR Benchmark Client (counterpart to Apache Iggy's iggy-bench)
// Usage: kmq-bench <host> <port> <mode:produce|poll> <batch> <size> <iters> <stream_id> <topic_id>

import std;
import os;
import binary;
import kboot_ddd;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.wire_ctx;
import src.interfaces.client_sdk;

fn positive_argument(s: const u8[:]) -> i64 {
    let v, ok = parse_int(s, 10);
    return if ok && v > 0 { v } else { 0 };
}

fn valid_ack(pay: const u8[:], batch: i64) -> bool {
    return pay.len == 24 && binary::u32le(pay, 0) == 0 && binary::u32le(pay, 20) == batch;
}

fn valid_poll(pay: const u8[:], offset: i64, batch: i64, size: i64) -> bool {
    let hdr, ok = message_ctx::decode_batch_header(pay, 40);
    return ok && binary::u32le(pay, 24) == 0 && binary::u32le(pay, 36) == batch &&
        hdr.partition_id == 0 && hdr.base_offset == (offset as u64) && hdr.message_count == batch &&
        hdr.batch_length == ((pay.len - 40) as u64) &&
        pay.len == 40 + message_ctx::BATCH_HEADER_SIZE + batch * (message_ctx::BATCH_MSG_HEADER_SIZE + size);
}

fn run_bench() -> i64 {
    let av = args();
    if av.len < 7 || av.len > 9 {
        write_stderr("usage: kmq-bench <host> <port> <produce|poll> <batch> <size> <iters> [stream_id] [topic_id]\n");
        return 1;
    }
    let host = av[1];
    let port = positive_argument(av[2]);
    let mode = av[3];
    let batch_i = positive_argument(av[4]);
    let size_i = positive_argument(av[5]);
    let iters_i = positive_argument(av[6]);
    let sid_u: i64 = if av.len > 7 { positive_argument(av[7]) } else { 1 };
    let tid_u: i64 = if av.len > 8 { positive_argument(av[8]) } else { 1 };
    let available = wire_ctx::VSR_MAX_FRAME_SIZE - wire_ctx::VSR_HEADER_SIZE - 40 - message_ctx::BATCH_HEADER_SIZE;
    if port == 0 || port > 65535 || (mode != "produce" && mode != "poll") ||
       sid_u == 0 || sid_u > 0xffffffff || tid_u == 0 || tid_u > 0xffffffff ||
       size_i == 0 || size_i > message_ctx::MAX_PAYLOAD_SIZE ||
       batch_i == 0 || batch_i > available / (size_i + message_ctx::BATCH_MSG_HEADER_SIZE) ||
       iters_i == 0 || iters_i > 0x7fffffffffffffff / 10000000 / batch_i / size_i {
        write_stderr("error: invalid arguments or benchmark frame exceeds VSR limits\n"); return 1;
    }
    let sid = stream_ctx::id_numeric(sid_u as! u32);
    let tid = stream_ctx::id_numeric(tid_u as! u32);

    var c = client_sdk::TcpClient { .. };
    if !client_sdk::connect(host, port as! i32, c) {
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
        if kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 0, 0, 0, 0, 0, 0, mlist, batch)) {
            write_stderr("error: cannot build canonical batch\n"); return 1;
        }
        var body: u8[>..] = [];
        binary::write_u32le(body, meta.len as! u32);
        body.append(meta[..]);
        body.append(batch[..]);

        for _ in 10 {
            if !client_sdk::call_vsr(c, wire_ctx::CMD_SEND_MESSAGES, body[..], st, pay) || st != 0 || !valid_ack(pay[..], batch_i) {
                write_stderr(str("error: warmup send failed st=", st, "\n")); return 1;
            }
        }
        let t0 = clock_ns();
        for _ in iters_i {
            let a = clock_ns();
            if !client_sdk::call_vsr(c, wire_ctx::CMD_SEND_MESSAGES, body[..], st, pay) || st != 0 || !valid_ack(pay[..], batch_i) {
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
            if !client_sdk::call_vsr(c, wire_ctx::CMD_POLL_MESSAGES, body[..], st, pay) || st != 0 ||
               !valid_poll(pay[..], wi * batch_i, batch_i, size_i) {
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
            if !client_sdk::call_vsr(c, wire_ctx::CMD_POLL_MESSAGES, body[..], st, pay) || st != 0 ||
               !valid_poll(pay[..], ii * batch_i, batch_i, size_i) {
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
