// Interfaces Layer: Pure-K Apache Iggy Binary VSR Client SDK (used by kmq CLI & tests)

namespace client_sdk;

import std;
import net;
import binary;
import kboot_ddd;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.wire_ctx;

struct TcpClient {
    fd: i64 = -1,
    client_lo: u64 = 1,
    session_id: u64 = 0,
    next_req: u64 = 1,
    user_id: u32 = 0,
}

fn connect(host: const u8[:], port: i32, out: TcpClient&) -> bool {
    let fd = net::connect_tcp(host, port, 5000);
    if fd <= 0 { return false; }
    let _ = net::raw_set_nodelay((fd - 1) as! u64, true);
    let _ = net::set_timeout(fd, 10000, 10000);
    out = TcpClient { fd: fd, client_lo: (kboot_ddd::now_ms() as! u64) | 1, session_id: 0, next_req: 1, user_id: 0 };
    return true;
}

fn close_client(c: TcpClient&) {
    if c.fd > 0 {
        net::close(c.fd);
        c.fd = -1;
    }
}

fn read_exact(fd: i64, out: u8[>..]&, need: i64) -> bool {
    while out.len < need {
        let n = net::read(fd, out, need - out.len);
        if n <= 0 { return false; }
    }
    return true;
}

fn call_vsr(c: TcpClient&, cmd_code: u32, body: const u8[:],
            status_out: u32&, reply_payload_out: u8[>..]&) -> bool {
    reply_payload_out.clear();
    status_out = identity_ctx::ERR_ERROR;
    let op = wire_ctx::command_to_vsr_op(cmd_code);
    let req_num = if op == wire_ctx::VSR_OP_REGISTER { 0 } else { c.next_req };
    if op != wire_ctx::VSR_OP_REGISTER && op != wire_ctx::VSR_OP_NON_REPLICATED {
        c.next_req += 1;
    }
    let hdr = wire_ctx::VsrRequestHeader {
        client_lo: c.client_lo,
        request: req_num,
        operation: op,
        session: c.session_id,
        command_code: cmd_code,
        ..
    };
    var frame: u8[>..] = [];
    wire_ctx::encode_vsr_request_frame(hdr, body, frame);
    if !net::write_all(c.fd, frame[..]) { return false; }

    var rbuf: u8[>..] = [];
    if !read_exact(c.fd, rbuf, wire_ctx::VSR_HEADER_SIZE) { return false; }
    if rbuf[60] == wire_ctx::VSR_CMD_EVICTION {
        status_out = identity_ctx::ERR_UNAUTHENTICATED;
        return true;
    }
    let rh, ok = wire_ctx::decode_vsr_reply_header(rbuf[..]);
    if !ok { return false; }
    let total = rh.size as i64;
    if total > wire_ctx::VSR_HEADER_SIZE {
        if !read_exact(c.fd, rbuf, total) { return false; }
    }
    let raw_body = rbuf[wire_ctx::VSR_HEADER_SIZE..total];
    if wire_ctx::operation_is_result_framed(op) {
        if raw_body.len < 4 { return false; }
        let err_cnt = binary::u32le(raw_body, 0);
        if err_cnt == 0 {
            status_out = identity_ctx::ERR_OK;
            if raw_body.len > 4 { reply_payload_out.append(raw_body[4..]); }
        } else if raw_body.len >= 12 {
            status_out = binary::u32le(raw_body, 8);
        }
        return true;
    }
    status_out = rh.status;
    if rh.status == identity_ctx::ERR_OK && raw_body.len > 0 {
        reply_payload_out.append(raw_body);
    }
    return true;
}

fn login(c: TcpClient&, username: const u8[:], password: const u8[:]) -> bool {
    var body: u8[>..] = [];
    wire_ctx::write_wire_name(body, username);
    wire_ctx::write_wire_name(body, password);
    binary::write_u32le(body, wire_ctx::IGGY_PROTOCOL_VERSION);
    wire_ctx::write_wire_name(body, "kmq-cli");
    wire_ctx::write_wire_name(body, "0.12.5");
    binary::write_u32le(body, 0);
    var st: u32 = 0; var pay: u8[>..] = [];
    if !call_vsr(c, wire_ctx::CMD_LOGIN_REGISTER, body[..], st, pay) || st != 0 || pay.len < 12 {
        return false;
    }
    c.user_id = binary::u32le(pay[..], 0);
    c.session_id = binary::u64le(pay[..], 4);
    return true;
}

fn ping(c: TcpClient&) -> bool {
    var st: u32 = 0; var pay: u8[>..] = [];
    return call_vsr(c, wire_ctx::CMD_PING, "", st, pay) && st == 0;
}

fn create_stream(c: TcpClient&, name: const u8[:], id_out: u32&) -> u32 {
    var body: u8[>..] = [];
    wire_ctx::write_wire_name(body, name);
    var st: u32 = 0; var pay: u8[>..] = [];
    if !call_vsr(c, wire_ctx::CMD_CREATE_STREAM, body[..], st, pay) { return identity_ctx::ERR_ERROR; }
    if st == 0 && pay.len >= 4 { id_out = binary::u32le(pay[..], 0); }
    return st;
}

fn create_topic(c: TcpClient&, sid: const stream_ctx::Identifier&, name: const u8[:],
                partitions: u32, id_out: u32&) -> u32 {
    var body: u8[>..] = [];
    wire_ctx::write_wire_identifier(body, sid);
    binary::write_u32le(body, partitions);
    body.push(stream_ctx::COMP_NONE);
    body.push(1);
    binary::write_u64le(body, 0);
    binary::write_u64le(body, 0);
    wire_ctx::write_wire_name(body, name);
    var st: u32 = 0; var pay: u8[>..] = [];
    if !call_vsr(c, wire_ctx::CMD_CREATE_TOPIC, body[..], st, pay) { return identity_ctx::ERR_ERROR; }
    if st == 0 && pay.len >= 4 { id_out = binary::u32le(pay[..], 0); }
    return st;
}

fn send_one_message(c: TcpClient&, sid: const stream_ctx::Identifier&,
                    tid: const stream_ctx::Identifier&, part: const stream_ctx::Partitioning&,
                    payload: const u8[:], base_off_out: u64&) -> u32 {
    var meta: u8[>..] = [];
    wire_ctx::write_wire_identifier(meta, sid);
    wire_ctx::write_wire_identifier(meta, tid);
    wire_ctx::write_wire_partitioning(meta, part);
    binary::write_u32le(meta, 1);
    meta.push(1); // ack = replicated

    var ml = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(ml, 0, (kboot_ddd::now_ms() as! u64) * 1000, (kboot_ddd::now_ms() as! u64) * 1000, 0, 0, 0, payload, "");
    var batch: u8[>..] = [];
    let build_err = message_ctx::build_canonical_batch(0, 0, (kboot_ddd::now_ms() as! u64) * 1000, 0, 0, 0, 0, ml, batch);
    if kboot_ddd::is_err(build_err) { return identity_ctx::domain_err_code(build_err); }

    var body: u8[>..] = [];
    binary::write_u32le(body, meta.len as! u32);
    body.append(meta[..]);
    body.append(batch[..]);
    var st: u32 = 0; var pay: u8[>..] = [];
    if !call_vsr(c, wire_ctx::CMD_SEND_MESSAGES, body[..], st, pay) { return identity_ctx::ERR_ERROR; }
    if st != 0 { return st; }
    return decode_send_ack(pay[..],part,base_off_out);
}

fn decode_send_ack(pay: const u8[:], part: const stream_ctx::Partitioning&, base_off_out: u64&) -> u32 {
    if pay.len != 24 || binary::u32le(pay,20) != 1 ||
       (part.kind == stream_ctx::PART_KIND_PARTITION_ID && binary::u32le(pay,0) != part.partition_id) {
        return identity_ctx::ERR_INVALID_FORMAT;
    }
    base_off_out = binary::u64le(pay,4);
    return 0;
}

fn poll_messages(c: TcpClient&, sid: const stream_ctx::Identifier&,
                 tid: const stream_ctx::Identifier&, pid: u32, start_off: u64,
                 count: u32, out: message_ctx::MessageList&) -> u32 {
    message_ctx::msg_list_clear(out);
    var body: u8[>..] = [];
    let cref = message_ctx::ConsumerRef { kind: message_ctx::CONSUMER_INDIVIDUAL, id: stream_ctx::id_numeric(1) };
    let strat = message_ctx::PollingStrategy { kind: message_ctx::POLL_OFFSET, value: start_off };
    wire_ctx::write_wire_consumer(body, cref);
    wire_ctx::write_wire_identifier(body, sid);
    wire_ctx::write_wire_identifier(body, tid);
    binary::write_u32le(body, pid);
    wire_ctx::write_wire_polling_strategy(body, strat);
    binary::write_u32le(body, count);
    body.push(0);
    var st: u32 = 0; var pay: u8[>..] = [];
    if !call_vsr(c, wire_ctx::CMD_POLL_MESSAGES, body[..], st, pay) { return identity_ctx::ERR_ERROR; }
    if st != 0 { return st; }
    return decode_poll_reply(pay[..],pid,out);
}

fn decode_poll_reply(pay: const u8[:], pid: u32, out: message_ctx::MessageList&) -> u32 {
    message_ctx::msg_list_clear(out);
    if pay.len < 40 || (pid != 0xFFFFFFFF && binary::u32le(pay[..],24) != pid) {
        return identity_ctx::ERR_INVALID_FORMAT;
    }
    let expected = binary::u32le(pay[..],36);
    if pay.len > 40 {
        var hdr = message_ctx::BatchHeader { .. };
        let err = message_ctx::verify_and_decode_batch(pay[40..], hdr, out);
        if kboot_ddd::is_err(err) {
            message_ctx::msg_list_clear(out);
            return identity_ctx::ERR_INVALID_FORMAT;
        }
    }
    if out.metas.len != expected {
        message_ctx::msg_list_clear(out);
        return identity_ctx::ERR_INVALID_FORMAT;
    }
    return 0;
}
