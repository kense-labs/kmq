import std;
import binary;
import kmq from "..";
import kmq.src.domain.stream_ctx;
import kmq.src.domain.message_ctx;
import kmq.src.domain.identity_ctx;
import kmq.src.interfaces.client_sdk;

fn test_send_ack_requires_matching_partition_and_count() {
    let part = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: 1, .. };
    var ack: u8[>..] = [];
    binary::write_u32le(ack,1);
    binary::write_u64le(ack,42);
    binary::write_u64le(ack,0);
    binary::write_u32le(ack,1);
    var offset: u64 = 0;
    assert(client_sdk::decode_send_ack(ack[..12],part,offset)==identity_ctx::ERR_INVALID_FORMAT);
    ack[20]=2;
    assert(client_sdk::decode_send_ack(ack[..],part,offset)==identity_ctx::ERR_INVALID_FORMAT);
    ack[20]=1;
    ack[0]=0;
    assert(client_sdk::decode_send_ack(ack[..],part,offset)==identity_ctx::ERR_INVALID_FORMAT);
    assert(offset==0);
    ack[0]=1;
    assert(client_sdk::decode_send_ack(ack[..],part,offset)==0);
    assert(offset==42);
}

fn test_poll_reply_requires_complete_verified_batch() {
    var reply: u8[>..] = [];
    for i in 40 { reply.push(0); }
    var out = message_ctx::MessageList { .. };
    assert(client_sdk::decode_poll_reply(reply[..],0,out)==0);
    assert(client_sdk::decode_poll_reply(reply[..39],0,out)==identity_ctx::ERR_INVALID_FORMAT);
    assert(client_sdk::decode_poll_reply(reply[..],1,out)==identity_ctx::ERR_INVALID_FORMAT);
    reply[36]=1;
    assert(client_sdk::decode_poll_reply(reply[..],0,out)==identity_ctx::ERR_INVALID_FORMAT);
    reply.push(1);
    assert(client_sdk::decode_poll_reply(reply[..],0,out)==identity_ctx::ERR_INVALID_FORMAT);
    assert(out.metas.len==0);
}
