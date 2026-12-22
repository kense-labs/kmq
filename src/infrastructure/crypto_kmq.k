// Infrastructure Layer: Pure-K Crypto (SHA-1 for WebSocket, PBKDF2-SHA256 Passwords,
// HS256 JWT Issue/Verify, PAT Generation & Hashing, KMQE1 Authenticated Encryption at Rest)
// 100% Pure K — zero C shims, zero OpenSSL.

namespace crypto_kmq;

import std;
import os;
import json;
import base64;
import binary;
import kboot_ddd;
import kboot_auth;
import src.domain.identity_ctx;

let JWT_ISSUER: const u8[:]   = "iggy.apache.org";
let JWT_AUDIENCE: const u8[:] = "iggy.apache.org";
let JWT_DEFAULT_TTL_SEC: i64  = 3600;

let ENC_MAGIC: const u8[:] = "KMQE1";

// ---------------------------------------------------------------------------
// 1. Pure-K SHA-1 (RFC 3174 — required for RFC 6455 WebSocket Sec-WebSocket-Accept)
// ---------------------------------------------------------------------------

fn sha1_rotl(v: u32, n: u32) -> u32 {
    return (v << n) | (v >> (32 - n));
}

fn sha1_raw(data: const u8[:]) -> u8[20] {
    var msg: u8[>..] = [];
    msg.append(data);
    let bit_len: u64 = (data.len as! u64) * 8;
    msg.push(0x80);
    while (msg.len % 64) != 56 { msg.push(0); }
    for i in 8 {
        let shift: u64 = ((7 - i) as! u64) * 8;
        msg.push(((bit_len >> shift) & 0xFF) as! u8);
    }
    var h0: u32 = 0x67452301;
    var h1: u32 = 0xEFCDAB89;
    var h2: u32 = 0x98BADCFE;
    var h3: u32 = 0x10325476;
    var h4: u32 = 0xC3D2E1F0;
    var w: u32[80] = [0; 80];
    var off: i64 = 0;
    while off < msg.len {
        for i in 16 {
            let p = off + i * 4;
            w[i] = ((msg[p] as! u32) << 24) | ((msg[p + 1] as! u32) << 16) |
                   ((msg[p + 2] as! u32) << 8) | msg[p + 3];
        }
        for i in 16..80 {
            w[i] = sha1_rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4;
        for i in 80 {
            var f: u32 = 0;
            var k: u32 = 0;
            if i < 20 { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if i < 40 { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if i < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            let tmp = sha1_rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = sha1_rotl(b, 30); b = a; a = tmp;
        }
        h0 = h0 + a; h1 = h1 + b; h2 = h2 + c; h3 = h3 + d; h4 = h4 + e;
        off += 64;
    }
    var out: u8[20] = [0; 20];
    let hs: u32[5] = [h0, h1, h2, h3, h4];
    for i in 5 {
        out[i * 4]     = ((hs[i] >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((hs[i] >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((hs[i] >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (hs[i] & 0xFF) as! u8;
    }
    return out;
}

fn ws_accept_key(client_key: const u8[:], out: u8[>..]&) {
    out.clear();
    var combined: u8[>..] = [];
    combined.append(client_key);
    combined.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1_raw(combined[..]);
    base64::encode(out, digest[..]);
}

// ---------------------------------------------------------------------------
// 2. Password Hashing & Personal Access Token (PAT) Generation / Hashing
// ---------------------------------------------------------------------------

fn hash_password(pw: const u8[:], out: u8[>..]&) {
    out.clear();
    kboot_auth::password_hash(pw, 10000, out);
}

fn verify_password(pw: const u8[:], stored_hash: const u8[:]) -> bool {
    return kboot_auth::password_verify(pw, stored_hash);
}

fn generate_pat_token(raw_out: u8[>..]&, hash_hex_out: u8[>..]&) -> bool {
    raw_out.clear();
    hash_hex_out.clear();
    var rnd: u8[50] = [0; 50];
    if !random_bytes(rnd[..]) { return false; }
    raw_out.append("iggy_pat_");
    base64::encode(raw_out, rnd[..]);
    hash_pat_token(raw_out[..], hash_hex_out);
    return true;
}

fn hash_pat_token(raw_token: const u8[:], hash_hex_out: u8[>..]&) {
    hash_hex_out.clear();
    let d = kboot_auth::sha256(raw_token);
    kboot_auth::hex_encode(d[..], hash_hex_out);
}

// ---------------------------------------------------------------------------
// 3. Apache Iggy Compatible HS256 JWT (iss, aud, sub, jti, iat, exp, nbf, access_revision)
// ---------------------------------------------------------------------------

struct JwtClaims {
    user_id: u32 = 0,
    jti: u8[..63] = "",
    iat: i64 = 0,
    exp: i64 = 0,
    access_revision: u64 = 1,
}

fn jwt_issue(user_id: u32, access_revision: u64, secret: const u8[:],
             now_sec: i64, ttl_sec: i64, token_out: u8[>..]&, expiry_out: u64&, jti_out: u8[>..]&) {
    token_out.clear();
    jti_out.clear();
    kboot_ddd::uuid_v4(jti_out);
    let ttl = if ttl_sec > 0 { ttl_sec } else { JWT_DEFAULT_TTL_SEC };
    let exp = now_sec + ttl;
    expiry_out = exp as u64;
    var payload: u8[>..] = [];
    payload.append("{\"jti\":");
    json::format_string(payload, jti_out[..]);
    format(payload, ",\"sub\":", user_id, ",\"iss\":\"", JWT_ISSUER, "\",\"aud\":\"", JWT_AUDIENCE,
           "\",\"iat\":", now_sec, ",\"nbf\":", now_sec, ",\"exp\":", exp,
           ",\"access_revision\":", access_revision, "}");
    kboot_auth::jwt_sign_hs256(payload[..], secret, token_out);
}

// Anchored in AuthJwtPatAndRbacSafety.tla (`RevokedOrExpiredJwtNeverAuthenticates`).
fn jwt_verify(token: const u8[:], secret: const u8[:], now_sec: i64,
              claims_out: JwtClaims&) -> kboot_ddd::DomainError {
    if token.len == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_JWT_MISSING, "missing bearer token");
    }
    var pay_json: u8[>..] = [];
    if !kboot_auth::jwt_verify_hs256_strict(token, secret, now_sec, JWT_ISSUER, JWT_AUDIENCE, 5, pay_json) {
        // Distinguish expired vs invalid signature if possible
        var pay2: u8[>..] = [];
        if kboot_auth::jwt_verify_hs256(token, secret, 0, pay2) {
            return identity_ctx::err_iggy(identity_ctx::ERR_JWT_EXPIRED, "jwt token expired");
        }
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_JWT, "invalid jwt token");
    }
    var r = json::reader(pay_json[..]);
    var scratch: u8[>..] = [];
    var c = JwtClaims { .. };
    var has_sub = false;
    var has_jti = false;
    json::each_member(r) { key =>
        if key == "sub" {
            let v = json::read_int(r);
            if v >= 0 { c.user_id = v as! u32; has_sub = true; }
        } else if key == "jti" {
            let s = json::read_string(r, scratch);
            c.jti = kboot_ddd::clip(s, 63);
            has_jti = s.len > 0;
        } else if key == "iat" {
            c.iat = json::read_int(r);
        } else if key == "exp" {
            c.exp = json::read_int(r);
        } else if key == "access_revision" {
            let v = json::read_int(r);
            if v >= 0 { c.access_revision = v as! u64; }
        } else {
            json::skip(r);
        }
    }
    if !json::finish(r) || !has_sub || !has_jti {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_JWT, "malformed jwt claims");
    }
    claims_out = c;
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 4. KMQE1 Authenticated Encryption at Rest (SHA-256-CTR + Encrypt-then-MAC HMAC-SHA256)
// Anchored in SegmentBitrotAndCrashRecovery.tla (`NoPlaintextWhenEncryptionEnabled`).
// ---------------------------------------------------------------------------

struct EncryptionConfig {
    enabled: bool = false,
    key: u8[..127] = "",
    key_id: u8[..31] = "k1",
}

fn derive_subkey(master: const u8[:], label: const u8[:]) -> u8[32] {
    var msg: u8[>..] = [];
    msg.append("kmq-enc-v1:");
    msg.append(label);
    return kboot_auth::hmac_sha256(master, msg[..]);
}

fn xor_keystream(enc_key: const u8[:], nonce: const u8[:], src: const u8[:], out: u8[>..]&) {
    var ctr: u64 = 0;
    var off: i64 = 0;
    var blk_in: u8[24] = [0; 24];
    for i in 16 { blk_in[i] = nonce[i]; }
    while off < src.len {
        for i in 8 { blk_in[16 + i] = ((ctr >> ((i * 8) as u64)) & 0xFF) as! u8; }
        let ks = kboot_auth::hmac_sha256(enc_key, blk_in[..]);
        let take = if src.len - off < 32 { src.len - off } else { 32 };
        for i in take {
            out.push(src[off + i] ^ ks[i]);
        }
        off += take;
        ctr += 1;
    }
}

fn encrypt_envelope(key: const u8[:], key_id: const u8[:], plaintext: const u8[:],
                    out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    if key.len < 16 || key_id.len == 0 || key_id.len > 31 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_ENCRYPTION_KEY, "encryption key must be >= 16 bytes");
    }
    var nonce: u8[16] = [0; 16];
    if !random_bytes(nonce[..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "unable to generate encryption nonce");
    }
    let ek = derive_subkey(key, "ctr");
    let mk = derive_subkey(key, "mac");

    out.append(ENC_MAGIC);
    out.push(key_id.len as! u8);
    out.append(key_id);
    out.append(nonce[..]);
    xor_keystream(ek[..], nonce[..], plaintext, out);
    let tag = kboot_auth::hmac_sha256(mk[..], out[..]);
    out.append(tag[..]);
    return kboot_ddd::ok_err();
}

fn is_encrypted_envelope(data: const u8[:]) -> bool {
    return data.len >= 54 && data[..5] == ENC_MAGIC;
}

fn decrypt_envelope(key: const u8[:], envelope: const u8[:],
                    out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    if key.len < 16 || envelope.len < 54 || envelope[..5] != ENC_MAGIC {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_DECRYPT_DATA, "invalid encrypted envelope");
    }
    let kid_len = envelope[5] as i64;
    let hdr_len = 6 + kid_len + 16;
    if kid_len == 0 || hdr_len + 32 > envelope.len {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_DECRYPT_DATA, "corrupt encrypted envelope header");
    }
    let body_end = envelope.len - 32;
    let mk = derive_subkey(key, "mac");
    let exp_tag = kboot_auth::hmac_sha256(mk[..], envelope[..body_end]);
    if !kboot_auth::ct_eq(exp_tag[..], envelope[body_end..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_DECRYPT_DATA, "encrypted envelope MAC verification failed");
    }
    let nonce = envelope[6 + kid_len..hdr_len];
    let ct = envelope[hdr_len..body_end];
    let ek = derive_subkey(key, "ctr");
    xor_keystream(ek[..], nonce, ct, out);
    return kboot_ddd::ok_err();
}
