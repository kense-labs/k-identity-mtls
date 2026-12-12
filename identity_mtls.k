namespace identity_mtls;
import std;
import .internal.mtls_ec;
import .internal.mtls_ca;
import .internal.crypto_pem;
import .internal.mtls_civil;
import .internal.mtls_sha;
struct Span { pos: i64 = 0, first: i64 = 0, end: i64 = 0 }
fn tlv(s: const u8[:], parent: Span&, tag: u8, out: Span&) -> bool {
    let i = parent.pos; if i < 0 || parent.end > s.len || i + 2 > parent.end || s[i] != tag { return false; }
    var n = s[i + 1] as i64; var start = i + 2;
    if n >= 128 {
        let count = n - 128; if count == 0 || count > 3 || start + count > parent.end || s[start] == 0 { return false; }
        n = 0; for j in count { n = n * 256 + s[start + j]; } if n < 128 { return false; } start += count; }
    if start + n > parent.end { return false; }
    out = Span { start, start, start + n }; parent.pos = start + n; return true;
}
fn utc(s: const u8[:], v: Span&) -> i64 {
    var t = Span { .. }; if !tlv(s, v, 23, t) || t.end - t.first != 13 || s[t.end - 1] != 'Z' { return -1; }
    let digits = s[t.first..t.end - 1]; var x = 0;
    for c in digits { if c < '0' || c > '9' { return -1; } x = x * 10 + c - 48; }
    return x + (if x < 500000000000 { 20000000000000 } else { 19000000000000 });
}
struct Policy { node: u8[..253] = "", issuer: u8[..512] = "", ca: u8[..65] = "", revoked: bool = false, }
struct Peer { node: u8[..253] = "", serial: u8[..20] = "", expires: i64 = 0, }
fn mtls_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; } if rc == 1 { return "invalid trust policy"; } if rc == 2 { return "invalid certificate"; } if rc == 3 { return "untrusted issuer"; } if rc == 4 { return "outside validity interval"; } if rc == 5 { return "unexpected node identity"; } if rc == 6 { return "invalid client usage"; } if rc == 7 { return "revoked"; } return "invalid client proof";
}
fn check_date(x: i64) -> bool {
    if x < 19500101000000 || x > 20491231235959 || x % 100 > 59 || x / 100 % 100 > 59 || x / 10000 % 100 > 23 { return false; }
    let month = x / 100000000 % 100; let day = x / 1000000 % 100; let year = x / 10000000000;
    let days = [31, if year % 4 == 0 { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    return month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1];
}
fn node_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 253 || ends_with(name, ".") { return false; }
    for part in split(name, 46) { if part.len == 0 || part.len > 63 || part[0] == 45 || part[part.len - 1] == 45 { return false; }
        for c in part { if !(c >= 97 && c <= 122) && !(c >= 48 && c <= 57) && c != 45 { return false; } } } return true;
}
fn attr(s: const u8[:], p: Span&, oid: const u8[:], expected: const u8[:]) -> bool {
    var set = Span { .. }; var seq = Span { .. }; var id = Span { .. }; var value = Span { .. };
    if !tlv(s, p, 49, set) || !tlv(s, set, 48, seq) || set.pos != set.end || !tlv(s, seq, 6, id) || s[id.first..id.end] != oid { return false; }
    if !tlv(s, seq, 12, value) && !tlv(s, seq, 19, value) { return false; }
    return seq.pos == seq.end && s[value.first..value.end] == expected;
}
fn extensions(s: const u8[:], t: Span&) -> bool {
    var wrapper = Span { .. }; var list = Span { .. };
    if !tlv(s, t, 163, wrapper) || t.pos != t.end || !tlv(s, wrapper, 48, list) || wrapper.pos != wrapper.end { return false; }
    var ku = false; var eku = false; var basic = false; var ski = false; var aki = false;
    while list.pos < list.end {
        var seq = Span { .. }; var oid = Span { .. }; var val = Span { .. };
        if !tlv(s, list, 48, seq) || !tlv(s, seq, 6, oid) { return false; }
        let critical = tlv(s, seq, 1, val); if critical && s[val.first..val.end] != "\xff" { return false; }
        if !tlv(s, seq, 4, val) || seq.pos != seq.end { return false; }
        let id = s[oid.first..oid.end]; let data = s[val.first..val.end];
        if id == "\x55\x1d\x0f" { if ku || (data != "\x03\x02\x07\x80" && data != "\x03\x02\x05\xa0") { return false; } ku = true; }
        else if id == "\x55\x1d\x25" { if eku || data != "\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02" { return false; } eku = true; }
        else if id == "\x55\x1d\x13" { if basic || data != "\x30\0" { return false; } basic = true; }
        else if id == "\x55\x1d\x0e" && !critical && !ski { ski = true; }
        else if id == "\x55\x1d\x23" && !critical && !aki { aki = true; }
        else { return false; }
    }
    return ku && eku;
}
fn verify(key: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    var pub = mtls_ec::PublicKey { .. };
    return mtls_ec::init(pub, key) == 0 && mtls_ec::verify_ecdsa(pub, "ECDSA-P256-SHA256-DER", message, sig) == 0;
}
// The caller supplies the trusted TLS 1.3 transcript hash through the client Certificate.
fn peer_identity(s: const u8[:], policy: const Policy&, now: i64, hash: const u8[:], proof: const u8[:], out: Peer&) -> i64 {
    var point: u8[65] = [0; 65];
    var peer = Peer { .. };
    let rc = node_certificate(s, policy, now, point, peer);
    if rc != 0 { return rc; }
    if hash.len != 32 { return 8; } var input = str(""); for i in 64 { input.push(32); } input.append("TLS 1.3, client CertificateVerify\0"); input.append(hash);
    if !verify(point, input, proof) { return 8; }
    out = peer;
    return 0;
}
fn node_certificate(s: const u8[:], policy: const Policy&, now: i64, point: u8[:], out: Peer&) -> i64 {
    if point.len != 65 { return 2; }
    if !node_name(policy.node) || policy.issuer.len == 0 || policy.ca.len != 65 || !check_date(now) { return 1; }
    if s.len > 8192 { return 2; }
    let algorithm = "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    var source = Span { 0, 0, s.len }; var cert = Span { .. }; var t = Span { .. }; var alg = Span { .. }; var sig = Span { .. };
    if !tlv(s, source, 48, cert) || source.pos != source.end { return 2; }
    let start = cert.pos; if !tlv(s, cert, 48, t) || !tlv(s, cert, 48, alg) || s[alg.first..alg.end] != algorithm || !tlv(s, cert, 3, sig) || sig.end - sig.first < 2 || s[sig.first] != 0 || cert.pos != cert.end { return 2; }
    if !verify(policy.ca, s[start..t.end], s[sig.first + 1..sig.end]) { return 3; }
    var v = Span { .. }; var number = Span { .. };
    if !tlv(s, t, 160, v) || s[v.first..v.end] != "\x02\x01\x02" || !tlv(s, t, 2, number) { return 2; }
    let serial = s[number.first..number.end];
    if serial.len < 1 || serial.len > 20 || serial[0] >= 128 || (serial[0] == 0 && (serial.len == 1 || serial[1] < 128)) { return 2; }
    if !tlv(s, t, 48, alg) || s[alg.first..alg.end] != algorithm { return 2; }
    let issuer = t.pos; if !tlv(s, t, 48, v) || s[issuer..v.end] != policy.issuer[..] { return 3; }
    if !tlv(s, t, 48, v) { return 2; } let begin = utc(s, v); let expires = utc(s, v);
    if v.pos != v.end || !check_date(begin) || !check_date(expires) || now < begin || now > expires { return 4; }
    if !tlv(s, t, 48, v) || !attr(s, v, "\x55\x04\x0a", "system:nodes") || !attr(s, v, "\x55\x04\x03", str("system:node:", policy.node)) || v.pos != v.end { return 5; }
    var spki = Span { .. }; var pub = Span { .. };
    if !tlv(s, t, 48, spki) || !tlv(s, spki, 48, alg) || s[alg.first..alg.end] != "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07" || !tlv(s, spki, 3, pub) || spki.pos != spki.end || pub.end - pub.first != 66 || s[pub.first] != 0 { return 2; }
    if !extensions(s, t) { return 6; } if policy.revoked { return 7; }
    for i in 65 { point[i] = s[pub.first + 1 + i]; }
    out = Peer { policy.node, serial, expires }; return 0;
}

// PKCS #10 with the empty subject and empty attributes used by the K3s agent.
fn csr_info(point: const u8[:]) -> u8[>..] {
    var info = str("\x30\x62\x02\x01\x00\x30\x00\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00");
    info.append(point);
    info.append("\xa0\x00");
    return info;
}
fn local_key(key: const u8[:]) -> bool {
    if key.len != 121 { return false; }
    var derived: u8[121] = [0; 121];
    return mtls_ec::encode_sec1(key[7..39], derived) && derived[..] == key;
}
fn node_request(key: const u8[:], csr: u8[>..]&) -> bool {
    if csr.len != 0 || !local_key(key) { return false; }
    let info = csr_info(key[56..]);
    var sig = str("");
    if !mtls_ec::sign_p256(key[7..39], key[56..], info, sig) { return false; }
    let total = info.len + 15 + sig.len;
    csr.push(48);
    if total >= 128 { csr.push(129); }
    csr.push(total as u8);
    csr.append(info);
    csr.append("\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02");
    csr.push(3);
    csr.push((sig.len + 1) as u8);
    csr.push(0);
    csr.append(sig);
    return true;
}
fn enroll_request(key: u8[:], csr: u8[>..]&) -> bool {
    if key.len != 121 || csr.len != 0 { return false; }
    var fresh: u8[121] = [0; 121];
    if !mtls_ec::generate_sec1(fresh) || !node_request(fresh, csr) { return false; }
    for i in 121 { key[i] = fresh[i]; }
    return true;
}
fn request_point(csr: const u8[:], out: u8[:]) -> bool {
    if out.len != 65 || csr.len > 190 { return false; }
    var src = Span { 0, 0, csr.len };
    var outer = Span { .. };
    var info = Span { .. };
    var alg = Span { .. };
    var signature = Span { .. };
    if !tlv(csr, src, 48, outer) || src.pos != src.end { return false; }
    let start = outer.pos;
    if !tlv(csr, outer, 48, info) || info.end - start != 100 { return false; }
    let point = csr[start + 33..start + 98];
    let canonical = csr_info(point);
    if canonical[..] != csr[start..info.end] { return false; }
    if !tlv(csr, outer, 48, alg) || csr[alg.first..alg.end] != "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02" { return false; }
    if !tlv(csr, outer, 3, signature) || signature.end - signature.first < 9 || csr[signature.first] != 0 || outer.pos != outer.end { return false; }
    if !verify(point, canonical, csr[signature.first + 1..signature.end]) { return false; }
    for i in 65 { out[i] = point[i]; }
    return true;
}

// Only a locally provisioned trust anchor can authorize a returned certificate.
fn accept_bundle(pem: const u8[:], anchor: const u8[:], node: const u8[:], now: i64, key: const u8[:], leaf: u8[>..]&, peer: Peer&) -> bool {
    if pem.len > 49152 || leaf.len != 0 || !node_name(node) || !local_key(key) { return false; }
    var cert = str("");
    var ca = str("");
    let next = crypto_pem::read_blocks(pem, 0, "CERTIFICATE", cert);
    if next <= 0 { return false; }
    let end = crypto_pem::read_blocks(pem, next, "CERTIFICATE", ca);
    if end <= next || trim(pem[end..]).len != 0 || ca[..] != anchor { return false; }
    var root = mtls_ca::Certificate { .. };
    if !mtls_ca::p256_cert(anchor, now, true, "", root) { return false; }
    var body = Span { root.body.first, root.body.first, root.body.end };
    var fields = Span { .. };
    var item = Span { .. };
    if !tlv(anchor, body, 48, fields) || !tlv(anchor, fields, 160, item) || !tlv(anchor, fields, 2, item) { return false; }
    for i in 3 { if !tlv(anchor, fields, 48, item) { return false; } }
    if root.subject.end - fields.pos > 512 { return false; }
    let policy = Policy { node, anchor[fields.pos..root.subject.end], anchor[root.pub.first..root.pub.end], false };
    var candidate = Peer { .. };
    var point: u8[65] = [0; 65];
    if node_certificate(cert, policy, now, point, candidate) != 0 || point[..] != key[56..] { return false; }
    leaf.append(cert);
    peer = candidate;
    return true;
}

// UTC input is YYYYMMDDhhmmss. Use calendar arithmetic across year and leap boundaries.
fn civil_seconds(t: i64) -> i64 {
    if !check_date(t) { return -1; }
    let date = mtls_civil::Date { t / 10000000000, t / 100000000 % 100, t / 1000000 % 100 };
    return mtls_civil::ordinal(date) * 86400 + t / 10000 % 100 * 3600 + t / 100 % 100 * 60 + t % 100;
}
fn renewal_due(expires: i64, now: i64) -> bool {
    let end = civil_seconds(expires);
    let start = civil_seconds(now);
    if end < 0 || start < 0 { return false; }
    return end - start <= 120 * 86400;
}
// Serialized event loop. Only the public point and CA digest survive between calls.
struct Renewal {
    active:     Peer     = Peer { .. }, pending: Peer = Peer { .. },
    point:      u8[..65] = "", root_hash: u8[32] = [0; 32],
    generation: i64      = 0, attempt: i64 = 0, phase: i64 = 0,
    last_ms:    i64      = 0, next_ms: i64 = 0, delay_ms: i64 = 1000,
}
fn init_renewal(state: Renewal&, current: const Peer&, generation: i64, key: const u8[:], anchor: const u8[:]) -> bool {
    if state.generation != 0 || generation < 1 || generation >= 9223372036854775807 || !node_name(current.node) || current.serial.len == 0 || !check_date(current.expires) { return false; }
    if !local_key(key) || anchor.len == 0 || anchor.len > 16384 { return false; }
    state = Renewal { active: current, point: key[56..], root_hash: mtls_sha::sha256(anchor), generation: generation, .. };
    return true;
}
fn valid_tick(state: const Renewal&, tick: i64) -> bool {
    return state.generation > 0 && tick >= state.last_ms && tick <= 9223372036854715807;
}
fn retry_later(state: Renewal&, tick: i64) {
    state.phase = 0;
    state.pending = Peer { .. };
    state.last_ms = tick;
    state.next_ms = tick + state.delay_ms;
    state.delay_ms = min(state.delay_ms * 2, 60000);
}
// Positive result identifies one request. Zero means wait. Negative means invalid input.
fn poll_renewal(state: Renewal&, now: i64, tick: i64, key: const u8[:], request: u8[>..]&) -> i64 {
    if !valid_tick(state, tick) || !check_date(now) || request.len != 0 { return -1; }
    if state.phase == 2 { state.last_ms = tick; return 0; }
    if state.phase == 1 && tick >= state.next_ms { retry_later(state, tick); return 0; }
    if state.phase != 0 || tick < state.next_ms || !renewal_due(state.active.expires, now) { state.last_ms = tick; return 0; }
    if state.generation == 9223372036854775807 || state.attempt == 9223372036854775807 || key.len != 121 || key[56..] != state.point[..] { return -1; }
    if !node_request(key, request) { return -1; }
    state.attempt += 1;
    state.phase = 1;
    state.last_ms = tick;
    state.next_ms = tick + 30000;
    return state.attempt;
}
fn stage_renewal(state: Renewal&, attempt: i64, now: i64, tick: i64, pem: const u8[:], anchor: const u8[:], key: const u8[:], leaf: u8[>..]&) -> bool {
    if state.phase != 1 || attempt != state.attempt || !valid_tick(state, tick) || leaf.len != 0 { return false; }
    var candidate = Peer { .. };
    var cert = str("");
    if tick >= state.next_ms || anchor.len > 16384 || key.len != 121 || key[56..] != state.point[..] { retry_later(state, tick); return false; }
    let pinned = mtls_sha::sha256(anchor);
    if pinned[..] != state.root_hash[..] || !accept_bundle(pem, anchor, state.active.node, now, key, cert, candidate) { retry_later(state, tick); return false; }
    if candidate.serial[..] == state.active.serial[..] || candidate.expires <= state.active.expires || renewal_due(candidate.expires, now) { retry_later(state, tick); return false; }
    state.last_ms = tick;
    state.phase = 2;
    state.pending = candidate;
    leaf.append(cert);
    return true;
}
// Complete a synchronous activation only after the node client confirms its Lease.
fn finish_renewal(state: Renewal&, attempt: i64, tick: i64, confirmed: bool) -> bool {
    if !valid_tick(state, tick) || attempt != state.attempt || state.phase == 0 { return false; }
    if !confirmed { retry_later(state, tick); return true; }
    if state.phase != 2 { return false; }
    state.active = state.pending;
    state.pending = Peer { .. };
    state.generation += 1;
    state.phase = 0;
    state.last_ms = tick;
    state.next_ms = tick;
    state.delay_ms = 1000;
    return true;
}
