namespace mtls_ca;
import std;
// P-256 trust anchor decoder adapted from k-crypto-x509.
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
struct Certificate {
    body: Span = Span { .. }, issuer: Span = Span { .. }, subject: Span = Span { .. },
    pub:  Span = Span { .. }, signature: Span = Span { .. }, depth: i64 = 255,
}
fn valid_date(t: i64) -> bool {
    let year = t / 10000000000;
    let month = t / 100000000 % 100;
    let day = t / 1000000 % 100;
    let days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if year < 1950 || year > 9999 || month < 1 || month > 12 || day < 1 { return false; }
    var last = days[month - 1];
    if month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) { last += 1; }
    return day <= last && t / 10000 % 100 < 24 && t / 100 % 100 < 60 && t % 100 < 60;
}
fn cert_time(s: const u8[:], v: Span&) -> i64 {
    if v.pos >= v.end { return -1; }
    if s[v.pos] == 23 { return utc(s, v); }
    var text = Span { .. };
    if !tlv(s, v, 24, text) || text.end - text.first != 15 || s[text.end - 1] != 90 { return -1; }
    var n: i64 = 0;
    for c in s[text.first..text.end - 1] { if c < 48 || c > 57 { return -1; } n = n * 10 + c - 48; }
    return if n >= 20500101000000 { n } else { -1 };
}
fn dns_name(host: const u8[:]) -> bool {
    if host.len == 0 || host.len > 253 { return false; }
    var count = 0;
    var numeric = true;
    var dash = false;
    for ch in host {
        if ch == 46 {
            if count == 0 || dash { return false; }
            count = 0;
            continue;
        }
        if ch == 45 && count == 0 { return false; }
        dash = ch == 45;
        if ch < 48 || ch > 57 {
            if !dash && (ch < 97 || ch > 122) { return false; }
            numeric = false;
        }
        count += 1;
        if count > 63 { return false; }
    }
    return !numeric && count > 0 && !dash;
}
fn match_san(s: const u8[:], names: Span&, host: const u8[:]) -> bool {
    var matched = false;
    var item = Span { .. };
    while names.pos < names.end {
        let tag = s[names.pos];
        if !tlv(s, names, tag, item) { return false; }
        let name = s[item.first..item.end];
        if tag == 130 {
            if name == host && dns_name(host) { matched = true; }
        } else if tag == 135 {
            if name.len != 4 && name.len != 16 { return false; }
            if name.len == 4 && host == str(name[0] as i64, ".", name[1] as i64, ".", name[2] as i64, ".", name[3] as i64) { matched = true; }
        } else { return false; }
    }
    return matched;
}
fn constraints(s: const u8[:], t: Span&, ca: bool, host: const u8[:], cert: Certificate&) -> bool {
    var ext = Span { .. };
    var list = Span { .. };
    if !tlv(s, t, 163, ext) || t.pos != t.end || !tlv(s, ext, 48, list) || ext.pos != ext.end { return false; }
    var usage = false;
    var basic = false;
    var server = false;
    var matched = false;
    var seen: i64 = 0;
    while list.pos < list.end {
        var item = Span { .. };
        var oid = Span { .. };
        var value = Span { .. };
        var inner = Span { .. };
        if !tlv(s, list, 48, item) || !tlv(s, item, 6, oid) || oid.end - oid.first != 3 || s[oid.first] != 85 || s[oid.first + 1] != 29 { return false; }
        let id = s[oid.first + 2];
        if id >= 63 { return false; }
        let mask: i64 = 1 << id;
        if (seen & mask) != 0 { return false; }
        seen |= mask;
        let critical = item.pos < item.end && s[item.pos] == 1;
        if critical && (!tlv(s, item, 1, inner) || inner.end - inner.first != 1 || s[inner.first] != 255) { return false; }
        if !tlv(s, item, 4, value) || item.pos != item.end { return false; }
        if id == 14 || id == 35 {
            // Identifiers are hints. Chain links require matching DNs and signatures.
            if critical { return false; }
            continue;
        }
        if id == 15 {
            if !tlv(s, value, 3, inner) || value.pos != value.end || inner.end - inner.first != 2 { return false; }
            let bits = s[inner.first + 1];
            let unused = s[inner.first];
            if unused > 7 || (bits & ((1 << unused) - 1)) != 0 { return false; }
            usage = if ca { (bits & 4) != 0 } else { (bits & 132) == 128 };
            continue;
        }
        if !tlv(s, value, 48, inner) || value.pos != value.end { return false; }
        if id == 19 {
            if ca {
                var flag = Span { .. };
                if !critical || !tlv(s, inner, 1, flag) || flag.end - flag.first != 1 || s[flag.first] != 255 { return false; }
                if inner.pos < inner.end {
                    if !tlv(s, inner, 2, flag) || flag.end - flag.first != 1 || s[flag.first] >= 128 { return false; }
                    cert.depth = s[flag.first];
                }
                basic = true;
            }
            if inner.pos != inner.end { return false; }
        } else if id == 17 && !ca {
            matched = match_san(s, inner, host);
        } else if id == 37 && !ca {
            while inner.pos < inner.end {
                var purpose = Span { .. };
                if !tlv(s, inner, 6, purpose) { return false; }
                if s[purpose.first..purpose.end] == "\x2b\x06\x01\x05\x05\x07\x03\x01" { server = true; }
            }
        } else { return false; }
    }
    if ca { return basic && usage; }
    return matched && usage && server;
}
fn p256_cert(s: const u8[:], now: i64, ca: bool, host: const u8[:], cert: Certificate&) -> bool {
    if s.len > 16384 || !valid_date(now) { return false; }
    var doc = Span { 0, 0, s.len };
    var seq = Span { .. };
    var t = Span { .. };
    var tmp = Span { .. };
    var v = Span { .. };
    var pk = Span { .. };
    let sig_alg = "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    let key_alg = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
    if !tlv(s, doc, 48, seq) || doc.pos != doc.end { return false; }
    cert.body.first = seq.pos;
    if !tlv(s, seq, 48, t) || !tlv(s, seq, 48, tmp) || s[tmp.first..tmp.end] != sig_alg { return false; }
    cert.body.end = t.end;
    if !tlv(s, seq, 3, tmp) || tmp.end - tmp.first < 9 || s[tmp.first] != 0 || seq.pos != seq.end { return false; }
    cert.signature = tmp;
    cert.signature.first += 1;
    if !tlv(s, t, 160, tmp) || s[tmp.first..tmp.end] != "\x02\x01\x02" || !tlv(s, t, 2, tmp) { return false; }
    let serial = s[tmp.first..tmp.end];
    if serial.len == 0 || serial.len > 20 || serial[0] >= 128 || (serial[0] == 0 && (serial.len == 1 || serial[1] < 128)) { return false; }
    if !tlv(s, t, 48, tmp) || s[tmp.first..tmp.end] != sig_alg || !tlv(s, t, 48, cert.issuer) || cert.issuer.first == cert.issuer.end || !tlv(s, t, 48, v) { return false; }
    let before = cert_time(s, v);
    let after = cert_time(s, v);
    if !valid_date(before) || !valid_date(after) || v.pos != v.end || now < before || now > after { return false; }
    if !tlv(s, t, 48, cert.subject) || (ca && cert.subject.first == cert.subject.end) || !tlv(s, t, 48, pk) || !tlv(s, pk, 48, tmp) || s[tmp.first..tmp.end] != key_alg { return false; }
    if !tlv(s, pk, 3, tmp) || pk.pos != pk.end || tmp.end - tmp.first != 66 || s[tmp.first] != 0 { return false; }
    cert.pub = tmp;
    cert.pub.first += 1;
    return constraints(s, t, ca, host, cert);
}
