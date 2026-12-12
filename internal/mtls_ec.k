namespace mtls_ec;
import std;
import .mtls_ecmod;
import .mtls_sha;
struct Point { x: mtls_ecmod::Num = mtls_ecmod::Num { .. }, y: mtls_ecmod::Num = mtls_ecmod::Num { .. }, z: mtls_ecmod::Num = mtls_ecmod::Num { .. } }
struct PublicKey { point: Point = Point { .. }, active: bool = false }
fn ecdsa_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid P-256 public key"; } if rc == 2 { return "unsupported algorithm"; } if rc == 3 { return "invalid signature encoding"; } return "signature mismatch"; }
fn prime() -> mtls_ecmod::Field { return mtls_ecmod::field("\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"); }
fn order() -> mtls_ecmod::Field { return mtls_ecmod::field("\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"); }
fn base(f: const mtls_ecmod::Field&) -> Point {
    return Point { x: mtls_ecmod::enter(f, mtls_ecmod::load("\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96")), y: mtls_ecmod::enter(f, mtls_ecmod::load("\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5")), z: f.one };
}
fn twice(f: const mtls_ecmod::Field&, a: mtls_ecmod::Num) -> mtls_ecmod::Num { return mtls_ecmod::add(f, a, a); }
fn square(f: const mtls_ecmod::Field&, a: mtls_ecmod::Num) -> mtls_ecmod::Num { return mtls_ecmod::mul(f, a, a); }
fn inverse(f: const mtls_ecmod::Field&, a: mtls_ecmod::Num) -> mtls_ecmod::Num {
    let exp = mtls_ecmod::sub_raw(f.modulus, mtls_ecmod::small(2), 8); return mtls_ecmod::power(f, a, exp, 256);
}
// Jacobian point doubling for a = -3.
fn double_point(f: const mtls_ecmod::Field&, p: Point) -> Point {
    if mtls_ecmod::zero(p.z, 8) || mtls_ecmod::zero(p.y, 8) { return Point { .. }; }
    let delta = square(f, p.z); let gamma = square(f, p.y); let beta = mtls_ecmod::mul(f, p.x, gamma);
    let factor = mtls_ecmod::mul(f, mtls_ecmod::sub(f, p.x, delta), mtls_ecmod::add(f, p.x, delta));
    let alpha = mtls_ecmod::add(f, twice(f, factor), factor);
    let four = twice(f, twice(f, beta)); let x = mtls_ecmod::sub(f, square(f, alpha), twice(f, four));
    let z = twice(f, mtls_ecmod::mul(f, p.y, p.z));
    let y = mtls_ecmod::sub(f, mtls_ecmod::mul(f, alpha, mtls_ecmod::sub(f, four, x)), twice(f, twice(f, twice(f, square(f, gamma)))));
    return Point { x: x, y: y, z: z };
}
// The second operand has affine coordinates (z = 1).
fn plus(f: const mtls_ecmod::Field&, p: Point, q: Point) -> Point {
    if mtls_ecmod::zero(p.z, 8) { return q; }
    let zz = square(f, p.z);
    let h = mtls_ecmod::sub(f, mtls_ecmod::mul(f, q.x, zz), p.x);
    let r = mtls_ecmod::sub(f, mtls_ecmod::mul(f, q.y, mtls_ecmod::mul(f, p.z, zz)), p.y);
    if mtls_ecmod::zero(h, 8) { if mtls_ecmod::zero(r, 8) { return double_point(f, p); } return Point { .. }; }
    let hh = square(f, h); let hhh = mtls_ecmod::mul(f, h, hh); let v = mtls_ecmod::mul(f, p.x, hh);
    let x = mtls_ecmod::sub(f, mtls_ecmod::sub(f, square(f, r), hhh), twice(f, v));
    let y = mtls_ecmod::sub(f, mtls_ecmod::mul(f, r, mtls_ecmod::sub(f, v, x)), mtls_ecmod::mul(f, p.y, hhh));
    return Point { x: x, y: y, z: mtls_ecmod::mul(f, p.z, h) };
}
fn release(key: PublicKey&) { key = PublicKey { .. }; }
fn init(key: PublicKey&, encoded: const u8[:]) -> i64 {
    if encoded.len != 65 || encoded[0] != 4 { return 1; }
    let f = prime(); let x = mtls_ecmod::load(encoded[1..33]); let y = mtls_ecmod::load(encoded[33..]);
    if mtls_ecmod::cmp(x, f.modulus, 8) >= 0 || mtls_ecmod::cmp(y, f.modulus, 8) >= 0 { return 1; }
    let a = mtls_ecmod::enter(f, x); let b = mtls_ecmod::enter(f, y); let coef = mtls_ecmod::enter(f, mtls_ecmod::load("\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7\xb3\xeb\xbd\x55\x76\x98\x86\xbc\x65\x1d\x06\xb0\xcc\x53\xb0\xf6\x3b\xce\x3c\x3e\x27\xd2\x60\x4b"));
    let cube = mtls_ecmod::mul(f, square(f, a), a); let rhs = mtls_ecmod::add(f, mtls_ecmod::sub(f, cube, mtls_ecmod::add(f, twice(f, a), a)), coef);
    if mtls_ecmod::cmp(square(f, b), rhs, 8) != 0 { return 1; }
    key = PublicKey { point: Point { x: a, y: b, z: f.one }, active: true }; return 0;
}
fn integer(s: const u8[:], p: i64&, value: mtls_ecmod::Num&) -> bool {
    if s.len - p < 3 || s[p] != 2 { return false; } let size = s[p + 1] as i64; p += 2;
    if size < 1 || size > 33 || size > s.len - p || s[p] >= 128 { return false; }
    let end = p + size; if s[p] == 0 && size > 1 { if s[p + 1] < 128 { return false; } p += 1; }
    if end - p > 32 { return false; } value = mtls_ecmod::load(s[p..end]); p = end; return true;
}
fn verify_ecdsa(key: const PublicKey&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if !key.active { return 1; }
    var r = mtls_ecmod::Num { .. }; var s = mtls_ecmod::Num { .. };
    if algorithm == "ES256" {
        if signature.len != 64 { return 3; } r = mtls_ecmod::load(signature[0..32]); s = mtls_ecmod::load(signature[32..]);
    } else if algorithm == "ECDSA-P256-SHA256-DER" {
        if signature.len < 8 || signature.len > 72 || signature[0] != 48 || signature[1] != signature.len - 2 { return 3; }
        var p = 2; if !integer(signature, p, r) || !integer(signature, p, s) || p != signature.len { return 3; }
    } else { return 2; }
    let n = order(); if mtls_ecmod::zero(r, 8) || mtls_ecmod::zero(s, 8) || mtls_ecmod::cmp(r, n.modulus, 8) >= 0 || mtls_ecmod::cmp(s, n.modulus, 8) >= 0 { return 3; }
    let hash = mtls_sha::sha256(message); var z = mtls_ecmod::load(hash);
    if mtls_ecmod::cmp(z, n.modulus, 8) >= 0 { z = mtls_ecmod::sub_raw(z, n.modulus, 8); }
    let w = inverse(n, mtls_ecmod::enter(n, s)); let a = mtls_ecmod::mul(n, w, z); let b = mtls_ecmod::mul(n, w, r);
    let f = prime(); let g = base(f); var sum = Point { .. };
    for i in 256 {
        sum = double_point(f, sum); if mtls_ecmod::bit(a, 255 - i) { sum = plus(f, sum, g); } if mtls_ecmod::bit(b, 255 - i) { sum = plus(f, sum, key.point); }
    }
    if mtls_ecmod::zero(sum.z, 8) { return 4; }
    var x = mtls_ecmod::leave(f, mtls_ecmod::mul(f, sum.x, inverse(f, square(f, sum.z))));
    if mtls_ecmod::cmp(x, n.modulus, 8) >= 0 { x = mtls_ecmod::sub_raw(x, n.modulus, 8); }
    return if mtls_ecmod::cmp(x, r, 8) == 0 { 0 } else { 4 };
}
