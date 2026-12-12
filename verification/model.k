import std;
import identity_mtls from "..";
fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    let good = "\x30\x82\x01\x95\x30\x82\x01\x3b\xa0\x03\x02\x01\x02\x02\x01\x01\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0f\x6c\x6f\x63\x61\x6c\x2d\x63\x6c\x69\x65\x6e\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x17\x0d\x32\x37\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x30\x36\x31\x15\x30\x13\x06\x03\x55\x04\x0a\x0c\x0c\x73\x79\x73\x74\x65\x6d\x3a\x6e\x6f\x64\x65\x73\x31\x1d\x30\x1b\x06\x03\x55\x04\x03\x0c\x14\x73\x79\x73\x74\x65\x6d\x3a\x6e\x6f\x64\x65\x3a\x77\x6f\x72\x6b\x65\x72\x2d\x31\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x7e\xa7\xc9\xaf\x80\x25\xfc\x73\x17\x4d\x4e\x4b\xb0\x80\x61\x26\xa1\xbb\x28\x39\xd9\xf7\xa3\x2f\x21\x06\x18\x5a\xbc\xae\xbc\x15\x6b\xc8\x0e\xf5\xc5\x60\x6a\xe1\x1a\x22\x6f\xa7\xc7\xd7\x0c\x2c\xbb\x14\x20\x0c\xbb\x4a\x9d\xb0\x10\x3d\x3e\x7c\x1b\xa3\x3e\x6d\xa3\x56\x30\x54\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa0\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\xec\x62\x1e\x97\xca\xf3\x13\xc3\x5e\x46\x61\x14\xdd\xc9\x97\xa2\x8b\xc2\x70\x16\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x20\x07\xf3\x2a\xa3\xda\xf5\x22\xc5\x1f\xca\x01\x14\xdd\x55\x49\xa2\xd9\x5c\x6e\xb0\x91\xb0\x09\xef\xf6\xab\x3d\x08\xde\x04\x5a\x1b\x02\x21\x00\xf4\x46\xbd\x89\xd6\x86\x8a\x1c\x4d\x6b\x8c\xae\x44\x58\xd3\xeb\x7e\xfe\x42\x37\x31\x16\x19\x30\x0e\x95\x27\x42\x8f\xf2\x09\xb2";
    let issuer = "\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0f\x6c\x6f\x63\x61\x6c\x2d\x63\x6c\x69\x65\x6e\x74\x2d\x63\x61";
    let ca = "\x04\xdf\x44\x35\xee\x77\xfd\xf6\xd4\x8b\xca\x84\x38\x1f\xa2\xce\x08\x6a\xbb\xb0\xc9\x3d\x02\x22\x28\x15\x78\xb2\x63\x97\xb3\x1b\x68\xcc\x4c\x64\x0d\xdc\xde\xde\xc3\x09\x04\xf7\xcb\xe1\xea\x77\x79\xd3\xc8\xde\x11\xb5\x09\x89\xcc\xef\xef\x80\xde\xed\x58\xf4\x8b";
    let digest = "\x3e\x09\x22\x7a\xf6\x7e\x3f\x42\xbc\x90\x2f\x79\xbf\xf6\x4a\x4c\xbd\x03\x62\x4f\x2b\x84\x42\x3e\xf9\x6c\xd4\x94\x92\xe4\x25\x82";
    let proof = "\x30\x46\x02\x21\x00\xb6\xf8\x8f\x8e\xb0\xe9\x49\x24\x50\xc5\x57\xd1\x6a\xec\x12\x07\x87\xea\xf3\xcf\x3f\xdb\xce\xf2\xf6\x30\xe8\x91\x88\x33\x92\x31\x02\x21\x00\xe0\x8d\x06\xc6\x32\xd4\xf7\x1b\xff\xf2\x85\xe8\x48\x88\xf3\x0d\x29\x8d\xb3\x2b\x73\x50\xaf\x72\x40\xc5\x94\x48\xe0\xad\x9d\x06";
    let times = [20251231235959, 20260101000000, 20260601000000, 20270101000000, 20270101000001]; var k = 0;
    for a in 5 { for b in 5 { for c in 4 {
        var p = identity_mtls::Policy { "worker-1", issuer, ca, false }; if b == 1 { p.node = "worker-2"; } if b == 2 { p.revoked = true; } if b == 3 { p.issuer = "bad"; } if b == 4 { p.ca[3] ^= 1; }
        var h = str(digest); var sig = str(proof); if c == 1 { h[0] ^= 1; } if c == 2 { sig[sig.len - 1] ^= 1; } if c == 3 { h.pop(); }
        var out = identity_mtls::Peer { node: "prior", .. }; let rc = identity_mtls::peer_identity(good, p, times[a], h, sig, out);
        let want = a > 0 && a < 4 && b == 0 && c == 0;
        law(k, want, rc == 0, if want { out.node[..] == "worker-1" && out.serial[..] == "\x01" && out.expires == 20270101000000 } else { out.node[..] == "prior" && out.expires == 0 }); k += 1;
    } } }
    enrollment_cases();
}
fn enrollment_cases() {
    // RFC 6979 A.2.5 public example. Certificates are isolated test fixtures.
    let example = "\x30\x77\x02\x01\x01\x04\x20\xc9\xaf\xa9\xd8\x45\xba\x75\x16\x6b\x5c\x21\x57\x67\xb1\xd6\x93\x4e\x50\xc3\xdb\x36\xe8\x9b\x12\x7b\x8a\x62\x2b\x12\x0f\x67\x21\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99";
    let bundle = "-----BEGIN CERTIFICATE-----\nMIIBnzCCAUWgAwIBAgIBKjAKBggqhkjOPQQDAjATMREwDwYDVQQDDAhJc29sYXRl\nZDAeFw0yNjEyMTIxNjMwMTlaFw0yNzEyMTIxNjMwMTlaMDYxFTATBgNVBAoMDHN5\nc3RlbTpub2RlczEdMBsGA1UEAwwUc3lzdGVtOm5vZGU6d29ya2VyLWEwWTATBgcq\nhkjOPQIBBggqhkjOPQMBBwNCAARg/tS6JVqdMclh63TGNW1owEm4kjth+mzmaWIu\nYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZo2cwZTAOBgNVHQ8B\nAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFBqVaVebzjKa\nlC0HacnAtWQxVjcQMB8GA1UdIwQYMBaAFNJl34zyNpyuez28V0KVxPUeFnq8MAoG\nCCqGSM49BAMCA0gAMEUCIE2vCcAvviWOfDV+EU1XyEKu6rCSWhyApJaM6e0iVkHx\nAiEAt71WudE9JFPQ5GnqhZ5qvWWEBHO1ANLvghvOLxf5sEA=\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBijCCATGgAwIBAgIUK7ptHkydozk7ikLx+s9QmN3SBocwCgYIKoZIzj0EAwIw\nEzERMA8GA1UEAwwISXNvbGF0ZWQwHhcNMjYxMjEyMTYzMDE5WhcNMzIwNjAzMTYz\nMDE5WjATMREwDwYDVQQDDAhJc29sYXRlZDBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABOGxRAoR8+rpm6uSV9v9GwA6B67H6a/X6lmSmLiPAxMt1/Q1Ah5U25/B7ZHe\nDuUdbwrF/SByXCE6j4qJCN2Ng66jYzBhMB0GA1UdDgQWBBTSZd+M8jacrns9vFdC\nlcT1HhZ6vDAfBgNVHSMEGDAWgBTSZd+M8jacrns9vFdClcT1HhZ6vDAPBgNVHRMB\nAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAKBggqhkjOPQQDAgNHADBEAiBqE9Vn\nvUTspRO6SWrYHPsSoVqWziidXzTZgGEAEAo5LwIgdDVwQ4BBzZpme78dSlZqNXwG\nXbViCCCTcDUyQuLpmvM=\n-----END CERTIFICATE-----\n";
    let anchor = "\x30\x82\x01\x8a\x30\x82\x01\x31\xa0\x03\x02\x01\x02\x02\x14\x2b\xba\x6d\x1e\x4c\x9d\xa3\x39\x3b\x8a\x42\xf1\xfa\xcf\x50\x98\xdd\xd2\x06\x87\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x13\x31\x11\x30\x0f\x06\x03\x55\x04\x03\x0c\x08\x49\x73\x6f\x6c\x61\x74\x65\x64\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x33\x30\x31\x39\x5a\x17\x0d\x33\x32\x30\x36\x30\x33\x31\x36\x33\x30\x31\x39\x5a\x30\x13\x31\x11\x30\x0f\x06\x03\x55\x04\x03\x0c\x08\x49\x73\x6f\x6c\x61\x74\x65\x64\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xe1\xb1\x44\x0a\x11\xf3\xea\xe9\x9b\xab\x92\x57\xdb\xfd\x1b\x00\x3a\x07\xae\xc7\xe9\xaf\xd7\xea\x59\x92\x98\xb8\x8f\x03\x13\x2d\xd7\xf4\x35\x02\x1e\x54\xdb\x9f\xc1\xed\x91\xde\x0e\xe5\x1d\x6f\x0a\xc5\xfd\x20\x72\x5c\x21\x3a\x8f\x8a\x89\x08\xdd\x8d\x83\xae\xa3\x63\x30\x61\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\xd2\x65\xdf\x8c\xf2\x36\x9c\xae\x7b\x3d\xbc\x57\x42\x95\xc4\xf5\x1e\x16\x7a\xbc\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\xd2\x65\xdf\x8c\xf2\x36\x9c\xae\x7b\x3d\xbc\x57\x42\x95\xc4\xf5\x1e\x16\x7a\xbc\x30\x0f\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x05\x30\x03\x01\x01\xff\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x02\x04\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x6a\x13\xd5\x67\xbd\x44\xec\xa5\x13\xba\x49\x6a\xd8\x1c\xfb\x12\xa1\x5a\x96\xce\x28\x9d\x5f\x34\xd9\x80\x61\x00\x10\x0a\x39\x2f\x02\x20\x74\x35\x70\x43\x80\x41\xcd\x9a\x66\x7b\xbf\x1d\x4a\x56\x6a\x35\x7c\x06\x5d\xb5\x62\x08\x20\x93\x70\x35\x32\x42\xe2\xe9\x9a\xf3";
    var request = str("");
    assert(identity_mtls::node_request(example, request));
    for i in 32 {
        var key = str(example);
        if (i & 1) != 0 { key[7] ^= 1; }
        if (i & 2) != 0 { key[50] ^= 1; }
        if (i & 4) != 0 { key[120] ^= 1; }
        if (i & 8) != 0 { key.pop(); }
        let prefix = if i >= 16 { "prior" } else { "" };
        var dest = str(prefix);
        let ok = identity_mtls::node_request(key, dest);
        law(100 + i, i == 0, ok, if i == 0 { dest[..] == request[..] } else { dest[..] == prefix });
    }
    let mark: u8[65] = [42; 65];
    for i in 64 {
        var data = str(request);
        if (i & 1) != 0 { data[9] ^= 1; }
        if (i & 2) != 0 { data[38] ^= 1; }
        if (i & 4) != 0 { data[114] ^= 1; }
        if (i & 8) != 0 { data[data.len - 1] ^= 1; }
        if (i & 16) != 0 { data.push(0); }
        var dst = mark;
        let size = if i < 32 { 65 } else { 64 };
        let ok = identity_mtls::request_point(data, dst[..size]);
        law(132 + i, i == 0, ok, if i == 0 { dst[..] == example[56..] } else { dst[..] == mark[..] });
    }
    // Second valid key uses the published generator and scalar one.
    var different = str(example);
    let generator = "\x04\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5";
    for i in 32 { different[7 + i] = 0; }
    different[38] = 1;
    for i in 65 { different[56 + i] = generator[i]; }
    assert(identity_mtls::local_key(different));
    for i in 128 {
        let name = if (i & 1) == 0 { "worker-a" } else { "worker-b" };
        let time = if (i & 2) == 0 { 20270301000000 } else { 20290301000000 };
        var response = str(bundle);
        if (i & 4) != 0 { response.append(bundle); }
        if (i & 8) != 0 { response[40] = 33; }
        var root = str(anchor);
        if (i & 16) != 0 { root[0] ^= 1; }
        let prefix = if (i & 32) == 0 { "" } else { "prior" };
        var out = str(prefix);
        var peer = identity_mtls::Peer { node: "prior", .. };
        let ok = identity_mtls::accept_bundle(response, root, name, time, if i < 64 { example } else { different[..] }, out, peer);
        let post = if i == 0 { peer.node[..] == "worker-a" && peer.serial[..] == "*" && out.len > 200 } else { peer.node[..] == "prior" && peer.serial.len == 0 && out[..] == prefix };
        law(196 + i, i == 0, ok, post);
    }
    renewal_cases(example, anchor, bundle);
}
fn renewal_cases(key: const u8[:], anchor: const u8[:], bundle: const u8[:]) {
    let starts = [19500101000000, 19991230235959, 20000229093000, 20231115140300, 20240228211700, 20261231235959, 20380119031407, 20490901000000];
    let ends = [19500430235959, 19500501000000, 19500501000001, 20000428235958, 20000428235959, 20000429000000, 20000628092959, 20000628093000, 20000628093001, 20240314140259, 20240314140300, 20240314140301, 20240627211659, 20240627211700, 20240627211701, 20270430235958, 20270430235959, 20270501000000, 20380519031406, 20380519031407, 20380519031408, 20491229235959, 20491230000000, 20491230000001];
    for i in 24 {
        let ok = identity_mtls::renewal_due(ends[i], starts[i / 3]);
        law(324 + i, i % 3 != 2, ok, identity_mtls::renewal_due(starts[i / 3], ends[i]));
    }
    let at: i64 = 20270301000000;
    let current = identity_mtls::Peer { "worker-a", "prior", 20270303000000 };
    var initial = identity_mtls::Renewal { .. };
    assert(identity_mtls::init_renewal(initial, current, 7, key, anchor));
    var csr = str("");
    assert(identity_mtls::poll_renewal(initial, at, 100, key, csr) == 1);
    for i in 64 {
        var state = initial;
        let id = if (i & 1) == 0 { 1 } else { 2 };
        let tick = if (i & 2) == 0 { 30099 } else { 30100 };
        let response = if (i & 4) == 0 { bundle } else { "" };
        let confirmed = (i & 8) == 0;
        let ack = if (i & 16) == 0 { 1 } else { 0 };
        let time = if (i & 32) == 0 { at } else { 20270901000000 };
        var leaf = str("");
        let staged = identity_mtls::stage_renewal(state, id, time, tick, response, anchor, key, leaf);
        let expect_stage = (i & 39) == 0;
        let prior = state.generation == 7 && state.active.serial[..] == "prior" && staged == expect_stage && (leaf.len > 0) == expect_stage;
        let accepted = identity_mtls::finish_renewal(state, ack, 30101, confirmed);
        let changed = state.generation == 8;
        let post = if i == 0 { accepted && state.phase == 0 && state.active.serial[..] == "*" && state.next_ms == 30101 && !identity_mtls::finish_renewal(state, 1, 30102, true) } else { state.generation == 7 && state.active.serial[..] == "prior" };
        law(348 + i, i == 0, changed, prior && post);
    }
    for i in 16 {
        var state = initial;
        let timeout = (i & 1) != 0;
        var empty = str("");
        if timeout { assert(identity_mtls::poll_renewal(state, at, 30100, key, empty) == 0); }
        else { assert(identity_mtls::finish_renewal(state, 1, 30100, false)); }
        let ticks = [30099, 30100, 31099, 31100, 31101, 31200, 60000, 61000];
        let rc = identity_mtls::poll_renewal(state, at, ticks[i / 2], key, empty);
        let expected = i >= 6;
        let post = state.generation == 7 && state.active.serial[..] == "prior" && state.delay_ms == 2000 && (if expected { rc == 2 && empty[..] == csr[..] && state.phase == 1 } else { rc == (if i < 2 { -1 } else { 0 }) && empty.len == 0 && state.phase == 0 });
        law(412 + i, expected, rc > 0, post);
    }
}
