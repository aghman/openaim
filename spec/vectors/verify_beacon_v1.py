#!/usr/bin/env python3
"""Independent check of spec/vectors/beacon_v1.json (spec/wire.md §12).

Uses only the Python standard library, with a textbook RFC 8032 Ed25519 and
RFC 8439 ChaCha20-Poly1305, so it shares no code with the Go implementation.
From Alice's identity seed, her presence keys and each beacon's fields it
recomputes every byte: the beacon signing seed and key, the presence tags,
the PRESENCE protobuf, the inner payload, the padded block, the signature,
msg_id, K_beacon and the whole frame. It then opens each frame again and
checks that tampering and the forgeries a buddy could try all fail.

    python3 -I spec/vectors/verify_beacon_v1.py spec/vectors/beacon_v1.json
"""
import hashlib
import hmac
import json
import sys

# --- Ed25519 (RFC 8032 §5.1), not constant time: it only checks vectors -------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def ed_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, hh = b - a, d - c, d + c, b + a
    return (e * f % P, g * hh % P, f * g % P, e * hh % P)


def ed_mul(k: int, p):
    q = (0, 1, 1, 0)
    while k:
        if k & 1:
            q = ed_add(q, p)
        p, k = ed_add(p, p), k >> 1
    return q


def ed_encode(p) -> bytes:
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def ed_decode(b: bytes):
    """Strict decoding: y < p, and x = 0 only with the sign bit clear."""
    n = int.from_bytes(b, "little")
    y, sign = n & ((1 << 255) - 1), n >> 255
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return (x, y, 1, x * y % P)


BASE = ed_decode((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def sha512_int(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def ed_secret(seed: bytes):
    h = hashlib.sha512(seed).digest()
    return int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254), h[32:]


def ed_public(seed: bytes) -> bytes:
    return ed_encode(ed_mul(ed_secret(seed)[0], BASE))


def ed_sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = ed_secret(seed)
    pub = ed_encode(ed_mul(a, BASE))
    r = sha512_int(prefix, msg) % L
    big_r = ed_encode(ed_mul(r, BASE))
    k = sha512_int(big_r, pub, msg) % L
    return big_r + ((r + k * a) % L).to_bytes(32, "little")


def ed_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Cofactorless, rejecting S ≥ ℓ and comparing R byte for byte, as Go's
    crypto/ed25519 does (spec §4.6 rule 5)."""
    a = ed_decode(pub)
    if a is None or len(sig) != 64:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    k = sha512_int(sig[:32], pub, msg) % L
    neg_a = ((P - a[0]) % P, a[1], a[2], (P - a[3]) % P)
    return ed_encode(ed_add(ed_mul(s, BASE), ed_mul(k, neg_a))) == sig[:32]


# --- ChaCha20-Poly1305 (RFC 8439) --------------------------------------------

M32 = 0xFFFFFFFF


def quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] ^= s[a]; s[d] = (s[d] << 16 | s[d] >> 16) & M32
    s[c] = (s[c] + s[d]) & M32; s[b] ^= s[c]; s[b] = (s[b] << 12 | s[b] >> 20) & M32
    s[a] = (s[a] + s[b]) & M32; s[d] ^= s[a]; s[d] = (s[d] << 8 | s[d] >> 24) & M32
    s[c] = (s[c] + s[d]) & M32; s[b] ^= s[c]; s[b] = (s[b] << 7 | s[b] >> 25) & M32


def words(b: bytes):
    return [int.from_bytes(b[i:i + 4], "little") for i in range(0, len(b), 4)]


def chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = words(b"expand 32-byte k") + words(key) + [counter] + words(nonce)
    s = list(state)
    for _ in range(10):
        quarter(s, 0, 4, 8, 12); quarter(s, 1, 5, 9, 13); quarter(s, 2, 6, 10, 14); quarter(s, 3, 7, 11, 15)
        quarter(s, 0, 5, 10, 15); quarter(s, 1, 6, 11, 12); quarter(s, 2, 7, 8, 13); quarter(s, 3, 4, 9, 14)
    return b"".join(((x + y) & M32).to_bytes(4, "little") for x, y in zip(s, state))


def chacha20_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha_block(key, 1 + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], ks))
    return bytes(out)


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc, p = 0, 2**130 - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % p
    return ((acc + s) % 2**128).to_bytes(16, "little")


def aead_tag(key: bytes, nonce: bytes, ad: bytes, ct: bytes) -> bytes:
    pad = lambda b: b"\x00" * (-len(b) % 16)
    mac = ad + pad(ad) + ct + pad(ct) + len(ad).to_bytes(8, "little") + len(ct).to_bytes(8, "little")
    return poly1305(chacha_block(key, 0, nonce)[:32], mac)


def aead_seal(key: bytes, nonce: bytes, pt: bytes, ad: bytes) -> bytes:
    ct = chacha20_xor(key, nonce, pt)
    return ct + aead_tag(key, nonce, ad, ct)


def aead_open(key: bytes, nonce: bytes, sealed: bytes, ad: bytes):
    ct, tag = sealed[:-16], sealed[-16:]
    if not hmac.compare_digest(aead_tag(key, nonce, ad, ct), tag):
        return None
    return chacha20_xor(key, nonce, ct)


# --- HKDF, HMAC, protobuf ------------------------------------------------------


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes) -> bytes:
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()  # one block: 32 bytes


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def presence_body(state: int, idle: int, rev: int, node: int) -> bytes:
    """Deterministic proto3 encoding of openaim.v1.Presence: zero fields are
    omitted, my_mesh_node is fixed32."""
    b = b""
    for num, v in ((1, state), (2, idle), (3, rev)):
        if v:
            b += varint(num << 3) + varint(v)
    if node:
        b += varint(4 << 3 | 5) + node.to_bytes(4, "little")
    return b


# --- The checks ----------------------------------------------------------------

LABEL = b"openaim/v1/beacon"
VER_KIND = bytes([1 << 5 | 4])  # version 1, kind 4 BEACON
FRAME_LEN, HEADER_LEN, BLOCK_LEN, SIG_LEN, TAG_LEN = 128, 17, 31, 64, 16
MAX_INNER = BLOCK_LEN - 1
NONCE = b"\x00" * 12


def presence_tag(k: bytes, day: int) -> bytes:
    return hmac.new(k, LABEL + b"/tag" + day.to_bytes(4, "big"), hashlib.sha256).digest()[:8]


def main(path: str) -> int:
    v = json.load(open(path))
    h = bytes.fromhex
    checks = []

    def check(name, got, want):
        checks.append((name, got == want))
        if got != want:
            print(f"MISMATCH {name}: got {got.hex() if isinstance(got, bytes) else got}")

    check("layout adds up", HEADER_LEN + BLOCK_LEN + SIG_LEN + TAG_LEN, FRAME_LEN)
    a_seed, a_ed = h(v["alice_seed"]), h(v["alice_ed25519"])
    check("alice_ed25519 (keygen)", ed_public(a_seed), a_ed)
    day = v["day"]

    keys = {}
    for k in v["keys"]:
        n = "key " + k["name"]
        pk = h(k["presence_key"])
        k_siv = hkdf_expand(pk, LABEL + b"/siv")
        check(n + " k_siv", k_siv, h(k["k_siv"]))
        seed = hkdf_expand(hkdf_extract(pk, a_seed), LABEL + b"/key")
        check(n + " beacon_seed", seed, h(k["beacon_seed"]))
        bk = ed_public(seed)
        check(n + " beacon_key", bk, h(k["beacon_key"]))
        check(n + " beacon_key isn't the identity key", bk != a_ed and bk[:31] != a_ed[:31], True)
        tags = {}
        for t in k["presence_tags"]:
            tags[t["day"]] = presence_tag(pk, t["day"])
            check(f"{n} presence_tag day {t['day']}", tags[t["day"]], h(t["tag"]))
        check(n + " tag table is day ± 1", sorted(tags), [day - 1, day, day + 1])
        keys[k["name"]] = (pk, k_siv, seed, bk, tags)

    # A buddy who forges: Bob's seed from v1.json, holding Alice's presence key.
    mallory_seed = hkdf_expand(hkdf_extract(keys["current"][0], b"\xb0" * 32), LABEL + b"/key")

    for b in v["beacons"]:
        n = b["name"]
        pk, k_siv, seed, bk, tags = keys[b["key"]]
        body = presence_body(b["state"], b["idle_minutes"], b["away_rev"], b["my_mesh_node"])
        check(n + " body", body, h(b["body"]))
        check(n + " state valid", 1 <= b["state"] <= 3 and b["idle_minutes"] <= 525600, True)
        check(n + " flags only clock-unsynced", b["flags"] & ~4, 0)
        ts = b["timestamp"]
        inner = bytes([3, b["flags"]]) + ts.to_bytes(4, "big") + b"\x00" + body  # PRESENCE, seq 0
        check(n + " inner", inner, h(b["inner"]))
        check(n + " inner fits", len(inner) <= MAX_INNER, True)
        tag = tags[ts // 86400]  # the tag is for the day of the timestamp
        check(n + " presence_tag", tag, h(b["presence_tag"]))
        block = bytes([len(inner)]) + inner + b"\x00" * (BLOCK_LEN - 1 - len(inner))
        check(n + " block", block, h(b["block"]))
        signed = LABEL + b"/sig" + VER_KIND + tag + block
        check(n + " signed_message", signed, h(b["signed_message"]))
        sig = ed_sign(seed, signed)
        check(n + " signature (sign)", sig, h(b["signature"]))
        check(n + " signature (verify)", ed_verify(bk, signed, sig), True)
        check(n + " not verifiable under the identity key", ed_verify(a_ed, signed, sig), False)
        pt = block + sig
        check(n + " plaintext", pt, h(b["plaintext"]))
        msg_id = hmac.new(k_siv, pt, hashlib.sha256).digest()[:8]
        check(n + " msg_id", msg_id, h(b["msg_id"]))
        k_beacon = hkdf_expand(pk, LABEL + b"/msg" + tag + msg_id)
        check(n + " k_beacon", k_beacon, h(b["k_beacon"]))
        header = VER_KIND + tag + msg_id
        frame = header + aead_seal(k_beacon, NONCE, pt, header)
        check(n + " frame", frame, h(b["frame"]))
        check(n + " frame length", len(frame), FRAME_LEN)
        check(n + " opens", aead_open(k_beacon, NONCE, frame[HEADER_LEN:], header), pt)
        leaks = [x for x in (a_ed, bk, pk) if any(x[j:j + 8] in frame for j in range(25))]
        check(n + " hides keys", leaks, [])

        # Tampering with any header byte fails, whatever key the receiver
        # derives from the edited header.
        ok = True
        for i in range(HEADER_LEN):
            bad = bytearray(header)
            bad[i] ^= 1
            kb = hkdf_expand(pk, LABEL + b"/msg" + bytes(bad[1:9]) + bytes(bad[9:17]))
            ok &= aead_open(kb, NONCE, frame[HEADER_LEN:], bytes(bad)) is None
        check(n + " tampered header fails", ok, True)
        bad = bytearray(frame)
        bad[HEADER_LEN + 3] ^= 0x80
        check(n + " tampered ciphertext fails", aead_open(k_beacon, NONCE, bytes(bad[HEADER_LEN:]), header), None)

        # Forgeries by a buddy, who can pass the AEAD but not the signature.
        forged = mallory_seed
        check(n + " another signer fails", ed_verify(bk, signed, ed_sign(forged, signed)), False)
        if b["my_mesh_node"]:
            fake = bytearray(block)
            fake[1 + len(inner) - 4:1 + len(inner)] = (0x66666666).to_bytes(4, "little")
            check(n + " edited node fails", ed_verify(bk, LABEL + b"/sig" + VER_KIND + tag + bytes(fake), sig), False)
        other_tag = presence_tag(b"\x77" * 32, ts // 86400)
        check(n + " re-wrapped under another presence key fails",
              ed_verify(bk, LABEL + b"/sig" + VER_KIND + other_tag + block, sig), False)

    names = [b["name"] for b in v["beacons"]]
    check("frames all one length", {len(h(b["frame"])) for b in v["beacons"]}, {FRAME_LEN})
    check("vectors cover both keys", {b["key"] for b in v["beacons"]}, set(keys))
    check("vector names unique", len(set(names)), len(names))

    bad = [name for name, ok in checks if not ok]
    print(f"{len(checks) - len(bad)}/{len(checks)} checks passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "spec/vectors/beacon_v1.json"))
