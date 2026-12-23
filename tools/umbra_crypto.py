"""Shared crypto primitives for the Umbra tools.

Pure-Python ChaCha20 (RFC 8439), SHA-256 and HMAC-SHA256.  The freestanding
C++ twin lives in stub/umbra_crypto.h; both sides must produce identical
output (see integrity_tool.py crosscheck).
"""
import struct

M32 = 0xFFFFFFFF
KEY_SIZE = 32


# ---------------------------------------------------------------- ChaCha20

def _rotl32(v, c):
    return ((v << c) | (v >> (32 - c))) & M32


def _quarter(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & M32
    x[d] ^= x[a]
    x[d] = _rotl32(x[d], 16)
    x[c] = (x[c] + x[d]) & M32
    x[b] ^= x[c]
    x[b] = _rotl32(x[b], 12)
    x[a] = (x[a] + x[b]) & M32
    x[d] ^= x[a]
    x[d] = _rotl32(x[d], 8)
    x[c] = (x[c] + x[d]) & M32
    x[b] ^= x[c]
    x[b] = _rotl32(x[b], 7)


def chacha20_block(key, counter, nonce):
    if len(key) != KEY_SIZE:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    state = list(struct.unpack("<4I", b"expand 32-byte k"))
    state += list(struct.unpack("<8I", key))
    state += [counter & M32] + list(struct.unpack("<3I", nonce))
    x = state[:]
    for _ in range(10):
        _quarter(x, 0, 4, 8, 12)
        _quarter(x, 1, 5, 9, 13)
        _quarter(x, 2, 6, 10, 14)
        _quarter(x, 3, 7, 11, 15)
        _quarter(x, 0, 5, 10, 15)
        _quarter(x, 1, 6, 11, 12)
        _quarter(x, 2, 7, 8, 13)
        _quarter(x, 3, 4, 9, 14)
    return struct.pack("<16I", *[(x[i] + state[i]) & M32 for i in range(16)])


def chacha20_xor(data, key, nonce=b"\0" * 12, counter=0):
    out = bytearray()
    for off in range(0, len(data), 64):
        block = chacha20_block(key, counter + off // 64, nonce)
        chunk = data[off:off + 64]
        out += bytes(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


# ----------------------------------------------------------------- SHA-256

_K256 = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr32(v, c):
    return ((v >> c) | (v << (32 - c))) & M32


class _Sha256:
    def __init__(self):
        self.h = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
        self.buf = b""
        self.total = 0

    def _compress(self, block):
        w = list(struct.unpack(">16I", block))
        for i in range(16, 64):
            s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)
        a, b, c, d, e, f, g, h = self.h
        for i in range(64):
            s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ (~e & g)
            t1 = (h + s1 + ch + _K256[i] + w[i]) & M32
            s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & M32
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
        self.h = [(x + y) & M32 for x, y in zip(self.h, (a, b, c, d, e, f, g, h))]

    def update(self, data):
        self.total += len(data)
        self.buf += bytes(data)
        while len(self.buf) >= 64:
            self._compress(self.buf[:64])
            self.buf = self.buf[64:]

    def digest(self):
        total = self.total
        pad = b"\x80" + b"\0" * ((55 - total) % 64) + struct.pack(">Q", total * 8)
        clone = _Sha256.__new__(_Sha256)
        clone.h = self.h[:]
        clone.buf = self.buf + pad
        clone.total = 0
        while clone.buf:
            clone._compress(clone.buf[:64])
            clone.buf = clone.buf[64:]
        return struct.pack(">8I", *clone.h)


def sha256(data):
    ctx = _Sha256()
    ctx.update(data)
    return ctx.digest()


def hmac_sha256(key, data):
    key = bytes(key)
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\0")
    inner = sha256(bytes(b ^ 0x36 for b in key) + bytes(data))
    return sha256(bytes(b ^ 0x5C for b in key) + inner)


# ------------------------------------------------------------ key helpers

MASTER_LABEL = b"UMBRA-STUB-MASTER-v1"


def master_key(slot_key):
    """Table-key master derived from the stub slot key (see slot_codec.py)."""
    return hmac_sha256(bytes(slot_key), MASTER_LABEL)


def wrap_key(key, master, label):
    """Reversible key wrap: XOR with a ChaCha20 stream under `master`.

    `label` is a domain separator (at most 12 bytes) used as the nonce, so the
    same key wrapped for NXIT, NXRS and NXIC yields unrelated blobs.  The
    operation is its own inverse.
    """
    key = bytes(key)
    nonce = (bytes(label) + b"\0" * 12)[:12]
    stream = chacha20_xor(b"\0" * len(key), bytes(master), nonce)
    return bytes(a ^ b for a, b in zip(key, stream))


def parse_key(text):
    """Parse a hex seed (1..64 digits, optional 0x) into a 32-byte key."""
    if isinstance(text, int):
        value = text
    else:
        s = str(text).strip().lower()
        if s.startswith("0x"):
            s = s[2:]
        if not s or len(s) > 64:
            raise ValueError("seed must be 1..64 hex digits")
        value = int(s, 16)
    if value < 0 or value >= (1 << 256):
        raise ValueError("seed does not fit in 256 bits")
    return value.to_bytes(KEY_SIZE, "big")


def key_hex(key):
    return bytes(key).hex()


def key_int(key):
    return int.from_bytes(bytes(key), "big")


def prf32(key, label):
    """Domain-separated 32-bit PRF value from a 256-bit key."""
    return int.from_bytes(hmac_sha256(key, label)[:4], "little")


# ------------------------------------------------------------------ tests

def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print("%-32s %s" % (name, "PASS" if cond else "FAIL"))
        ok = ok and cond

    # FIPS 180-4 / RFC 6234
    check("sha256('')",
          sha256(b"").hex() ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    check("sha256('abc')",
          sha256(b"abc").hex() ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    check("sha256(448-bit)",
          sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hex() ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")

    # RFC 4231 test cases 1 and 2
    check("hmac-sha256 tc1",
          hmac_sha256(b"\x0b" * 20, b"Hi There").hex() ==
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    check("hmac-sha256 tc2",
          hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex() ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    # RFC 8439 section 2.3.2 block vector
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    block = chacha20_block(key, 1, nonce)
    check("chacha20 rfc8439 block",
          block[:16].hex() == "10f1e7e4d13b5915500fdd1fa32071c4")

    master = sha256(b"master")
    secret = sha256(b"secret")
    wrapped = wrap_key(secret, master, b"NXIT-KEY")
    check("key wrap roundtrip",
          wrap_key(wrapped, master, b"NXIT-KEY") == secret)
    check("key wrap domain separation",
          wrap_key(wrapped, master, b"NXRS-KEY") != secret)
    check("master key deterministic",
          master_key(b"slot" * 8) == master_key(b"slot" * 8))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(self_test())
