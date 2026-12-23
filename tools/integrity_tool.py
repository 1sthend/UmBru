"""NXIC integrity table tool.

The table is keyed: NXIC_HEADER carries a 256-bit key and every region
record carries a full HMAC-SHA256 tag.  Keep in sync with
stub/integrity.cpp and stub/umbra_crypto.h.
"""
import argparse
import hmac
import struct
import sys

import umbra_crypto

M32 = 0xFFFFFFFF

NXIC_TAG = b"NXIC"
NXIC_HDR_TAG = b"NXIC-HDR"
NXIC_VERSION = 3
NXIC_HEADER_SIZE = 76
NXIC_RECORD_SIZE = 40
NXIC_KEY_SIZE = 32
NXIC_TAG_SIZE = 32


# ------------------------------------------------------------- algorithms

def hash_region(data, key):
    return umbra_crypto.hmac_sha256(key, bytes(data))


def nxic_magic(key):
    return umbra_crypto.hmac_sha256(key, NXIC_TAG)[:4]


def header_tag(key, magic, version, reserved, count):
    """Self-hash of the NXIC header; keep in sync with stub/integrity.cpp."""
    message = (NXIC_HDR_TAG + bytes(magic) +
               struct.pack("<HHI", version, reserved, count))
    return umbra_crypto.hmac_sha256(key, message)


def build_table(key, regions):
    key = bytes(key)
    if len(key) != NXIC_KEY_SIZE:
        raise ValueError("NXIC key must be 32 bytes")
    regions = list(regions)
    magic = nxic_magic(key)
    out = bytearray()
    out += magic
    out += struct.pack("<HHI", NXIC_VERSION, 0, len(regions))
    out += key
    out += header_tag(key, magic, NXIC_VERSION, 0, len(regions))
    for rva, size, expected in regions:
        if len(expected) != NXIC_TAG_SIZE:
            raise ValueError("NXIC tag must be 32 bytes")
        out += struct.pack("<II", rva & M32, size & M32)
        out += bytes(expected)
    return bytes(out)


def parse_table(blob):
    blob = bytes(blob)
    if len(blob) < NXIC_HEADER_SIZE:
        raise ValueError("bad NXIC size")
    magic = blob[:4]
    version, reserved, count = struct.unpack_from("<HHI", blob, 4)
    key = blob[12:44]
    tag = blob[44:76]
    if magic != nxic_magic(key):
        raise ValueError("bad NXIC magic")
    if version != NXIC_VERSION or reserved != 0:
        raise ValueError("unsupported NXIC version/reserved")
    if not hmac.compare_digest(tag, header_tag(key, magic, version, reserved,
                                              count)):
        raise ValueError("bad NXIC header self-hash")
    if len(blob) < NXIC_HEADER_SIZE + count * NXIC_RECORD_SIZE:
        raise ValueError("NXIC truncated: count exceeds buffer")
    regions = []
    for i in range(count):
        off = NXIC_HEADER_SIZE + i * NXIC_RECORD_SIZE
        rva, size = struct.unpack_from("<II", blob, off)
        regions.append((rva, size, blob[off + 8:off + 40]))
    return key, regions


def verify_table(blob, image):
    try:
        key, regions = parse_table(blob)
    except ValueError:
        return -1
    image = bytes(image)
    bad = 0
    for rva, size, expected in regions:
        if rva >= len(image) or size > len(image) - rva:
            bad += 1
            continue
        if hash_region(image[rva:rva + size], key) != expected:
            bad += 1
    return bad


# ------------------------------------------------------- C++ crosscheck

MASK32 = 0xFFFFFFFF


def _next(state):
    state ^= (state << 13) & MASK32
    state ^= state >> 17
    state ^= (state << 5) & MASK32
    return state & MASK32


def crosscheck_vectors():
    state = 0x12345678
    expected = []
    for i in range(100):
        state = _next(state)
        length = state % 256
        buf = bytearray(length)
        for j in range(length):
            state = _next(state)
            buf[j] = (state >> 24) & 0xFF
        key = bytearray()
        for _ in range(8):
            state = _next(state)
            key += struct.pack("<I", state)
        expected.append((i, length, bytes(key), hash_region(buf, bytes(key))))
    return expected


def crosscheck(path):
    expected = crosscheck_vectors()
    lines = [ln.split() for ln in open(path, "r", encoding="ascii") if ln.strip()]
    if len(lines) != len(expected):
        print("crosscheck FAIL: %d lines, expected %d" % (len(lines), len(expected)))
        return 1
    bad = 0
    for fields, exp in zip(lines, expected):
        got = (int(fields[0]), int(fields[1]), bytes.fromhex(fields[2]),
               bytes.fromhex(fields[3]))
        if got != exp:
            bad += 1
            print("crosscheck mismatch at %d: cpp=%r py=%r" % (exp[0], got, exp))
    print("crosscheck: %d/%d buffers match" % (100 - bad, 100))
    return 0 if bad == 0 else 1


# ----------------------------------------------------------------- tests

def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        print("%-28s %s" % (name, "PASS" if cond else "FAIL"))
        ok = ok and cond

    key = umbra_crypto.parse_key("1234ABCD")
    check("hmac-sha256 rfc4231 tc2",
          umbra_crypto.hmac_sha256(
              b"Jefe", b"what do ya want for nothing?").hex() ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    check("chacha20 rfc8439 block",
          umbra_crypto.chacha20_block(
              bytes(range(32)), 1,
              bytes.fromhex("000000090000004a00000000"))[:16].hex() ==
          "10f1e7e4d13b5915500fdd1fa32071c4")

    image = bytes(range(256)) * 4
    regions = [(0, 64, hash_region(image[0:64], key)),
               (100, 200, hash_region(image[100:300], key))]
    blob = build_table(key, regions)
    check("table size", len(blob) == NXIC_HEADER_SIZE + 2 * NXIC_RECORD_SIZE)
    check("table parse", parse_table(blob) == (key, regions))
    check("verify clean", verify_table(blob, image) == 0)
    tampered = bytearray(image)
    tampered[101] ^= 0xFF
    check("verify patched", verify_table(blob, tampered) == 1)
    check("verify bad magic", verify_table(b"XXXX" + blob[4:], image) == -1)
    wrong_key = bytearray(blob)
    wrong_key[12] ^= 0xFF
    check("verify wrong key", verify_table(bytes(wrong_key), image) == -1)
    zeroed = bytearray(blob)
    zeroed[:NXIC_HEADER_SIZE] = bytes(NXIC_HEADER_SIZE)
    check("verify zeroed header", verify_table(bytes(zeroed), image) == -1)
    edited = bytearray(blob)
    struct.pack_into("<I", edited, 8, 0)  # count -> 0 would disable regions
    check("verify edited count", verify_table(bytes(edited), image) == -1)
    return 0 if ok else 1


# ------------------------------------------------------------------- cli

def main(argv=None):
    ap = argparse.ArgumentParser(description="NXIC integrity table tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("hash", help="hash a file")
    p.add_argument("file")
    p.add_argument("--seed", default="0", help="hex key")

    p = sub.add_parser("build", help="emit an NXIC table")
    p.add_argument("out")
    p.add_argument("--seed", default="0", help="hex key")
    p.add_argument("--region", action="append", default=[],
                   metavar="RVA:SIZE[:TAG]", help="tag defaults to --image slice")
    p.add_argument("--image", help="image file used to fill omitted tags")

    p = sub.add_parser("verify", help="verify an NXIC table against an image")
    p.add_argument("table")
    p.add_argument("image")

    p = sub.add_parser("crosscheck",
                       help="compare with tests/crypto_vectors.exe output")
    p.add_argument("hashes")

    sub.add_parser("selftest", help="run algorithm/table self-checks")

    args = ap.parse_args(argv)

    if args.cmd == "hash":
        key = umbra_crypto.parse_key(args.seed)
        data = open(args.file, "rb").read()
        print(hash_region(data, key).hex())
        return 0

    if args.cmd == "build":
        key = umbra_crypto.parse_key(args.seed)
        image = open(args.image, "rb").read() if args.image else None
        regions = []
        for spec in args.region:
            parts = spec.split(":")
            if len(parts) not in (2, 3):
                ap.error("bad --region %r" % spec)
            rva, size = int(parts[0], 0), int(parts[1], 0)
            if len(parts) == 3:
                expected = bytes.fromhex(parts[2])
            elif image is not None:
                expected = hash_region(image[rva:rva + size], key)
            else:
                ap.error("--region %r needs a tag or --image" % spec)
            regions.append((rva, size, expected))
        blob = build_table(key, regions)
        with open(args.out, "wb") as f:
            f.write(blob)
        print("wrote %s (%d bytes, %d regions)" % (args.out, len(blob), len(regions)))
        return 0

    if args.cmd == "verify":
        blob = open(args.table, "rb").read()
        image = open(args.image, "rb").read()
        bad = verify_table(blob, image)
        if bad < 0:
            print("verify: invalid NXIC table")
            return 2
        print("verify: %d/%d regions mismatch" % (bad, len(parse_table(blob)[1])))
        return 0 if bad == 0 else 1

    if args.cmd == "crosscheck":
        return crosscheck(args.hashes)

    return selftest()


if __name__ == "__main__":
    sys.exit(main())
