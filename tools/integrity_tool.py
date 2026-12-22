


import argparse
import struct
import sys
import zlib

M32 = 0xFFFFFFFF
P1 = 0x9E3779B1
P2 = 0x85EBCA77
P3 = 0xC2B2AE3D
P4 = 0x27D4EB2F
P5 = 0x165667B1

NXIC_TAG = 0x4E584943
NXIC_VERSION = 1
NXIC_HEADER_SIZE = 16
NXIC_RECORD_SIZE = 12






def _rotl32(x, r):
    return ((x << r) | (x >> (32 - r))) & M32


def _xxh_round(acc, value):
    acc = (acc + value * P2) & M32
    acc = _rotl32(acc, 13)
    return (acc * P1) & M32


def _u32le(data, off):
    return int.from_bytes(data[off:off + 4], "little")


def hash_region(data, seed=0):
    
    b = bytes(data)
    n = len(b)
    i = 0
    if n >= 16:
        limit = n - 16
        v1 = (seed + P1 + P2) & M32
        v2 = (seed + P2) & M32
        v3 = seed & M32
        v4 = (seed - P1) & M32
        while i <= limit:
            v1 = _xxh_round(v1, _u32le(b, i))
            v2 = _xxh_round(v2, _u32le(b, i + 4))
            v3 = _xxh_round(v3, _u32le(b, i + 8))
            v4 = _xxh_round(v4, _u32le(b, i + 12))
            i += 16
        h = (_rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12) +
             _rotl32(v4, 18)) & M32
    else:
        h = (seed + P5) & M32

    h = (h + n) & M32
    while i + 4 <= n:
        h = (h + _u32le(b, i) * P3) & M32
        h = (_rotl32(h, 17) * P4) & M32
        i += 4
    while i < n:
        h = (h + b[i] * P5) & M32
        h = (_rotl32(h, 11) * P1) & M32
        i += 1

    h ^= h >> 15
    h = (h * P2) & M32
    h ^= h >> 13
    h = (h * P3) & M32
    h ^= h >> 16
    return h


def crc32(data, seed=0):
    
    c = (seed ^ M32) & M32
    for byte in bytes(data):
        c ^= byte
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 & (M32 if c & 1 else 0))
    return c ^ M32






def nxic_magic(seed):
    
    x = (seed ^ ((NXIC_TAG * 0x9E3779B1) & M32)) & M32
    x ^= x >> 16
    x = (x * 0x85EBCA6B) & M32
    x ^= x >> 13
    x = (x * 0xC2B2AE35) & M32
    x ^= x >> 16
    return struct.pack("<I", x)


def build_table(seed, regions):
    
    regions = list(regions)
    out = bytearray()
    out += nxic_magic(seed)
    out += struct.pack("<HHII", NXIC_VERSION, 0, len(regions), seed & M32)
    for rva, size, expected in regions:
        out += struct.pack("<III", rva & M32, size & M32, expected & M32)
    return bytes(out)


def parse_table(blob):
    
    blob = bytes(blob)
    if len(blob) < NXIC_HEADER_SIZE:
        raise ValueError("bad NXIC size")
    version, reserved, count, seed = struct.unpack_from("<HHII", blob, 4)
    if blob[:4] != nxic_magic(seed):
        raise ValueError("bad NXIC magic")
    if version != NXIC_VERSION or reserved != 0:
        raise ValueError("unsupported NXIC version/reserved")
    if len(blob) < NXIC_HEADER_SIZE + count * NXIC_RECORD_SIZE:
        raise ValueError("NXIC truncated: count exceeds buffer")
    regions = [struct.unpack_from("<III", blob, NXIC_HEADER_SIZE + i * NXIC_RECORD_SIZE)
               for i in range(count)]
    return seed, regions


def verify_table(blob, image):
    
    try:
        seed, regions = parse_table(blob)
    except ValueError:
        return -1
    image = bytes(image)
    bad = 0
    for rva, size, expected in regions:
        if rva >= len(image) or size > len(image) - rva:
            bad += 1
            continue
        if hash_region(image[rva:rva + size], seed) != expected:
            bad += 1
    return bad






def _next(state):
    state ^= (state << 13) & M32
    state ^= state >> 17
    state ^= (state << 5) & M32
    return state & M32


def crosscheck(path):
    
    state = 0x12345678
    expected = []
    for i in range(100):
        state = _next(state)
        length = state % 256
        buf = bytearray(length)
        for j in range(length):
            state = _next(state)
            buf[j] = (state >> 24) & 0xFF
        state = _next(state)
        seed = state
        expected.append((i, length, seed, hash_region(buf, seed), crc32(buf, seed)))

    lines = [ln.split() for ln in open(path, "r", encoding="ascii") if ln.strip()]
    if len(lines) != len(expected):
        print("crosscheck FAIL: %d lines, expected %d" % (len(lines), len(expected)))
        return 1
    bad = 0
    for fields, exp in zip(lines, expected):
        got = (int(fields[0]), int(fields[1]), int(fields[2], 16),
               int(fields[3], 16), int(fields[4], 16))
        if got != exp:
            bad += 1
            print("crosscheck mismatch at %d: cpp=%r py=%r" % (exp[0], got, exp))
    print("crosscheck: %d/100 buffers match" % (100 - bad))
    return 0 if bad == 0 else 1






def selftest():
    ok = True

    def check(name, cond):
        nonlocal ok
        print("%-24s %s" % (name, "PASS" if cond else "FAIL"))
        ok = ok and cond

    check("crc32('123456789')", crc32(b"123456789") == 0xCBF43926)
    check("crc32 == zlib", crc32(b"hello NXIC", 0x1234) ==
          zlib.crc32(b"hello NXIC", 0x1234))
    check("xxh32 empty seed0", hash_region(b"", 0) == 0x02CC5D05)

    
    image = bytearray(range(256)) * 4
    seed = 0x9E3779B1
    regions = [(0, 64, hash_region(image[0:64], seed)),
               (100, 200, hash_region(image[100:300], seed))]
    blob = build_table(seed, regions)
    check("table size", len(blob) == NXIC_HEADER_SIZE + 2 * NXIC_RECORD_SIZE)
    check("table parse", parse_table(blob) == (seed, regions))
    check("verify clean", verify_table(blob, image) == 0)
    image[101] ^= 0xFF
    check("verify patched", verify_table(blob, image) == 1)
    check("verify bad magic", verify_table(b"XXXX" + blob[4:], image) == -1)
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="NXIC integrity table tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("hash", help="hash a file")
    p.add_argument("file")
    p.add_argument("--seed", type=lambda s: int(s, 0), default=0)

    p = sub.add_parser("build", help="emit an NXIC table")
    p.add_argument("out")
    p.add_argument("--seed", type=lambda s: int(s, 0), default=0)
    p.add_argument("--region", action="append", default=[],
                   metavar="RVA:SIZE[:HASH]", help="hash defaults to --image slice")
    p.add_argument("--image", help="image file used to fill omitted hashes")

    p = sub.add_parser("verify", help="verify an NXIC table against an image")
    p.add_argument("table")
    p.add_argument("image")

    p = sub.add_parser("crosscheck", help="compare with integrity_test hash dump")
    p.add_argument("hashes")

    sub.add_parser("selftest", help="run algorithm/table self-checks")

    args = ap.parse_args(argv)

    if args.cmd == "hash":
        data = open(args.file, "rb").read()
        print("%08X" % hash_region(data, args.seed))
        return 0

    if args.cmd == "build":
        image = open(args.image, "rb").read() if args.image else None
        regions = []
        for spec in args.region:
            parts = spec.split(":")
            if len(parts) not in (2, 3):
                ap.error("bad --region %r" % spec)
            rva, size = int(parts[0], 0), int(parts[1], 0)
            if len(parts) == 3:
                expected = int(parts[2], 0)
            elif image is not None:
                expected = hash_region(image[rva:rva + size], args.seed)
            else:
                ap.error("--region %r needs a hash or --image" % spec)
            regions.append((rva, size, expected))
        blob = build_table(args.seed, regions)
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
        print("verify: %d/%d regions mismatch" %
              (bad, len(parse_table(blob)[1])))
        return 0 if bad == 0 else 1

    if args.cmd == "crosscheck":
        return crosscheck(args.hashes)

    return selftest()


if __name__ == "__main__":
    sys.exit(main())
