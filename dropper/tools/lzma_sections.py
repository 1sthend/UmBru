#!/usr/bin/env python3
"""LZMA-compressed first-stage section payloads (chunked, small table).

Payload blob (NXLZ) layout, all little endian:

  header, 28 bytes
    0x00  char magic[4]      'NXLZ'
    0x04  u16  version       1
    0x06  u16  flags         0
    0x08  u32  chunk_count
    0x0C  u32  dst_size      total uncompressed size
    0x10  u32  src_size      total compressed chunk bytes
    0x14  u8   props[5]      LZMA properties: (pb*5+lp)*9+lc, dict size u32
    0x19  u8   reserved[3]   0

  table, 16 bytes per chunk
    0x00  u32  dst_off       offset in the uncompressed payload
    0x04  u32  dst_size
    0x08  u32  src_off       offset in the compressed data area
    0x0C  u32  src_size

  data: chunk_count raw LZMA1 streams, each an independent chunk.

Each chunk is compressed with the same filter (lc=3, lp=0, pb=2 by default)
and a dictionary at least as large as one chunk, so the C++ side can decode
chunks one at a time with a bounded dictionary.

Usage:
  python lzma_sections.py pack <in> <out> [--chunk <bytes>] [--dict <bytes>]
  python lzma_sections.py unpack <in> <out>
  python lzma_sections.py selftest
"""
import lzma
import struct
import sys

MAGIC = b"NXLZ"
VERSION = 1
HEADER_SIZE = 28
RECORD_SIZE = 16
DEFAULT_CHUNK = 0x10000
DEFAULT_DICT = 0x10000
DEFAULT_LC, DEFAULT_LP, DEFAULT_PB = 3, 0, 2


def props_byte(lc=DEFAULT_LC, lp=DEFAULT_LP, pb=DEFAULT_PB):
    return (pb * 5 + lp) * 9 + lc


def parse_props(b):
    if b >= 9 * 5 * 5:
        raise ValueError("bad LZMA properties byte 0x%02X" % b)
    lc = b % 9
    rest = b // 9
    lp = rest % 5
    pb = rest // 5
    return lc, lp, pb


def filters(dict_size=DEFAULT_DICT, lc=DEFAULT_LC, lp=DEFAULT_LP, pb=DEFAULT_PB):
    return [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
             "lc": lc, "lp": lp, "pb": pb,
             "mode": lzma.MODE_NORMAL, "nice_len": 128,
             "mf": lzma.MF_BT4, "depth": 0}]


def compress_chunk(data, dict_size=DEFAULT_DICT, lc=DEFAULT_LC,
                   lp=DEFAULT_LP, pb=DEFAULT_PB):
    return lzma.compress(data, format=lzma.FORMAT_RAW,
                         filters=filters(dict_size, lc, lp, pb))


def decompress_chunk(data, dict_size=DEFAULT_DICT, lc=DEFAULT_LC,
                     lp=DEFAULT_LP, pb=DEFAULT_PB):
    return lzma.decompress(data, format=lzma.FORMAT_RAW,
                           filters=filters(dict_size, lc, lp, pb))


def pack(payload, chunk_size=DEFAULT_CHUNK, dict_size=DEFAULT_DICT,
         lc=DEFAULT_LC, lp=DEFAULT_LP, pb=DEFAULT_PB):
    """Compress payload into an NXLZ blob."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    chunks = [payload[i:i + chunk_size]
              for i in range(0, len(payload), chunk_size)]
    records = []
    blobs = []
    dst_off = 0
    src_off = 0
    for chunk in chunks:
        comp = compress_chunk(chunk, dict_size, lc, lp, pb)
        records.append(struct.pack("<IIII", dst_off, len(chunk),
                                   src_off, len(comp)))
        blobs.append(comp)
        dst_off += len(chunk)
        src_off += len(comp)
    props = bytes([props_byte(lc, lp, pb)]) + struct.pack("<I", dict_size)
    header = struct.pack("<4sHHIII5s3s", MAGIC, VERSION, 0, len(chunks),
                         dst_off, src_off, props, b"\0\0\0")
    return header + b"".join(records) + b"".join(blobs)


def parse(blob):
    """Validate an NXLZ blob and return (header dict, chunk records)."""
    if len(blob) < HEADER_SIZE:
        raise ValueError("blob shorter than the header")
    magic, version, flags, count, dst_size, src_size, props, _ = \
        struct.unpack_from("<4sHHIII5s3s", blob, 0)
    if magic != MAGIC:
        raise ValueError("bad magic %r" % magic)
    if version != VERSION:
        raise ValueError("unsupported version %d" % version)
    lc, lp, pb = parse_props(props[0])
    dict_size = struct.unpack_from("<I", props, 1)[0]
    table_end = HEADER_SIZE + count * RECORD_SIZE
    if table_end + src_size != len(blob):
        raise ValueError("size mismatch: table %d + data %d != blob %d" %
                         (table_end, src_size, len(blob)))
    chunks = []
    for i in range(count):
        dst_off, dst_len, src_off, src_len = struct.unpack_from(
            "<IIII", blob, HEADER_SIZE + i * RECORD_SIZE)
        if dst_off + dst_len > dst_size:
            raise ValueError("chunk %d exceeds dst_size" % i)
        if src_off + src_len > src_size:
            raise ValueError("chunk %d exceeds src_size" % i)
        chunks.append(dict(dst_off=dst_off, dst_size=dst_len,
                           src_off=src_off, src_size=src_len))
    return dict(version=version, flags=flags, count=count,
                dst_size=dst_size, src_size=src_size, lc=lc, lp=lp, pb=pb,
                dict_size=dict_size), chunks


def unpack(blob):
    header, chunks = parse(blob)
    data_off = HEADER_SIZE + header["count"] * RECORD_SIZE
    out = bytearray(header["dst_size"])
    for c in chunks:
        src = blob[data_off + c["src_off"]:data_off + c["src_off"] + c["src_size"]]
        chunk = decompress_chunk(src, header["dict_size"],
                                 header["lc"], header["lp"], header["pb"])
        if len(chunk) != c["dst_size"]:
            raise ValueError("chunk size mismatch: %d != %d" %
                             (len(chunk), c["dst_size"]))
        out[c["dst_off"]:c["dst_off"] + c["dst_size"]] = chunk
    return bytes(out)


def _selftest():
    import os
    cases = [
        ("empty", b""),
        ("one byte", b"A"),
        ("text", (b"first-stage section payload " * 1000)),
        ("mixed", bytes(range(256)) * 300 + os.urandom(5000)),
        ("random", os.urandom(0x30000)),
        ("exact chunk", b"x" * DEFAULT_CHUNK),
        ("chunk + 1", b"y" * (DEFAULT_CHUNK + 1)),
    ]
    ok = 0
    for name, payload in cases:
        blob = pack(payload)
        header, chunks = parse(blob)
        got = unpack(blob)
        if got != payload:
            print("FAIL %s: round trip mismatch" % name)
            return 1
        if header["dst_size"] != len(payload) or header["count"] != len(chunks):
            print("FAIL %s: header mismatch" % name)
            return 1
        ok += 1
        ratio = 100.0 * header["src_size"] / len(payload) if payload else 0.0
        print("PASS %-12s %7d -> %7d bytes (%5.1f%%), %d chunk(s)" %
              (name, len(payload), header["src_size"], ratio, header["count"]))
    print("%d/%d PASS" % (ok, len(cases)))
    return 0


def main():
    argv = sys.argv[1:]
    if not argv:
        print(__doc__)
        return 1
    cmd = argv[0]
    if cmd == "selftest":
        return _selftest()
    if cmd in ("pack", "unpack"):
        args = argv[1:]
        chunk_size = DEFAULT_CHUNK
        dict_size = DEFAULT_DICT
        if "--chunk" in args:
            i = args.index("--chunk")
            chunk_size = int(args[i + 1], 0)
            del args[i:i + 2]
        if "--dict" in args:
            i = args.index("--dict")
            dict_size = int(args[i + 1], 0)
            del args[i:i + 2]
        if len(args) != 2:
            print(__doc__)
            return 1
        payload = open(args[0], "rb").read()
        if cmd == "pack":
            blob = pack(payload, chunk_size, dict_size)
        else:
            blob = unpack(payload)
        open(args[1], "wb").write(blob)
        print("%s %s -> %s: %d -> %d bytes" %
              (cmd, args[0], args[1], len(payload), len(blob)))
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
