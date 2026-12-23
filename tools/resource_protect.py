

import argparse
import os
import struct
import sys
import tempfile

import umbra_crypto
from pe_common import (MASK32, PE, PeError, ProtectError, align,
                       append_section, u16, u32, u64, update_checksum)

NXRS_TAG = b"NXRS"
NXRS_VERSION = 1
TABLE_SECTION = b".nxres"
TABLE_SECTION_CHARS = 0x40000040  
RT_MANIFEST = 24
RT_VERSION = 16
MUI_TYPE_NAME = "MUI"
VS_FIXEDFILEINFO_SIG = 0xFEEF04BD
DEFAULT_TEST_SEED = "1234ABCD"




ZERO_NONCE = b"\0" * 12


def leaf_nonce(key, data_rva, size):
    msg = b"NXRS-NONCE" + struct.pack("<II", data_rva & MASK32,
                                     size & MASK32)
    return int.from_bytes(umbra_crypto.hmac_sha256(key, msg)[:4], "little")


def kdf(key, typ, name, lang, nonce):
    msg = struct.pack("<IIII", typ & MASK32, name & MASK32,
                     lang & MASK32, nonce & MASK32)
    return umbra_crypto.hmac_sha256(key, msg)


def crypt(buf, key):
    return umbra_crypto.chacha20_xor(bytes(buf), key, ZERO_NONCE)






class Leaf:
    __slots__ = ("type", "name", "lang", "data_rva", "size", "codepage")

    def __init__(self, typ, name, lang, data_rva, size, codepage):
        self.type = typ
        self.name = name
        self.lang = lang
        self.data_rva = data_rva
        self.size = size
        self.codepage = codepage


def parse_resource_tree(pe):
    
    rsrc_rva, rsrc_size = pe.dir(2)
    if not rsrc_rva or not rsrc_size:
        return []
    d = pe.data
    base = pe.rva_to_off(rsrc_rva, rsrc_size)
    leaves = []

    def walk(dir_off, ids, depth):
        if depth > 8 or dir_off + 16 > base + rsrc_size:
            raise PeError("resource directory out of range")
        n_named = u16(d, dir_off + 12)
        n_id = u16(d, dir_off + 14)
        for i in range(n_named + n_id):
            ent = dir_off + 16 + 8 * i
            name = u32(d, ent)
            off = u32(d, ent + 4)
            cur = ids + [name]
            if off & 0x80000000:
                sub = base + (off & 0x7FFFFFFF)
                if sub + 16 > base + rsrc_size:
                    raise PeError("resource subdirectory out of range")
                walk(sub, cur, depth + 1)
            else:
                de = base + off
                if de + 16 > base + rsrc_size:
                    raise PeError("resource data entry out of range")
                data_rva, size, codepage, _res = struct.unpack_from("<IIII", d, de)
                cur += [0] * (3 - len(cur))
                leaves.append(Leaf(cur[0], cur[1], cur[2], data_rva, size, codepage))

    walk(base, [], 0)
    return leaves






def nxrs_magic(key):
    
    return umbra_crypto.hmac_sha256(key, NXRS_TAG)[:4]


def build_side_table(entries, key):
    records = bytearray()
    for e in entries:
        records += struct.pack("<IIIIII", e["type"], e["name"], e["lang"],
                               e["data_rva"], e["size"], e["nonce"])
    header = (nxrs_magic(key) + struct.pack("<HHI", NXRS_VERSION, 0,
                                           len(entries)) + bytes(key))
    return bytes(header) + bytes(records)


def parse_side_table(data, off):
    magic, ver, flags, count = struct.unpack_from("<4sHHI", data, off)
    key = bytes(data[off + 12:off + 44])
    recs = []
    for i in range(count):
        recs.append(struct.unpack_from("<IIIIII", data, off + 44 + 24 * i))
    return dict(magic=magic, ver=ver, flags=flags, count=count, key=key,
                records=recs)


def type_name(pe, typ):
    
    if not (typ & 0x80000000):
        return None
    rsrc_rva, rsrc_size = pe.dir(2)
    if not rsrc_rva or not rsrc_size:
        return None
    try:
        base = pe.rva_to_off(rsrc_rva, rsrc_size)
    except PeError:
        return None
    off = base + (typ & 0x7FFFFFFF)
    if off + 2 > base + rsrc_size:
        return None
    n = u16(pe.data, off)
    if off + 2 + 2 * n > base + rsrc_size:
        return None
    return bytes(pe.data[off + 2:off + 2 + 2 * n]).decode("utf-16-le", "replace")


def has_vs_version_signature(pe, leaf):
    
    if (leaf.type & 0x7FFFFFFF) != RT_VERSION or not leaf.size or not leaf.data_rva:
        return False
    try:
        off = pe.rva_to_off(leaf.data_rva, leaf.size)
    except PeError:
        return False
    blob = bytes(pe.data[off:off + leaf.size])
    for o in range(0, min(len(blob), 0x100) - 3, 4):
        if u32(blob, o) == VS_FIXEDFILEINFO_SIG:
            return True
    return False






def protect_bytes(src, key, table_name=TABLE_SECTION):
    
    key = bytes(key)
    if len(key) != umbra_crypto.KEY_SIZE:
        raise ProtectError("NXRS key must be 32 bytes")
    data = bytearray(src)
    pe = PE(data)
    leaves = parse_resource_tree(pe)
    entries = []
    seen = set()
    protected = skipped_manifest = skipped_version = skipped_mui = 0
    for leaf in leaves:
        if (leaf.type & 0x7FFFFFFF) == RT_MANIFEST:
            skipped_manifest += 1
            continue
        
        
        if has_vs_version_signature(pe, leaf):
            skipped_version += 1
            continue
        
        
        
        if type_name(pe, leaf.type) == MUI_TYPE_NAME:
            skipped_mui += 1
            continue
        if leaf.size == 0 or not leaf.data_rva:
            continue
        key_ident = (leaf.data_rva, leaf.size)
        if key_ident in seen:
            continue
        seen.add(key_ident)
        off = pe.rva_to_off(leaf.data_rva, leaf.size)
        nonce = leaf_nonce(key, leaf.data_rva, leaf.size)
        leaf_key = kdf(key, leaf.type, leaf.name, leaf.lang, nonce)
        blob = bytes(data[off:off + leaf.size])
        data[off:off + leaf.size] = crypt(blob, leaf_key)
        entries.append(dict(type=leaf.type, name=leaf.name, lang=leaf.lang,
                            data_rva=leaf.data_rva, size=leaf.size, nonce=nonce))
        protected += 1

    table_rva = 0
    table_size = 0
    if entries:
        table = build_side_table(entries, key)
        table_size = len(table)
        table_rva = append_section(pe, table_name, table, TABLE_SECTION_CHARS)
        update_checksum(pe)

    info = dict(leaves=len(leaves), protected=protected,
                skipped_manifest=skipped_manifest,
                skipped_version=skipped_version, skipped_mui=skipped_mui,
                key=key, table_rva=table_rva, table_size=table_size)
    return bytes(data), info


def protect_file(src, dst, key, table_name=TABLE_SECTION):
    with open(src, "rb") as f:
        src_data = f.read()
    out, info = protect_bytes(src_data, key, table_name)
    with open(dst, "wb") as f:
        f.write(out)
    return info






def self_test(path, key):
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print("%s  %s" % ("PASS" if ok else "FAIL", label))
        return ok

    with open(path, "rb") as f:
        orig_data = f.read()
    pe0 = PE(bytearray(orig_data))
    leaves0 = parse_resource_tree(pe0)

    out_dir = os.path.join(tempfile.gettempdir(), "resource_protect_selftest")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, os.path.basename(path) + ".nxres.exe")
    protect_file(path, out_path, key)
    with open(out_path, "rb") as f:
        out_data = bytearray(f.read())
    pe1 = PE(out_data)
    print("input  : %s" % path)
    print("output : %s" % out_path)
    print("key    : %s" % umbra_crypto.key_hex(key))

    sec = next((s for s in pe1.sections if s["name"] == TABLE_SECTION), None)
    if sec is None:
        check("no protectable leaf data (no .nxres section)", not leaves0)
        passed = sum(results)
        print("---")
        print("%s %d/%d" % ("PASS" if passed == len(results) else "FAIL",
                            passed, len(results)))
        return 0 if passed == len(results) else 1
    check("side-table section .nxres exists", True)
    st = parse_side_table(out_data, sec["rawptr"])
    check("side-table magic NXRS, version 1, flags 0, 256-bit key",
          st["magic"] == nxrs_magic(key) and st["ver"] == NXRS_VERSION
          and st["flags"] == 0 and st["key"] == key)
    expect = [l for l in leaves0 if (l.type & 0x7FFFFFFF) != RT_MANIFEST
              and not has_vs_version_signature(pe0, l)
              and type_name(pe0, l.type) != MUI_TYPE_NAME
              and l.size and l.data_rva]
    uniq = {}
    for l in expect:
        uniq.setdefault((l.data_rva, l.size), l)
    check("side-table count %d == unique protectable leaves %d"
          % (st["count"], len(uniq)), st["count"] == len(uniq))

    bad = []
    for typ, name, lang, rva, size, nonce in st["records"]:
        leaf_key = kdf(st["key"], typ, name, lang, nonce)
        off = pe1.rva_to_off(rva, size)
        plain = crypt(bytes(out_data[off:off + size]), leaf_key)
        off0 = pe0.rva_to_off(rva, size)
        if plain != bytes(orig_data[off0:off0 + size]):
            bad.append(rva)
    check("all %d encrypted leaves decrypt to the original bytes" % st["count"],
          not bad)

    manifest_ok = True
    for l in leaves0:
        if (l.type & 0x7FFFFFFF) == RT_MANIFEST and l.size:
            o0 = pe0.rva_to_off(l.data_rva, l.size)
            o1 = pe1.rva_to_off(l.data_rva, l.size)
            if bytes(orig_data[o0:o0 + l.size]) != bytes(out_data[o1:o1 + l.size]):
                manifest_ok = False
    check("RT_MANIFEST data left in plaintext", manifest_ok)

    check("resource directory entry (tree) unchanged",
          pe0.dir(2)[0] == pe1.dir(2)[0])

    passed = sum(results)
    print("---")
    print("%s %d/%d" % ("PASS" if passed == len(results) else "FAIL",
                        passed, len(results)))
    return 0 if passed == len(results) else 1






def parse_seed(text):
    return umbra_crypto.parse_key(text)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Resource-protection rewriter with NXRS side table")
    ap.add_argument("input", nargs="?", help="input exe")
    ap.add_argument("output", nargs="?", help="output exe")
    ap.add_argument("--seed", default=None, help="master key, hex (1..64 digits)")
    ap.add_argument("--self-test", metavar="EXE", default=None,
                    help="protect EXE to a temp file and verify statically")
    args = ap.parse_args(argv)

    if args.self_test:
        key = parse_seed(args.seed) if args.seed else parse_seed(DEFAULT_TEST_SEED)
        try:
            return self_test(args.self_test, key)
        except (PeError, ProtectError, OSError) as exc:
            print("FAIL  %s" % exc)
            return 1

    if not args.input or not args.output:
        ap.error("input and output are required")
    key = parse_seed(args.seed) if args.seed else os.urandom(32)
    try:
        info = protect_file(args.input, args.output, key)
    except (PeError, ProtectError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    print("key %s: %d leaves, %d encrypted, %d manifest / %d version / "
          "%d MUI skipped"
          % (umbra_crypto.key_hex(info["key"]), info["leaves"],
             info["protected"], info["skipped_manifest"],
             info["skipped_version"], info["skipped_mui"]))
    if info["table_rva"]:
        print(".nxres RVA 0x%X size 0x%X -> %s"
              % (info["table_rva"], info["table_size"], args.output))
    else:
        print("no protectable resources -> %s" % args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
