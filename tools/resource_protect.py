

import argparse
import os
import struct
import sys
import tempfile

MASK32 = 0xFFFFFFFF
FNV_OFFSET = 0x811C9DC5
FNV_PRIME = 0x01000193
NXRS_TAG = 0x4E585253
NXRS_VERSION = 1
TABLE_SECTION = b".nxres"
TABLE_SECTION_CHARS = 0x40000040  
RT_MANIFEST = 24
RT_VERSION = 16
MUI_TYPE_NAME = "MUI"
VS_FIXEDFILEINFO_SIG = 0xFEEF04BD
DEFAULT_TEST_SEED = 0x12345678


class PeError(Exception):
    pass


class ProtectError(Exception):
    pass


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def u64(d, o):
    return struct.unpack_from("<Q", d, o)[0]


def align(v, a):
    return (v + a - 1) & ~(a - 1)






def mix32(seed, rva):
    
    x = (seed ^ ((rva * 0x9E3779B1) & MASK32)) & MASK32
    x ^= x >> 16
    x = (x * 0x85EBCA6B) & MASK32
    x ^= x >> 13
    x = (x * 0xC2B2AE35) & MASK32
    x ^= x >> 16
    return x


def kdf(seed, typ, name, lang, nonce):
    
    k = mix32(seed, typ)
    k = mix32(k, name)
    k = mix32(k, lang)
    return mix32(k, nonce)


def leaf_nonce(seed, data_rva, size):
    return mix32(seed ^ 0x4E585253, data_rva ^ ((size * 0x9E3779B1) & MASK32))


class XorShift32:
    

    def __init__(self, seed):
        self.state = (seed & MASK32) or 0x9E3779B9

    def next32(self):
        s = self.state
        s ^= (s << 13) & MASK32
        s ^= s >> 17
        s ^= (s << 5) & MASK32
        self.state = s & MASK32
        return self.state

    def bytes(self, n):
        out = bytearray()
        while len(out) < n:
            out += struct.pack("<I", self.next32())
        return bytes(out[:n])


def crypt(buf, key):
    ks = XorShift32(key).bytes(len(buf))
    return bytes(a ^ b for a, b in zip(buf, ks))






class PE:
    def __init__(self, data):
        self.data = data
        if len(data) < 0x40:
            raise PeError("file too small")
        e = u32(data, 0x3C)
        if e + 24 > len(data) or bytes(data[e:e + 4]) != b"PE\0\0":
            raise PeError("bad PE signature")
        self.e = e
        self.nsec = u16(data, e + 6)
        self.opt_size = u16(data, e + 20)
        self.opt = e + 24
        magic = u16(data, self.opt)
        if magic == 0x10B:
            self.pe32p = False
        elif magic == 0x20B:
            self.pe32p = True
        else:
            raise PeError("unknown optional-header magic 0x%x" % magic)
        self.ptr = 8 if self.pe32p else 4
        self.image_base = u64(data, self.opt + 24) if self.pe32p else u32(data, self.opt + 24)
        self.entry = u32(data, self.opt + 16)
        self.sa = u32(data, self.opt + 32)
        self.fa = u32(data, self.opt + 36)
        self.size_of_image = u32(data, self.opt + 56)
        self.size_of_headers = u32(data, self.opt + 60)
        self.ndirs = u32(data, self.opt + (108 if self.pe32p else 92))
        self.dd = self.opt + (112 if self.pe32p else 96)
        self.sec = self.opt + self.opt_size
        self.sections = []
        for i in range(self.nsec):
            o = self.sec + 40 * i
            name = bytes(data[o:o + 8]).rstrip(b"\0")
            vs, va, rs, rp = struct.unpack_from("<IIII", data, o + 8)
            self.sections.append(dict(hdr=o, name=name, vsize=vs, va=va,
                                      rawsize=rs, rawptr=rp, chars=u32(data, o + 36)))

    def dir(self, i):
        if i >= self.ndirs:
            return 0, 0
        return struct.unpack_from("<II", self.data, self.dd + 8 * i)

    def set_dir(self, i, rva, size):
        if i >= self.ndirs:
            return
        struct.pack_into("<II", self.data, self.dd + 8 * i, rva, size)

    def rva_to_off(self, rva, size=1):
        if rva < self.size_of_headers and rva + size <= self.size_of_headers:
            return rva
        for s in self.sections:
            if s["va"] <= rva and rva + size <= s["va"] + s["rawsize"]:
                return s["rawptr"] + (rva - s["va"])
        raise PeError("RVA 0x%x (+0x%x) is not mapped to file data" % (rva, size))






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






def nxrs_magic(seed):
    
    x = (seed ^ ((NXRS_TAG * 0x9E3779B1) & MASK32)) & MASK32
    x ^= x >> 16
    x = (x * 0x85EBCA6B) & MASK32
    x ^= x >> 13
    x = (x * 0xC2B2AE35) & MASK32
    x ^= x >> 16
    return struct.pack("<I", x)


def build_side_table(entries, seed):
    records = bytearray()
    for e in entries:
        records += struct.pack("<IIIIII", e["type"], e["name"], e["lang"],
                               e["data_rva"], e["size"], e["nonce"])
    header = struct.pack("<4sHHII", nxrs_magic(seed), NXRS_VERSION, 0,
                         len(entries), seed)
    return bytes(header) + bytes(records)


def parse_side_table(data, off):
    magic, ver, flags, count, seed = struct.unpack_from("<4sHHII", data, off)
    recs = []
    for i in range(count):
        recs.append(struct.unpack_from("<IIIIII", data, off + 16 + 24 * i))
    return dict(magic=magic, ver=ver, flags=flags, count=count, seed=seed, records=recs)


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






def append_section(pe, name, payload, chars):
    data = pe.data
    if any(s["name"] == name for s in pe.sections):
        raise ProtectError("section %r already exists" % name)
    hdr = pe.sec + 40 * pe.nsec
    first_raw = min((s["rawptr"] for s in pe.sections if s["rawptr"]),
                    default=pe.size_of_headers)
    if hdr + 40 > pe.size_of_headers or hdr + 40 > first_raw:
        raise ProtectError("no room in the headers for a new section")
    raw = align(len(data), pe.fa)
    top = max([pe.size_of_image] + [s["va"] + max(s["vsize"], s["rawsize"])
                                    for s in pe.sections])
    va = align(top, pe.sa)
    data.extend(b"\0" * (raw - len(data)))
    raw_size = align(len(payload), pe.fa)
    struct.pack_into("<8sIIIIIIHHI", data, hdr, name.ljust(8, b"\0"),
                     len(payload), va, raw_size, raw, 0, 0, 0, 0, chars)
    data.extend(payload)
    data.extend(b"\0" * (raw_size - len(payload)))
    struct.pack_into("<H", data, pe.e + 6, pe.nsec + 1)
    struct.pack_into("<I", data, pe.opt + 56, align(va + len(payload), pe.sa))
    return va


def update_checksum(pe):
    data = pe.data
    off = pe.opt + 64
    struct.pack_into("<I", data, off, 0)
    total = 0
    for i in range(0, len(data) - 1, 2):
        total += data[i] | (data[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) & 1:
        total += data[-1]
    total = (total & 0xFFFF) + (total >> 16)
    struct.pack_into("<I", data, off, (total + len(data)) & MASK32)


def protect_bytes(src, seed, table_name=TABLE_SECTION):
    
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
        nonce = leaf_nonce(seed, leaf.data_rva, leaf.size)
        key = kdf(seed, leaf.type, leaf.name, leaf.lang, nonce)
        blob = bytes(data[off:off + leaf.size])
        data[off:off + leaf.size] = crypt(blob, key)
        entries.append(dict(type=leaf.type, name=leaf.name, lang=leaf.lang,
                            data_rva=leaf.data_rva, size=leaf.size, nonce=nonce))
        protected += 1

    table_rva = 0
    table_size = 0
    if entries:
        table = build_side_table(entries, seed)
        table_size = len(table)
        table_rva = append_section(pe, table_name, table, TABLE_SECTION_CHARS)
        update_checksum(pe)

    info = dict(leaves=len(leaves), protected=protected,
                skipped_manifest=skipped_manifest,
                skipped_version=skipped_version, skipped_mui=skipped_mui,
                seed=seed, table_rva=table_rva, table_size=table_size)
    return bytes(data), info


def protect_file(src, dst, seed, table_name=TABLE_SECTION):
    with open(src, "rb") as f:
        src_data = f.read()
    out, info = protect_bytes(src_data, seed, table_name)
    with open(dst, "wb") as f:
        f.write(out)
    return info






def self_test(path, seed):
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
    protect_file(path, out_path, seed)
    with open(out_path, "rb") as f:
        out_data = bytearray(f.read())
    pe1 = PE(out_data)
    print("input  : %s" % path)
    print("output : %s" % out_path)
    print("seed   : 0x%08X" % seed)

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
    check("side-table magic NXRS, version 1, flags 0, seed 0x%08X" % seed,
          st["magic"] == nxrs_magic(seed) and st["ver"] == NXRS_VERSION
          and st["flags"] == 0 and st["seed"] == seed)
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
        key = kdf(seed, typ, name, lang, nonce)
        off = pe1.rva_to_off(rva, size)
        plain = crypt(bytes(out_data[off:off + size]), key)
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
    return int(text, 16) & MASK32


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Resource-protection rewriter with NXRS side table")
    ap.add_argument("input", nargs="?", help="input exe")
    ap.add_argument("output", nargs="?", help="output exe")
    ap.add_argument("--seed", default=None, help="32-bit seed, hex")
    ap.add_argument("--self-test", metavar="EXE", default=None,
                    help="protect EXE to a temp file and verify statically")
    args = ap.parse_args(argv)

    if args.self_test:
        seed = parse_seed(args.seed) if args.seed else DEFAULT_TEST_SEED
        try:
            return self_test(args.self_test, seed)
        except (PeError, ProtectError, OSError) as exc:
            print("FAIL  %s" % exc)
            return 1

    if not args.input or not args.output:
        ap.error("input and output are required")
    seed = parse_seed(args.seed) if args.seed else int.from_bytes(os.urandom(4), "little")
    try:
        info = protect_file(args.input, args.output, seed)
    except (PeError, ProtectError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    print("seed 0x%08X: %d leaves, %d encrypted, %d manifest / %d version / "
          "%d MUI skipped"
          % (info["seed"], info["leaves"], info["protected"],
             info["skipped_manifest"], info["skipped_version"],
             info["skipped_mui"]))
    if info["table_rva"]:
        print(".nxres RVA 0x%X size 0x%X -> %s"
              % (info["table_rva"], info["table_size"], args.output))
    else:
        print("no protectable resources -> %s" % args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
