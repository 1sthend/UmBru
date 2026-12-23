

import argparse
import os
import struct
import sys
import tempfile

import pe_common
import umbra_crypto
from pe_common import (MASK32, PE, Import, ImportDesc, PeError, ProtectError,
                       align, append_section, strip_iat_relocs, u16, u32, u64,
                       update_checksum)

FNV_OFFSET = 0x811C9DC5
FNV_PRIME = 0x01000193
NXIT_TAG = b"NXIT"
NXIT_VERSION = 1
NXIT_SALT_LABEL = b"NXIT-SALT"
NXIT_POOL_NONCE = b"NXIT-POOL\0\0\0"
TABLE_SECTION = b".nxit"
TABLE_SECTION_CHARS = 0x40000040  
DEFAULT_TEST_SEED = "1234ABCD"

CRT_DLLS = ("msvcrt.dll", "ucrtbase.dll")
CRT_DLL_PREFIXES = ("api-ms-win-crt-",)


def is_crt_dll(name):
    
    low = name.lower()
    return low in CRT_DLLS or low.startswith(CRT_DLL_PREFIXES)


def expand_headers(pe, needed):
    
    data = pe.data
    hdr_end = pe.sec + 40 * pe.nsec
    first_raw = min((s["rawptr"] for s in pe.sections if s["rawptr"]),
                    default=pe.size_of_headers)
    if first_raw < hdr_end:
        raise ProtectError("section table ends at 0x%X, past the first section "
                           "raw data 0x%X" % (hdr_end, first_raw))
    if hdr_end + needed <= first_raw and hdr_end + needed <= pe.size_of_headers:
        return 0
    new_soh = align(max(hdr_end + needed, pe.size_of_headers), pe.fa)
    first_va = min((s["va"] for s in pe.sections), default=new_soh)
    if align(new_soh, pe.sa) > first_va:
        raise ProtectError("cannot grow headers to 0x%X: they would overlap "
                           "the first section at RVA 0x%X"
                           % (new_soh, first_va))
    delta = new_soh - first_raw
    if delta <= 0:
        
        
        struct.pack_into("<I", data, pe.opt + 60, new_soh)
        pe.size_of_headers = new_soh
        return 0
    at = first_raw
    data[at:at] = b"\0" * delta

    def shift(o):
        val = u32(data, o)
        if val >= at:
            struct.pack_into("<I", data, o, val + delta)
            return val + delta
        return val

    for s in pe.sections:
        s["rawptr"] = shift(s["hdr"] + 20)   
        shift(s["hdr"] + 24)                 
        shift(s["hdr"] + 28)                 
    shift(pe.e + 12)                        
    cert_off, _ = pe.dir(4)                  
    if cert_off >= at:
        struct.pack_into("<I", data, pe.dd + 8 * 4, cert_off + delta)
    struct.pack_into("<I", data, pe.opt + 60, new_soh)
    pe.size_of_headers = new_soh
    if align(new_soh, pe.sa) > pe.size_of_image:
        pe.size_of_image = align(new_soh, pe.sa)
        struct.pack_into("<I", data, pe.opt + 56, pe.size_of_image)
    dbg_rva, dbg_size = pe.dir(6)
    if dbg_rva and dbg_size:
        doff = pe.rva_to_off(dbg_rva, dbg_size)
        for i in range(dbg_size // 28):
            shift(doff + 28 * i + 24)        
    return delta






def fnv1a32(data):
    h = FNV_OFFSET
    for b in data:
        h = ((h ^ b) * FNV_PRIME) & MASK32
    return h


def hash_name(name):
    
    return fnv1a32(name.lower().encode("latin-1"))


def func_hash(func=None, ordinal=None):
    
    if ordinal is not None:
        return 0x80000000 | (ordinal & 0xFFFF)
    return hash_name(func) & 0x7FFFFFFF


def mix32(seed, rva):
    
    x = (seed ^ ((rva * 0x9E3779B1) & MASK32)) & MASK32
    x ^= x >> 16
    x = (x * 0x85EBCA6B) & MASK32
    x ^= x >> 13
    x = (x * 0xC2B2AE35) & MASK32
    x ^= x >> 16
    return x


def fnv_salt(key):
    
    return int.from_bytes(umbra_crypto.hmac_sha256(key, NXIT_SALT_LABEL)[:4],
                          "little")


def nxit_magic(key):
    
    return umbra_crypto.hmac_sha256(key, NXIT_TAG)[:4]


def slot_key(key, iat_rva):
    
    msg = b"NXIT-SLOT" + struct.pack("<I", iat_rva & MASK32)
    return int.from_bytes(umbra_crypto.hmac_sha256(key, msg)[:4], "little") or 1


def record_key(key, index):
    msg = b"NXIT-REC" + struct.pack("<I", index & MASK32)
    return int.from_bytes(umbra_crypto.hmac_sha256(key, msg)[:4], "little") or 1


def pool_crypt(buf, key):
    return umbra_crypto.chacha20_xor(bytes(buf), key, NXIT_POOL_NONCE)


def salted_func_hash(func, ordinal, salt):
    
    h = func_hash(func, ordinal)
    return (h & 0x80000000) | ((h ^ salt) & 0x7FFFFFFF)








def parse_imports(pe, keep_delay_helper=True):
    r = pe_common.parse_imports(pe, keep_delay_helper)
    return (r["imports"], r["regions"], r["slots"], r["kept_slots"],
            r["descriptors"], r["array_ends"])


def build_side_table(imports, key):
    dlls = []
    seen = set()
    for imp in imports:
        low = imp.dll.lower()
        if low not in seen:
            seen.add(low)
            dlls.append(low)

    salt = fnv_salt(key)
    records = bytearray()
    for i, imp in enumerate(imports):
        rkey = record_key(key, i)
        dh = hash_name(imp.dll) ^ salt
        fh = salted_func_hash(imp.func, imp.ordinal, salt)
        records += struct.pack("<III", dh ^ rkey, fh ^ rkey,
                               imp.iat_rva ^ rkey)

    pool = b"".join(n.encode("latin-1") + b"\0" for n in dlls)
    pool = pool_crypt(pool, key)

    header = nxit_magic(key) + struct.pack("<HHI", NXIT_VERSION, 0,
                                          len(imports)) + bytes(key)
    return bytes(header) + bytes(records) + pool, dlls


def parse_side_table(data, off, key=None):
    magic, ver, flags, count = struct.unpack_from("<4sHHI", data, off)
    stored = bytes(data[off + 12:off + 44])
    if key is None:
        key = stored
    recs = []
    for i in range(count):
        rkey = record_key(key, i)
        dh, fh, rva = struct.unpack_from("<III", data, off + 44 + 12 * i)
        recs.append((dh ^ rkey, fh ^ rkey, rva ^ rkey, rkey))
    return dict(magic=magic, ver=ver, flags=flags, count=count, key=key,
                stored_key=stored, records=recs,
                pool_off=off + 44 + 12 * count)






def merge_ranges(ranges):
    out = []
    for a, b in sorted((a, b) for a, b in ranges if b > a):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def subtract_ranges(ranges, holes):
    holes = merge_ranges(holes)
    out = []
    for a, b in merge_ranges(ranges):
        cur = a
        for h0, h1 in holes:
            if h1 <= cur or h0 >= b:
                continue
            if h0 > cur:
                out.append((cur, h0))
            cur = max(cur, h1)
            if cur >= b:
                break
        if cur < b:
            out.append((cur, b))
    return out


def check_target(pe, allow_tls=False):
    
    clr_rva, clr_size = pe.dir(14)
    if clr_rva or clr_size:
        raise ProtectError(".NET image (CLR directory present) is not supported")
    tls_rva, tls_size = pe.dir(9)
    if not tls_rva:
        return None
    off = pe.rva_to_off(tls_rva, 24 if pe.pe32p else 16)
    cb = u64(pe.data, off + 24) if pe.pe32p else u32(pe.data, off + 12)
    if not cb:
        return None
    cb_rva = cb - pe.image_base if cb >= pe.image_base else cb
    try:
        first = pe.read_ptr(cb_rva)
    except PeError:
        first = 1  
    if not first:
        return None
    if not allow_tls:
        raise ProtectError("TLS callbacks present; TLS images are rejected "
                           "(pass --allow-tls when the stub chains them)")
    return dict(callbacks_rva=cb_rva, first_callback=first)


def protect_bytes(src, key, allow_tls=False, keep_delay_helper=True,
                  keep_crt=False, table_name=TABLE_SECTION):
    key = bytes(key)
    if len(key) != umbra_crypto.KEY_SIZE:
        raise ProtectError("NXIT key must be 32 bytes")
    data = bytearray(src)
    pe = PE(data)
    tls = check_target(pe, allow_tls)
    all_imports, all_regions, all_slots, kept_slots, descs, array_ends = \
        parse_imports(pe, keep_delay_helper)

    
    
    
    
    kept = []
    if keep_crt:
        kept = [x for x in descs if x.kind == "normal" and is_crt_dll(x.dll)]
    kept_normal = [x for x in kept if x.kind == "normal"]
    dropped = [x for x in descs if x not in kept]

    imports = [imp for x in dropped for imp in x.imports]
    dropped_slots = {imp.iat_rva for imp in imports}
    slots = {r: v for r, v in all_slots.items() if r in dropped_slots}
    xor_slots = {r: v for r, v in slots.items() if r not in kept_slots}
    keep_regions = [r for x in kept for r in x.regions]
    table, dlls = build_side_table(imports, key)

    iat_rva, iat_size = pe.dir(12)
    iat_holes = [(r, r + pe.ptr) for r in all_slots]
    if iat_rva and iat_size:
        iat_holes.append((iat_rva, iat_rva + iat_size))

    
    
    kept_array = []
    tails = []
    for kind, idx, ent in (("normal", 1, 20), ("delay", 13, 32)):
        if kind not in array_ends:
            continue
        base, _ = pe.dir(idx)
        n = sum(1 for x in kept if x.kind == kind)
        if n:
            kept_array.append((base, base + ent * (n + 1)))
            if base + ent * (n + 1) < array_ends[kind]:
                tails.append((base + ent * (n + 1), array_ends[kind]))
    scrub = subtract_ranges(
        merge_ranges(all_regions + tails),
        merge_ranges(keep_regions + kept_array + iat_holes))

    mask = pe.ptr_mask()
    rec_index = {imp.iat_rva: i for i, imp in enumerate(imports)}
    for slot_rva in sorted(xor_slots):
        index = rec_index.get(slot_rva)
        rkey = (record_key(key, index) if index is not None
                else slot_key(key, slot_rva))
        off = pe.rva_to_off(slot_rva, pe.ptr)
        val = (xor_slots[slot_rva] ^ rkey) & mask
        data[off:off + pe.ptr] = val.to_bytes(pe.ptr, "little")

    for start, end in scrub:
        off = pe.rva_to_off(start, end - start)
        nonce = struct.pack("<I", start & MASK32) + b"SCRUB\0\0\0"
        filler = umbra_crypto.chacha20_xor(b"\0" * (end - start), key, nonce)
        data[off:off + (end - start)] = filler

    pe.set_dir(11, 0, 0)
    pe.set_dir(12, 0, 0)
    pe.set_dir(13, 0, 0)
    if kept_normal:
        base, _ = pe.dir(1)
        off = pe.rva_to_off(base, 20 * (len(kept_normal) + 1))
        for i, x in enumerate(kept_normal):
            struct.pack_into("<IIIII", data, off + 20 * i, *x.fields)
        struct.pack_into("<IIIII", data, off + 20 * len(kept_normal), 0, 0, 0, 0, 0)
        pe.set_dir(1, base, 20 * (len(kept_normal) + 1))
    else:
        pe.set_dir(1, 0, 0)

    removed_relocs = strip_iat_relocs(pe, set(xor_slots))

    table_rva = 0
    if imports:
        table_rva = append_section(pe, table_name, table, TABLE_SECTION_CHARS)
    update_checksum(pe)

    info = dict(imports=len(imports), dlls=len(dlls), slots=len(slots),
                key=key, table_rva=table_rva,
                table_size=len(table) if imports else 0,
                removed_relocs=removed_relocs,
                delay=sum(1 for i in imports if i.delay),
                kept_slots=len(kept_slots), tls=tls,
                kept_dlls=len({x.dll.lower() for x in kept}),
                kept_imports=sum(len(x.imports) for x in kept))
    return bytes(data), info


def protect_file(src, dst, key, allow_tls=False, keep_delay_helper=True,
                 keep_crt=False, table_name=TABLE_SECTION):
    with open(src, "rb") as f:
        src_data = f.read()
    out, info = protect_bytes(src_data, key, allow_tls, keep_delay_helper,
                              keep_crt, table_name)
    with open(dst, "wb") as f:
        f.write(out)
    return info






def self_test(path, key, keep_crt=False):
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print("%s  %s" % ("PASS" if ok else "FAIL", label))
        return ok

    with open(path, "rb") as f:
        orig_data = f.read()
    pe0 = PE(bytearray(orig_data))
    imports0, _, slots0, kept_delay0, descs0, _ = parse_imports(pe0)
    tls0 = check_target(pe0, allow_tls=True)
    kept0 = ([x for x in descs0 if x.kind == "normal" and is_crt_dll(x.dll)]
             if keep_crt else [])
    dropped0 = [x for x in descs0 if x not in kept0]
    protected = [imp for x in dropped0 for imp in x.imports]
    protected_slots = {imp.iat_rva for imp in protected}
    xor_slots0 = protected_slots - kept_delay0

    out_dir = os.path.join(tempfile.gettempdir(), "import_protect_selftest")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, os.path.basename(path) + ".nxit.exe")
    protect_file(path, out_path, key, allow_tls=True, keep_crt=keep_crt)
    with open(out_path, "rb") as f:
        out_data = bytearray(f.read())
    pe1 = PE(out_data)
    print("input  : %s" % path)
    print("output : %s" % out_path)
    print("key    : %s%s" % (umbra_crypto.key_hex(key),
                            " (--keep-crt)" if keep_crt else ""))

    if keep_crt:
        check("import directory kept, bound/IAT/delay directories are zero",
              pe1.dir(1)[0] != 0 and pe1.dir(11) == (0, 0)
              and pe1.dir(12) == (0, 0) and pe1.dir(13) == (0, 0))
        check("kept descriptor set is minimal: %d CRT DLL(s), %d entries" % (
                  len(kept0), pe1.dir(1)[1] // 20),
              pe1.dir(1)[1] == 20 * (len(kept0) + 1))
        names = []
        rva, _ = pe1.dir(1)
        for i in range(len(kept0)):
            fields = struct.unpack_from("<IIIII", out_data,
                                        pe1.rva_to_off(rva + 20 * i, 20))
            names.append(pe1.cstr(fields[3]).lower())
        check("kept descriptors name only CRT DLLs (%s)" % ", ".join(names),
              {n for n in names} == {x.dll.lower() for x in kept0})
        bad_kept = [imp.iat_rva for x in kept0 for imp in x.imports
                    if pe1.read_ptr(imp.iat_rva) != pe0.read_ptr(imp.iat_rva)]
        check("%d CRT IAT slots left untouched" % sum(len(x.imports) for x in kept0),
              not bad_kept)
    else:
        check("import/bound/IAT/delay directories are zero",
              all(pe1.dir(i) == (0, 0) for i in (1, 11, 12, 13)))

    sec = next((s for s in pe1.sections if s["name"] == TABLE_SECTION), None)
    if sec is None:
        check("no .nxit section needed for an all-CRT image", not protected)
    else:
        check("side-table section .nxit exists", bool(protected))
        st = parse_side_table(out_data, sec["rawptr"])
        check("side-table magic NXIT, version 1, flags 0, 256-bit key",
              st["magic"] == nxit_magic(key) and st["ver"] == NXIT_VERSION
              and st["flags"] == 0 and st["key"] == key)
        check("side-table count %d == parsed imports %d" % (st["count"], len(protected)),
              st["count"] == len(protected))

        salt = fnv_salt(key)
        expected = {(hash_name(imp.dll) ^ salt,
                     salted_func_hash(imp.func, imp.ordinal, salt),
                     imp.iat_rva) for imp in protected}
        got = {(dh, fh, rva) for dh, fh, rva, _ in st["records"]}
        check("all %d original (dll, func, slot) records recoverable" % len(expected),
              expected == got)

        pool_size = sec["vsize"] - 44 - 12 * st["count"]
        pool = pool_crypt(bytes(out_data[st["pool_off"]:st["pool_off"] + pool_size]), key)
        names = [n for n in pool.split(b"\0") if n]
        expected_dlls = {imp.dll.lower().encode("latin-1") for imp in protected}
        pool_hashes = {fnv1a32(n) for n in names}
        check("DLL-name pool holds %d unique names and their hashes match"
              % len(expected_dlls),
              len(names) == len(set(names))
              and {n.lower() for n in names} == expected_dlls
              and all(fnv1a32(n) in pool_hashes for n in expected_dlls))

    mask = pe0.ptr_mask()
    table_keys = {}
    sec1 = next((s for s in pe1.sections if s["name"] == TABLE_SECTION), None)
    if sec1 is not None:
        st1 = parse_side_table(out_data, sec1["rawptr"])
        table_keys = {rva: rkey for _, _, rva, rkey in st1["records"]}
    bad = [rva for rva in xor_slots0
           if rva not in table_keys
           or pe1.read_ptr(rva) != ((slots0[rva] ^ table_keys[rva]) & mask)]
    check("%d IAT slots equal original ^ per-slot key (%d delay slots kept)"
          % (len(xor_slots0), len(kept_delay0)), not bad)
    if kept_delay0:
        check("kept delay IAT slots still hold their original value",
              all(pe1.read_ptr(rva) == slots0[rva] for rva in kept_delay0))
        drva, _ = pe0.dir(13)
        n = 0
        while n < 4096 and (pe0.data[pe0.rva_to_off(drva + 32 * n, 32):
                                     pe0.rva_to_off(drva + 32 * n, 32) + 32] != b"\0" * 32):
            n += 1
        check("delay descriptor array + terminator preserved (%d records)" % n,
              pe1.data[pe1.rva_to_off(drva, 32 * (n + 1)):
                        pe1.rva_to_off(drva, 32 * (n + 1)) + 32 * (n + 1)]
              == pe0.data[pe0.rva_to_off(drva, 32 * (n + 1)):
                          pe0.rva_to_off(drva, 32 * (n + 1)) + 32 * (n + 1)])
        scr, scr_info = protect_bytes(orig_data, key, allow_tls=True,
                                      keep_delay_helper=False)
        pe2 = PE(bytearray(scr))
        sec2 = next((s for s in pe2.sections if s["name"] == TABLE_SECTION), None)
        keys2 = {}
        if sec2 is not None:
            st2 = parse_side_table(scr, sec2["rawptr"])
            keys2 = {rva: rkey for _, _, rva, rkey in st2["records"]}
        check("scrub branch XORs the %d delay IAT slots" % len(kept_delay0),
              all(rva in keys2 and
                  pe2.read_ptr(rva) == ((slots0[rva] ^ keys2[rva]) & mask)
                  for rva in kept_delay0))

    check("TLS directory preserved", pe0.dir(9) == pe1.dir(9))
    if tls0:
        check("TLS callback array untouched for the stub chain",
              pe1.read_ptr(tls0["callbacks_rva"]) == tls0["first_callback"])

    orig_secs = [(s["name"], s["va"], s["rawsize"], s["rawptr"]) for s in pe0.sections]
    out_secs = [(s["name"], s["va"], s["rawsize"], s["rawptr"]) for s in pe1.sections]
    check("exception directory and original section table preserved",
          pe0.dir(3) == pe1.dir(3) and out_secs[:len(orig_secs)] == orig_secs)

    passed = sum(results)
    print("---")
    print("%s %d/%d" % ("PASS" if passed == len(results) else "FAIL",
                        passed, len(results)))
    return 0 if passed == len(results) else 1






def parse_seed(text):
    return umbra_crypto.parse_key(text)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Import-protection rewriter with NXIT side table")
    ap.add_argument("input", nargs="?", help="input exe")
    ap.add_argument("output", nargs="?", help="output exe")
    ap.add_argument("--seed", default=None, help="32-bit seed, hex")
    ap.add_argument("--self-test", metavar="EXE", default=None,
                    help="protect EXE to a temp file and verify statically")
    ap.add_argument("--allow-tls", action="store_true",
                    help="accept TLS callbacks (the injected stub chains them)")
    ap.add_argument("--scrub-delay", action="store_true",
                    help="also scrub delay descriptors/INT and XOR helper IAT "
                         "slots (the delay loader can no longer fall back)")
    ap.add_argument("--keep-crt", action="store_true",
                    help="keep the CRT (msvcrt/ucrtbase) import descriptors so the "
                         "loader initializes them in its normal order; the rest of "
                         "the imports is still protected")
    args = ap.parse_args(argv)

    if args.self_test:
        key = parse_seed(args.seed) if args.seed else parse_seed(DEFAULT_TEST_SEED)
        try:
            return self_test(args.self_test, key, keep_crt=args.keep_crt)
        except (PeError, ProtectError, OSError) as exc:
            print("FAIL  %s" % exc)
            return 1

    if not args.input or not args.output:
        ap.error("input and output are required")
    key = parse_seed(args.seed) if args.seed else os.urandom(32)
    try:
        info = protect_file(args.input, args.output, key,
                            allow_tls=args.allow_tls,
                            keep_delay_helper=not args.scrub_delay,
                            keep_crt=args.keep_crt)
    except (PeError, ProtectError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    print("key %s: %d imports (%d delay, %d delay slots kept) from %d "
          "DLLs, %d IAT slots, %d CRT imports kept in %d DLLs"
          % (umbra_crypto.key_hex(info["key"]), info["imports"], info["delay"],
             info["kept_slots"], info["dlls"], info["slots"],
             info["kept_imports"], info["kept_dlls"]))
    print(".nxit RVA 0x%X size 0x%X, %d IAT relocations removed -> %s"
          % (info["table_rva"], info["table_size"], info["removed_relocs"],
             args.output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
