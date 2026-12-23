

import argparse
import os
import struct
import sys
import tempfile

import umbra_crypto

MASK32 = 0xFFFFFFFF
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


def pool_crypt(buf, key):
    return umbra_crypto.chacha20_xor(bytes(buf), key, NXIT_POOL_NONCE)


def salted_func_hash(func, ordinal, salt):
    
    h = func_hash(func, ordinal)
    return (h & 0x80000000) | ((h ^ salt) & 0x7FFFFFFF)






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

    def cstr(self, rva):
        off = self.rva_to_off(rva)
        end = self.data.find(b"\0", off)
        if end < 0:
            raise PeError("unterminated string at RVA 0x%x" % rva)
        return bytes(self.data[off:end]).decode("latin-1")

    def read_ptr(self, rva):
        off = self.rva_to_off(rva, self.ptr)
        return int.from_bytes(self.data[off:off + self.ptr], "little")

    def ptr_mask(self):
        return (1 << (8 * self.ptr)) - 1






class Import:
    __slots__ = ("dll", "func", "ordinal", "iat_rva", "delay")

    def __init__(self, dll, func, ordinal, iat_rva, delay):
        self.dll = dll
        self.func = func
        self.ordinal = ordinal
        self.iat_rva = iat_rva
        self.delay = delay


def _thunk_name(pe, thunk):
    
    if pe.pe32p:
        if thunk & 0x8000000000000000:
            return None, thunk & 0xFFFF
        hint_rva = thunk & 0x7FFFFFFFFFFFFFFF
    else:
        if thunk & 0x80000000:
            return None, thunk & 0xFFFF
        hint_rva = thunk & 0x7FFFFFFF
    return pe.cstr(hint_rva + 2), None


class ImportDesc:
    

    __slots__ = ("kind", "rva", "dll", "fields", "imports", "regions")

    def __init__(self, kind, rva, dll, fields):
        self.kind = kind
        self.rva = rva
        self.dll = dll
        self.fields = fields
        self.imports = []
        self.regions = []


def parse_imports(pe, keep_delay_helper=True):
    
    d = pe.data
    imports = []
    regions = []
    slots = {}
    kept_slots = set()
    descriptors = []
    array_ends = {}

    
    rva, size = pe.dir(1)
    if rva:
        off = pe.rva_to_off(rva, 20)
        i = 0
        while i < 4096:
            o = off + 20 * i
            oft, ts, chain, name_rva, ft = struct.unpack_from("<IIIII", d, o)
            if not (oft or ts or chain or name_rva or ft):
                regions.append((rva + 20 * i, 20))  
                array_ends["normal"] = rva + 20 * (i + 1)
                break
            if not name_rva or not ft:
                raise PeError("import descriptor %d lacks name/FirstThunk" % i)
            if oft == 0 and ts != 0:
                raise ProtectError("bound imports without OriginalFirstThunk "
                                   "(names unrecoverable)")
            dll = pe.cstr(name_rva)
            desc = ImportDesc("normal", rva + 20 * i, dll,
                              (oft, ts, chain, name_rva, ft))
            desc.regions.append((rva + 20 * i, 20))
            desc.regions.append((name_rva, len(dll) + 1))
            ilt_rva = oft or ft
            j = 0
            while j < 0x10000:
                thunk = pe.read_ptr(ilt_rva + j * pe.ptr)
                if thunk == 0:
                    break
                func, ordinal = _thunk_name(pe, thunk)
                iat_rva = ft + j * pe.ptr
                desc.imports.append(Import(dll, func, ordinal, iat_rva, False))
                if func is not None:
                    desc.regions.append(((thunk & (0x7FFFFFFFFFFFFFFF if pe.pe32p else 0x7FFFFFFF)),
                                         2 + len(func) + 1))
                j += 1
            if ilt_rva != ft:
                desc.regions.append((ilt_rva, (j + 1) * pe.ptr))
            descriptors.append(desc)
            imports.extend(desc.imports)
            regions.extend(desc.regions)
            i += 1
        else:
            raise PeError("too many import descriptors")

    
    rva, size = pe.dir(13)
    if rva:
        off = pe.rva_to_off(rva, 32)
        i = 0
        while i < 4096:
            o = off + 32 * i
            (attrs, name_f, hmod_f, iat_f, int_f,
             bound_f, unload_f, ts) = struct.unpack_from("<8I", d, o)
            if not (attrs or name_f or hmod_f or iat_f or int_f or bound_f or unload_f or ts):
                if not keep_delay_helper:
                    regions.append((rva + 32 * i, 32))  
                array_ends["delay"] = rva + 32 * (i + 1)
                break
            base = 0 if (attrs & 1) else pe.image_base

            def cv(v, base=base):
                if v == 0:
                    return 0
                if base:
                    if v < base:
                        raise PeError("delay descriptor VA 0x%x below image base" % v)
                    return v - base
                return v

            name_rva = cv(name_f)
            iat_rva = cv(iat_f)
            int_rva = cv(int_f)
            if not name_rva or not iat_rva:
                raise PeError("delay import descriptor %d lacks name/IAT" % i)
            if not int_rva:
                
                
                raise ProtectError("delay descriptor has no INT; names unrecoverable")
            dll = pe.cstr(name_rva)
            desc = ImportDesc("delay", rva + 32 * i, dll,
                              (attrs, name_f, hmod_f, iat_f, int_f,
                               bound_f, unload_f, ts))
            if not keep_delay_helper:
                desc.regions.append((rva + 32 * i, 32))
                desc.regions.append((name_rva, len(dll) + 1))
            lookup = int_rva
            j = 0
            while j < 0x10000:
                thunk = pe.read_ptr(lookup + j * pe.ptr)
                if thunk == 0:
                    break
                slot = iat_rva + j * pe.ptr
                
                
                
                
                
                func, ordinal = _thunk_name(pe, thunk)
                desc.imports.append(Import(dll, func, ordinal, slot, True))
                if keep_delay_helper:
                    kept_slots.add(slot)
                elif func is not None:
                    desc.regions.append(((thunk & (0x7FFFFFFFFFFFFFFF if pe.pe32p else 0x7FFFFFFF)),
                                         2 + len(func) + 1))
                j += 1
            if int_rva != iat_rva and not keep_delay_helper:
                desc.regions.append((int_rva, (j + 1) * pe.ptr))
            descriptors.append(desc)
            imports.extend(desc.imports)
            regions.extend(desc.regions)
            i += 1
        else:
            raise PeError("too many delay import descriptors")

    
    for imp in imports:
        val = pe.read_ptr(imp.iat_rva)
        if imp.iat_rva in slots and slots[imp.iat_rva] != val:
            raise ProtectError("conflicting values for IAT slot 0x%x" % imp.iat_rva)
        slots[imp.iat_rva] = val
    return imports, regions, slots, kept_slots, descriptors, array_ends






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
    for imp in imports:
        rkey = slot_key(key, imp.iat_rva)
        dh = hash_name(imp.dll) ^ salt
        fh = salted_func_hash(imp.func, imp.ordinal, salt)
        records += struct.pack("<IIII", dh ^ rkey, fh ^ rkey, imp.iat_rva, rkey)

    pool = b"".join(n.encode("latin-1") + b"\0" for n in dlls)
    pool = pool_crypt(pool, key)

    header = nxit_magic(key) + struct.pack("<HHI", NXIT_VERSION, 0,
                                          len(imports)) + bytes(key)
    return bytes(header) + bytes(records) + pool, dlls


def parse_side_table(data, off):
    magic, ver, flags, count = struct.unpack_from("<4sHHI", data, off)
    key = bytes(data[off + 12:off + 44])
    recs = []
    for i in range(count):
        dh, fh, rva, rkey = struct.unpack_from("<IIII", data, off + 44 + 16 * i)
        recs.append((dh ^ rkey, fh ^ rkey, rva, rkey))
    return dict(magic=magic, ver=ver, flags=flags, count=count, key=key,
                records=recs, pool_off=off + 44 + 16 * count)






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


def strip_iat_relocs(pe, iat_rvas):
    
    data = pe.data
    rva, size = pe.dir(5)
    if not rva or not size:
        return 0
    off = pe.rva_to_off(rva, size)
    out = bytearray()
    pos = 0
    removed = 0
    while pos + 8 <= size:
        page, bsize = struct.unpack_from("<II", data, off + pos)
        if bsize < 8 or pos + bsize > size:
            break
        entries = []
        for j in range((bsize - 8) // 2):
            ent = struct.unpack_from("<H", data, off + pos + 8 + 2 * j)[0]
            typ, delta = ent >> 12, ent & 0xFFF
            if typ in (3, 10) and (page + delta) in iat_rvas:
                removed += 1
                continue
            entries.append(ent)
        if entries:
            out += struct.pack("<II", page, 8 + 2 * len(entries))
            out += b"".join(struct.pack("<H", e) for e in entries)
        pos += bsize
    if removed:
        data[off:off + size] = bytes(out) + b"\0" * (size - len(out))
        pe.set_dir(5, rva, len(out))
    return removed


def append_section(pe, name, payload, chars):
    data = pe.data
    if any(s["name"] == name for s in pe.sections):
        raise ProtectError("section %r already exists" % name)
    hdr = pe.sec + 40 * pe.nsec
    expand_headers(pe, 40)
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
    for slot_rva in sorted(xor_slots):
        rkey = slot_key(key, slot_rva)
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

        pool_size = sec["vsize"] - 44 - 16 * st["count"]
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
