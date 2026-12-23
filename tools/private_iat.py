

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile

MASK32 = 0xFFFFFFFF
PIAT_MAGIC = b"PIAT"
PIAT_VERSION = 1
SECTION_NAME = b".piat"
SECTION_CHARS = 0xE0000060  
STUB_ENTRY_SLOT = 0x3F8
STUB_TABLE_SLOT = 0x3FC
STUB_TLS_SLOT = 0x400
STUB_SLOT_END = 0x404  
MODE_NATIVE = "native"
MODE_TLS = "tls"
MODE_DOTNET = "dotnet"
FLAG_ORDINAL = 1  
FLAG_DELAY = 2    
DEFAULT_TEST_SEED = 0x12345678
HERE = os.path.dirname(os.path.abspath(__file__))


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
                                      rawsize=rs, rawptr=rp,
                                      chars=u32(data, o + 36)))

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
    __slots__ = ("dll", "func", "ordinal", "slot_rva", "delay")

    def __init__(self, dll, func, ordinal, slot_rva, delay=False):
        self.dll = dll
        self.func = func
        self.ordinal = ordinal
        self.slot_rva = slot_rva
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


def parse_imports(pe):
    
    d = pe.data
    imports = []
    slots = {}

    def add(dll, func, ordinal, slot, delay=False):
        if slot in slots:
            return
        slots[slot] = pe.read_ptr(slot)
        imports.append(Import(dll, func, ordinal, slot, delay))

    rva, _ = pe.dir(1)
    if rva:
        off = pe.rva_to_off(rva, 20)
        for i in range(4096):
            o = off + 20 * i
            oft, ts, chain, name_rva, ft = struct.unpack_from("<IIIII", d, o)
            if not (oft or ts or chain or name_rva or ft):
                break
            if not name_rva or not ft:
                raise PeError("import descriptor %d lacks name/FirstThunk" % i)
            if oft == 0 and ts != 0:
                raise ProtectError("bound imports without OriginalFirstThunk")
            dll = pe.cstr(name_rva)
            ilt = oft or ft
            for j in range(0x10000):
                thunk = pe.read_ptr(ilt + j * pe.ptr)
                if thunk == 0:
                    break
                func, ordinal = _thunk_name(pe, thunk)
                add(dll, func, ordinal, ft + j * pe.ptr)
        else:
            raise PeError("too many import descriptors")

    rva, _ = pe.dir(13)
    if rva:
        off = pe.rva_to_off(rva, 32)
        for i in range(4096):
            o = off + 32 * i
            (attrs, name_f, hmod_f, iat_f, int_f,
             bound_f, unload_f, ts) = struct.unpack_from("<8I", d, o)
            if not (attrs or name_f or hmod_f or iat_f or int_f or
                    bound_f or unload_f or ts):
                break
            base = 0 if (attrs & 1) else pe.image_base

            def cv(v, base=base):
                if v == 0:
                    return 0
                if base:
                    if v < base:
                        raise PeError("delay descriptor VA below image base")
                    return v - base
                return v

            name_rva = cv(name_f)
            iat_rva = cv(iat_f)
            int_rva = cv(int_f)
            if not name_rva or not iat_rva:
                raise PeError("delay import descriptor %d lacks name/IAT" % i)
            dll = pe.cstr(name_rva)
            
            
            if not int_rva:
                i += 1
                continue
            for j in range(0x10000):
                thunk = pe.read_ptr(int_rva + j * pe.ptr)
                if thunk == 0:
                    break
                func, ordinal = _thunk_name(pe, thunk)
                add(dll, func, ordinal, iat_rva + j * pe.ptr, delay=True)
        else:
            raise PeError("too many delay import descriptors")

    return imports, slots


def reloc_targets(pe):
    
    out = set()
    rva, size = pe.dir(5)
    if not rva or not size:
        return out
    off = pe.rva_to_off(rva, size)
    pos = 0
    while pos + 8 <= size:
        page, bsize = struct.unpack_from("<II", pe.data, off + pos)
        if bsize < 8 or pos + bsize > size:
            break
        for j in range((bsize - 8) // 2):
            ent = struct.unpack_from("<H", pe.data, off + pos + 8 + 2 * j)[0]
            typ, delta = ent >> 12, ent & 0xFFF
            if typ in (3, 10):
                out.add(page + delta)
        pos += bsize
    return out


def tls_info(pe):
    
    rva, _ = pe.dir(9)
    if not rva:
        return None
    off = pe.rva_to_off(rva, 24 if pe.pe32p else 16)
    cb_va = u64(pe.data, off + 24) if pe.pe32p else u32(pe.data, off + 12)
    if not cb_va:
        return None
    if cb_va >= pe.image_base:
        array_rva = cb_va - pe.image_base
    else:
        array_rva = cb_va  
    entries = []
    o = pe.rva_to_off(array_rva, pe.ptr)
    while True:
        v = int.from_bytes(pe.data[o:o + pe.ptr], "little")
        if v == 0:
            break
        entries.append(v)
        o += pe.ptr
        if len(entries) > 1024:
            raise PeError("unterminated TLS callback array")
    return dict(array_rva=array_rva, entries=entries)


def classify_target(pe):
    
    clr_rva, clr_size = pe.dir(14)
    if clr_rva or clr_size:
        return MODE_DOTNET
    tls = tls_info(pe)
    if tls and tls["entries"]:
        return MODE_TLS
    return MODE_NATIVE






TEXT_SECTION = b".text$mn"
MACH_X64 = 0x8664
MACH_X86 = 0x14C



ARCH = {
    MACH_X64: dict(name="x64", rel32=(4, 5, 6, 7, 8, 9), base=4,
                   entry=("piat_entry",)),
    MACH_X86: dict(name="x86", rel32=(0x14,), base=0x14,
                   entry=("piat_entry", "_piat_entry")),
}


def _section_align(chars):
    bits = (chars >> 20) & 0xF
    return 16 if bits == 0 else 1 << (bits - 1)


def _parse_obj(path):
    d = open(path, "rb").read()
    if len(d) < 20:
        raise PeError("%s: file too small" % path)
    mach, nsec, ts, psym, nsym, soh, chars = struct.unpack_from("<HHIIIHH", d, 0)
    if mach not in ARCH:
        raise PeError("%s: not an x86/x64 object (machine 0x%x)" % (path, mach))
    strtab = psym + 18 * nsym

    def sname(o):
        raw = d[o:o + 8]
        if raw[:4] == b"\0\0\0\0":
            off = struct.unpack_from("<I", raw, 4)[0]
            end = d.index(b"\0", strtab + off)
            return d[strtab + off:end].decode("latin-1")
        return raw.rstrip(b"\0").decode("latin-1")

    secs = []
    for i in range(nsec):
        o = 20 + 40 * i
        vs, va, rs, rp, pr, pl, nr, nl, ch = struct.unpack_from("<IIIIIIHHI", d, o + 8)
        secs.append(dict(name=d[o:o + 8].rstrip(b"\0"), raw=d[rp:rp + rs],
                         reloc_off=pr, nreloc=nr,
                         align=_section_align(ch)))

    syms = {}
    i = 0
    while i < nsym:
        o = psym + 18 * i
        name = sname(o)
        val, sec, typ, cls, naux = struct.unpack_from("<IhHBB", d, o + 8)
        syms[i] = dict(name=name, value=val, section=sec)
        i += 1 + naux
    return d, secs, syms, mach


def build_stub_blob(obj_path, entry_name="piat_entry", tls_name="piat_tls_entry"):
    
    data, secs, syms, mach = _parse_obj(obj_path)
    arch = ARCH[mach]
    pieces = []
    entry_piece = None
    entry_value = 0
    tls_piece = None
    tls_value = 0
    for si, s in enumerate(secs):
        if s["name"] != TEXT_SECTION:
            continue
        idx = len(pieces)
        pieces.append(dict(sec=si, raw=s["raw"], reloc_off=s["reloc_off"],
                           nreloc=s["nreloc"]))
        for sym in syms.values():
            if sym["section"] != si + 1:
                continue
            if sym["name"] in arch["entry"]:
                entry_piece = idx
                entry_value = sym["value"]
            elif sym["name"] == tls_name:
                tls_piece = idx
                tls_value = sym["value"]
    if not pieces:
        raise PeError("no .text$mn sections in %s" % obj_path)
    if entry_piece is None:
        raise PeError("symbol %s missing in %s" % (entry_name, obj_path))
    
    

    ordered = [p for i, p in enumerate(pieces) if i != entry_piece]
    ordered.append(pieces[entry_piece])

    place = {}
    out = bytearray()
    for p in ordered:
        a = secs[p["sec"]]["align"]
        while len(out) % a:
            out.append(0)
        place[p["sec"]] = len(out)
        out += p["raw"]

    entry_off = place[pieces[entry_piece]["sec"]] + entry_value
    
    
    if len(out) > entry_off + STUB_ENTRY_SLOT:
        raise PeError("stub entry body reaches the entry/table slots "
                      "(%d bytes past entry, slot +0x%X)"
                      % (len(out) - entry_off, STUB_ENTRY_SLOT))
    tls_off = 0
    if tls_piece is not None:
        tls_off = place[pieces[tls_piece]["sec"]] + tls_value
    if entry_off + STUB_SLOT_END > len(out):
        out += b"\0" * (entry_off + STUB_SLOT_END - len(out))

    for p in ordered:
        s = secs[p["sec"]]
        for r in range(s["nreloc"]):
            o = s["reloc_off"] + 10 * r
            va, si, typ = struct.unpack_from("<IIH", data, o)
            if typ not in arch["rel32"]:
                raise PeError("unsupported %s relocation type 0x%X"
                              % (arch["name"], typ))
            sym = syms[si]
            if sym["section"] <= 0:
                raise PeError("relocation to extern symbol %r - stub must be "
                              "CRT-free and data-free" % sym["name"])
            key = sym["section"] - 1
            if key not in place:
                raise PeError("relocation to non-.text section %r (symbol %r)"
                              % (secs[key]["name"], sym["name"]))
            target = place[key] + sym["value"]
            site = place[p["sec"]] + va
            addend = struct.unpack_from("<i", out, site)[0]
            value = target + addend - (site + 4 + (typ - arch["base"]))
            struct.pack_into("<i", out, site, value)
    return bytes(out), entry_off, tls_off, mach


def compile_stub(cl_path, cpp_path, out_dir):
    obj = os.path.join(out_dir, "private_iat_stub.obj")
    cmd = [cl_path, "/c", "/O1", "/GS-", "/guard:cf-", "/EHsc-", "/nologo",
           "/Fo" + obj, cpp_path]
    env = dict(os.environ)
    
    if os.path.isabs(cl_path) and "INCLUDE" not in env:
        msvc = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.dirname(cl_path))))
        inc = os.path.join(msvc, "include")
        if os.path.isdir(inc):
            env["INCLUDE"] = inc
    res = subprocess.run(cmd, cwd=out_dir, capture_output=True, text=True,
                         env=env)
    if res.returncode != 0:
        raise ProtectError("cl failed:\n%s\n%s" % (res.stdout, res.stderr))
    return obj






def merge_ranges(ranges):
    out = []
    for a, b in sorted((a, b) for a, b in ranges if b > a):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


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
    first_raw = min((s["rawptr"] for s in pe.sections if s["rawptr"]),
                    default=pe.size_of_headers)
    if hdr + 40 > pe.size_of_headers or hdr + 40 > first_raw:
        raise ProtectError("no room in the headers for a new section")
    raw = align(len(data), pe.fa)
    top = max([pe.size_of_image] +
              [s["va"] + max(s["vsize"], s["rawsize"]) for s in pe.sections])
    va = align(top, pe.sa)
    data.extend(b"\0" * (raw - len(data)))
    struct.pack_into("<8sIIIIIIHHI", data, hdr, name.ljust(8, b"\0"),
                     len(payload), va, len(payload), raw, 0, 0, 0, 0, chars)
    data.extend(payload)
    data.extend(b"\0" * (align(len(data), pe.fa) - len(data)))
    struct.pack_into("<H", data, pe.e + 6, pe.nsec + 1)
    struct.pack_into("<I", data, pe.opt + 56, align(va + len(payload), pe.sa))
    pe.sections.append(dict(hdr=hdr, name=name, vsize=len(payload), va=va,
                            rawsize=len(payload), rawptr=raw, chars=chars))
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


def extend_guard_cf(pe, payload, section_va, add_rvas):
    
    lc_rva, lc_size = pe.dir(10)
    if not lc_rva or lc_size < 0x94:
        return payload, None
    lc_off = pe.rva_to_off(lc_rva, 0x94)
    flags = u32(pe.data, lc_off + 0x90)
    if not (flags & 0x100) or not (flags & 0x400):  
        return payload, None
    tbl_va = u64(pe.data, lc_off + 0x80)
    cnt = u64(pe.data, lc_off + 0x88)
    if not tbl_va or not cnt:
        return payload, None
    stride = 4 + ((flags >> 28) & 0xF)
    tbl_off = pe.rva_to_off(tbl_va - pe.image_base, cnt * stride)
    base = bytes(pe.data[tbl_off:tbl_off + cnt * stride])
    last = u32(base, (cnt - 1) * stride)
    add = sorted(r for r in add_rvas if r > last)
    if not add:
        return payload, None
    new_tbl_rva = align(section_va + len(payload), 4)
    pad = b"\0" * (new_tbl_rva - (section_va + len(payload)))
    entries = b"".join(struct.pack("<I", r) + b"\0" * (stride - 4)
                       for r in add)
    return payload + pad + base + entries, (lc_off, pe.image_base +
                                            new_tbl_rva, cnt + len(add))


def next_section_va(pe):
    top = max([pe.size_of_image] +
              [s["va"] + max(s["vsize"], s["rawsize"]) for s in pe.sections])
    return align(top, pe.sa)


def build_payload(pe, imports, slots, seed, stub_blob, stub_entry_off,
                  section_va, stub_tls_off=0):
    
    stub = bytearray(stub_blob)
    off = align(len(stub), 8)
    stub.extend(b"\0" * (off - len(stub)))

    header_off = off
    off += 32
    records_off = off
    off += 12 * len(imports)
    name_idx_off = off
    off += 4 * len(imports)
    slots_off = off
    off = align(off + pe.ptr * len(imports), 8)

    name_blobs = []
    for imp in imports:
        dll = imp.dll.encode("latin-1")
        fn = (imp.func or "").encode("latin-1")
        flags = (FLAG_ORDINAL if imp.ordinal is not None else 0) | \
            (FLAG_DELAY if imp.delay else 0)
        ordinal = imp.ordinal or 0
        rec = struct.pack("<HHHH", len(dll), len(fn), ordinal, flags)
        name_blobs.append(rec + dll + fn)

    names_off = off
    name_rvas = []
    for blob in name_blobs:
        name_rvas.append(section_va + off)
        off += len(blob)
    total = align(off, 8)

    table_rva = section_va + header_off
    records = []
    payload = bytearray(total)
    payload[:len(stub)] = stub
    struct.pack_into("<4sHHIIIIII", payload, header_off, PIAT_MAGIC,
                     PIAT_VERSION, 0, len(imports), seed,
                     section_va + name_idx_off, section_va + slots_off,
                     section_va + stub_entry_off,
                     section_va + stub_tls_off if stub_tls_off else 0)

    mask = pe.ptr_mask()
    for i, imp in enumerate(imports):
        key = mix32(seed, imp.slot_rva)
        new_rva = section_va + slots_off + i * pe.ptr
        records.append(dict(slot_rva=imp.slot_rva, new_rva=new_rva, key=key))
        struct.pack_into("<III", payload, records_off + 12 * i,
                         imp.slot_rva, new_rva, key)
        struct.pack_into("<I", payload, name_idx_off + 4 * i, name_rvas[i])
        struct.pack_into("<Q" if pe.pe32p else "<I", payload,
                         slots_off + i * pe.ptr, (slots[imp.slot_rva] ^ key) & mask)
    name_pos = names_off
    for blob in name_blobs:
        payload[name_pos:name_pos + len(blob)] = blob
        name_pos += len(blob)

    struct.pack_into("<I", payload, stub_entry_off + STUB_ENTRY_SLOT, pe.entry)
    struct.pack_into("<I", payload, stub_entry_off + STUB_TABLE_SLOT, table_rva)
    return bytes(payload), table_rva, records


def protect_bytes(src, stub_blob, stub_entry_off, stub_tls_off, seed,
                  machine=None):
    data = bytearray(src)
    pe = PE(data)
    if machine is not None:
        want = MACH_X64 if pe.pe32p else MACH_X86
        if machine != want:
            raise ProtectError("stub object is %s but input is %s"
                               % (ARCH[machine]["name"],
                                  "PE32+" if pe.pe32p else "PE32"))
    mode = classify_target(pe)
    if mode == MODE_DOTNET:
        
        
        
        
        info = dict(mode=mode, imports=0, slots=0, seed=seed, section_rva=0,
                    table_rva=0, section_size=0, stub_entry_rva=0,
                    removed_relocs=0, delay=0, tls_chained=0)
        return bytes(data), info, []

    tls = tls_info(pe) if mode == MODE_TLS else None
    if tls and not stub_tls_off:
        raise ProtectError("image has TLS callbacks but the stub object has no "
                           "piat_tls_entry symbol")
    imports, slots = parse_imports(pe)
    if not imports:
        info = dict(mode=mode, imports=0, slots=0, seed=seed, section_rva=0,
                    table_rva=0, section_size=0, stub_entry_rva=0,
                    removed_relocs=0, delay=0, tls_chained=0)
        return bytes(data), info, []

    section_va = next_section_va(pe)
    payload, table_rva, records = build_payload(
        pe, imports, slots, seed, stub_blob, stub_entry_off, section_va,
        stub_tls_off)
    cfg_targets = {section_va + stub_entry_off}
    if stub_tls_off:
        cfg_targets.add(section_va + stub_tls_off)
    payload, cfg_patch = extend_guard_cf(
        pe, payload, section_va, sorted(cfg_targets))

    
    
    
    delay_slots = {imp.slot_rva for imp in imports if imp.delay}
    normal_slots = set(slots) - delay_slots
    for slot_rva in normal_slots:
        off = pe.rva_to_off(slot_rva, pe.ptr)
        data[off:off + pe.ptr] = b"\0" * pe.ptr

    
    
    pe.set_dir(1, 0, 0)
    pe.set_dir(11, 0, 0)
    if not delay_slots:
        pe.set_dir(12, 0, 0)
        pe.set_dir(13, 0, 0)
    removed_relocs = strip_iat_relocs(pe, normal_slots)

    va = append_section(pe, SECTION_NAME, payload, SECTION_CHARS)
    if va != section_va:
        raise ProtectError("section RVA mismatch")
    struct.pack_into("<I", data, pe.opt + 16, va + stub_entry_off)
    if cfg_patch:
        lc_off, tbl_va, tbl_cnt = cfg_patch
        struct.pack_into("<Q", data, lc_off + 0x80, tbl_va)
        struct.pack_into("<Q", data, lc_off + 0x88, tbl_cnt)

    
    
    
    tls_chained = 0
    if tls:
        cb0_off = pe.rva_to_off(tls["array_rva"], pe.ptr)
        orig0 = int.from_bytes(data[cb0_off:cb0_off + pe.ptr], "little")
        orig0_rva = orig0 - pe.image_base if orig0 >= pe.image_base else orig0
        slot_off = pe.rva_to_off(va + stub_tls_off + STUB_TLS_SLOT, 4)
        struct.pack_into("<I", data, slot_off, orig0_rva)
        if tls["array_rva"] not in reloc_targets(pe):
            dynamic = u16(data, pe.opt + 70) & 0x40
            if dynamic:
                raise ProtectError(
                    "TLS callback[0] has no base relocation and the image is "
                    "ASLR-enabled; cannot chain safely")
        new0 = pe.image_base + va + stub_tls_off
        data[cb0_off:cb0_off + pe.ptr] = new0.to_bytes(pe.ptr, "little")
        tls_chained = 1

    update_checksum(pe)
    info = dict(mode=mode, imports=len(imports), slots=len(slots), seed=seed,
                section_rva=va, table_rva=table_rva, section_size=len(payload),
                stub_entry_rva=va + stub_entry_off, removed_relocs=removed_relocs,
                delay=len(delay_slots), tls_chained=tls_chained)
    return bytes(data), info, records


def protect_file(src, dst, stub_blob, stub_entry_off, stub_tls_off, seed,
                 table_json=None, machine=None):
    with open(src, "rb") as f:
        out, info, records = protect_bytes(f.read(), stub_blob,
                                           stub_entry_off, stub_tls_off, seed,
                                           machine)
    with open(dst, "wb") as f:
        f.write(out)
    if table_json:
        with open(table_json, "w") as f:
            json.dump(records, f, indent=1)
    return info






def parse_seed(text):
    return int(text, 16) & MASK32


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Private-IAT post-processor with per-slot keys")
    ap.add_argument("input", help="input exe")
    ap.add_argument("output", help="output exe")
    ap.add_argument("--seed", default=None, help="32-bit seed, hex")
    ap.add_argument("--cl", default="cl",
                    help="path to cl.exe matching the target (x86 or x64)")
    ap.add_argument("--obj", default=None,
                    help="prebuilt private_iat_stub.obj (skips compiling)")
    ap.add_argument("--cpp", default=os.path.join(HERE, "private_iat_stub.cpp"),
                    help="stub source")
    ap.add_argument("--table-json", default=None,
                    help="write the {slot_rva,new_rva,key} side table here")
    args = ap.parse_args(argv)

    seed = parse_seed(args.seed) if args.seed else \
        int.from_bytes(os.urandom(4), "little")
    try:
        with tempfile.TemporaryDirectory(prefix="piat_") as tmp:
            obj = args.obj or compile_stub(args.cl, args.cpp, tmp)
            blob, entry_off, tls_off, machine = build_stub_blob(obj)
        info = protect_file(args.input, args.output, blob, entry_off, tls_off,
                            seed, args.table_json, machine)
    except (PeError, ProtectError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    if info["mode"] == MODE_DOTNET:
        print("managed image (.NET): separate protection path, CLR "
              "bootstrap left untouched")
        print("-> %s" % args.output)
        return 0
    print("seed 0x%08X: %d imports, %d IAT slots, %d IAT relocations removed"
          % (info["seed"], info["imports"], info["slots"],
             info["removed_relocs"]))
    print(".piat RVA 0x%X size 0x%X, stub entry RVA 0x%X, side table RVA 0x%X"
          % (info["section_rva"], info["section_size"],
             info["stub_entry_rva"], info["table_rva"]))
    print("mode %s, delay imports preserved %d, TLS chained %d"
          % (info["mode"], info["delay"], info["tls_chained"]))
    print("-> %s" % args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
