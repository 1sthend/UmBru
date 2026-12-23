"""Shared PE helpers for the packer tools.

`import_protect.py`, `private_iat.py`, `resource_protect.py` and
`inflate_sections.py` used to carry private copies of the same PE accessors,
section append and checksum code.  They now import them from here so a fix in
one place covers all of the tools.

The `PE` wrapper deliberately stays small and freestanding-friendly: it only
reads the fields the packer needs and raises `PeError` for malformed input.
"""

import struct

MASK32 = 0xFFFFFFFF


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
    """One imported function slot.

    `iat_rva` is the canonical name; `slot_rva` is kept as an alias for the
    private-IAT tool, which historically called it that.
    """

    __slots__ = ("dll", "func", "ordinal", "iat_rva", "delay")

    def __init__(self, dll, func, ordinal, iat_rva, delay):
        self.dll = dll
        self.func = func
        self.ordinal = ordinal
        self.iat_rva = iat_rva
        self.delay = delay

    @property
    def slot_rva(self):
        return self.iat_rva


class ImportDesc:
    def __init__(self, kind, rva, dll, fields):
        self.kind = kind
        self.rva = rva
        self.dll = dll
        self.fields = fields
        self.imports = []
        self.regions = []


def thunk_name(pe, thunk):
    if pe.pe32p:
        if thunk & 0x8000000000000000:
            return None, thunk & 0xFFFF
        hint_rva = thunk & 0x7FFFFFFFFFFFFFFF
    else:
        if thunk & 0x80000000:
            return None, thunk & 0xFFFF
        hint_rva = thunk & 0x7FFFFFFF
    return pe.cstr(hint_rva + 2), None


def parse_imports(pe, keep_delay_helper=True, delay_missing_int="raise",
                  dedup_slots=False, check_conflicts=True):
    """Walk the import and delay-import directories.

    Returns a dict with the descriptors, flat import list, slot values,
    kept delay slots and the descriptor-array end RVAs.  `delay_missing_int`
    is "raise" (import protection cannot recover names) or "skip" (the
    private-IAT tool simply ignores that descriptor).  `dedup_slots` keeps
    the first import per slot and `check_conflicts` rejects slots whose
    thunk values disagree.
    """
    d = pe.data
    descriptors = []
    regions = []
    kept_slots = set()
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
                func, ordinal = thunk_name(pe, thunk)
                desc.imports.append(Import(dll, func, ordinal,
                                           ft + j * pe.ptr, False))
                if func is not None:
                    desc.regions.append(
                        ((thunk & (0x7FFFFFFFFFFFFFFF if pe.pe32p
                                   else 0x7FFFFFFF)),
                         2 + len(func) + 1))
                j += 1
            if ilt_rva != ft:
                desc.regions.append((ilt_rva, (j + 1) * pe.ptr))
            descriptors.append(desc)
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
            if not (attrs or name_f or hmod_f or iat_f or int_f or bound_f or
                    unload_f or ts):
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
                        raise PeError("delay descriptor VA 0x%x below image base"
                                      % v)
                    return v - base
                return v

            name_rva = cv(name_f)
            iat_rva = cv(iat_f)
            int_rva = cv(int_f)
            if not name_rva or not iat_rva:
                raise PeError("delay import descriptor %d lacks name/IAT" % i)
            if not int_rva and delay_missing_int == "skip":
                pe.cstr(name_rva)
                i += 1
                continue
            if not int_rva:
                raise ProtectError("delay descriptor has no INT; names "
                                   "unrecoverable")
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
                func, ordinal = thunk_name(pe, thunk)
                desc.imports.append(Import(dll, func, ordinal, slot, True))
                if keep_delay_helper:
                    kept_slots.add(slot)
                elif func is not None:
                    desc.regions.append(
                        ((thunk & (0x7FFFFFFFFFFFFFFF if pe.pe32p
                                   else 0x7FFFFFFF)),
                         2 + len(func) + 1))
                j += 1
            if int_rva != iat_rva and not keep_delay_helper:
                desc.regions.append((int_rva, (j + 1) * pe.ptr))
            descriptors.append(desc)
            regions.extend(desc.regions)
            i += 1
        else:
            raise PeError("too many delay import descriptors")

    imports = []
    slots = {}
    for desc in descriptors:
        for imp in desc.imports:
            if dedup_slots and imp.iat_rva in slots:
                continue
            val = pe.read_ptr(imp.iat_rva)
            if (check_conflicts and imp.iat_rva in slots
                    and slots[imp.iat_rva] != val):
                raise ProtectError("conflicting values for IAT slot 0x%x"
                                   % imp.iat_rva)
            slots[imp.iat_rva] = val
            imports.append(imp)
    return dict(imports=imports, regions=regions, slots=slots,
                kept_slots=kept_slots, descriptors=descriptors,
                array_ends=array_ends)


def append_section(pe, name, payload, chars, align_raw=True, track=False):
    """Append a new section.  `align_raw` matches import/resource protection
    (raw size rounded to FileAlignment); the private-IAT tool stores the exact
    payload size.  `track` adds the descriptor to `pe.sections`."""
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
    if align_raw:
        raw_size = align(len(payload), pe.fa)
        struct.pack_into("<8sIIIIIIHHI", data, hdr, name.ljust(8, b"\0"),
                         len(payload), va, raw_size, raw, 0, 0, 0, 0, chars)
        data.extend(payload)
        data.extend(b"\0" * (raw_size - len(payload)))
    else:
        struct.pack_into("<8sIIIIIIHHI", data, hdr, name.ljust(8, b"\0"),
                         len(payload), va, len(payload), raw, 0, 0, 0, 0,
                         chars)
        data.extend(payload)
        data.extend(b"\0" * (align(len(data), pe.fa) - len(data)))
    struct.pack_into("<H", data, pe.e + 6, pe.nsec + 1)
    struct.pack_into("<I", data, pe.opt + 56, align(va + len(payload), pe.sa))
    if track:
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
