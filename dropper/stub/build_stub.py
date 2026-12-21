#!/usr/bin/env python3
"""Build the freestanding stub blob from one or more COFF objects (x64 or x86).

The blob is a position-independent concatenation of the carried sections:

  * .text$mn COMDATs (code), in object order, the piece that defines
    stub_entry forced to the end so the fixed slots at stub_entry+0x3F4..
    stay past the code;
  * .rdata / .data (read-only and initialised data, e.g. the wide registry
    strings of anti_vm);
  * .bss (zero-filled, e.g. anti_vm's API cache and firmware buffers); the
    stub raises .stub0 to RWX while the modules run, so these are writable.

Every REL32 relocation is re-resolved against the final piece layout, both
inside one object and across objects (e.g. anti_debug -> as_find_export in
stub.obj).  Only REL32 types are accepted and a relocation to a section that
is not carried (e.g. .pdata) is an error, so the blob stays self-contained.

x64 objects (0x8664) may use REL32, REL32_1 .. REL32_5 (types 4..9).  x86
objects (0x14C) may use only IMAGE_REL_I386_REL32 (0x14); DIR32/DIR32NB and
every other absolute relocation are rejected because the injected blob is
position independent.  All objects must be the same machine.

Usage:
  python build_stub.py <stub.bin> <stub_meta.txt> <object> [<object> ...]
  python build_stub.py <stub.obj> [<stub.bin>] [<stub_meta.txt>]   (legacy)
"""
import struct
import sys

TEXT = b".text$mn"
DATA = (b".rdata", b".data")
BSS = b".bss"
SKIP = (b".drectve", b".pdata", b".xdata", b".voltbl", b".chks64",
        b".llvm_addrsig")

# machine -> relocation/layout rules.
#   rel32: accepted relocation types
#   base:  relocation type the PC-relative addend base (site + 4) belongs to
#   entry: accepted stub_entry symbol spellings
ARCH = {
    0x8664: dict(name="x64", rel32=(4, 5, 6, 7, 8, 9), base=4,
                 entry=("stub_entry",)),
    0x14C: dict(name="x86", rel32=(0x14,), abs32=(0x6,), base=0x14,
                entry=("stub_entry", "_stub_entry")),
}

# x86 carried sections may contain DIR32 relocations (string literals, jump
# tables, a static flag).  The blob is position independent, so their sites are
# recorded in a table at the start of the blob and the stub adds its section
# base to each one before the modules run: base + target is the final address.
ABS_MAGIC = 0x3152584E        # 'NXR1'
ABS_MAGIC_DONE = 0x3252584E   # 'NXR2' once the stub patched the sites
ABS_HEADER = 12              # magic, count, first-stage flag

# Fixed slots patched into the stub, relative to stub_entry.  The entry body
# must end before the first one, 0x3F4 (the 'NXS1' magic).
SLOT_OFFSETS = (0x3F4, 0x3F8, 0x3FC, 0x400, 0x404, 0x408, 0x40C, 0x410,
                0x414, 0x418, 0x41C, 0x420, 0x440)


class ObjError(Exception):
    pass


def parse_obj(path):
    d = open(path, "rb").read()
    if len(d) < 20:
        raise ObjError("%s: file too small" % path)
    mach, nsec, ts, psym, nsym, soh, chars = struct.unpack_from("<HHIIIHH", d, 0)
    if mach not in ARCH:
        raise ObjError("%s: not an x86/x64 object (machine 0x%x)" % (path, mach))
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
        vs, va, rs, rp, pr, pl, nr, nl, ch = struct.unpack_from(
            "<IIIIIIHHI", d, o + 8)
        secs.append(dict(name=d[o:o + 8].rstrip(b"\0"),
                         raw=b"" if rp == 0 or ch & 0x80 else d[rp:rp + rs],
                         size=rs, reloc_off=pr, nreloc=nr, chars=ch))

    syms = {}
    i = 0
    while i < nsym:
        o = psym + 18 * i
        name = sname(o)
        val, sec, typ, cls, naux = struct.unpack_from("<IhHBB", d, o + 8)
        syms[i] = dict(name=name, value=val, section=sec)
        i += 1 + naux
    return secs, syms, mach


def section_align(chars):
    bits = (chars >> 20) & 0xF
    return 16 if bits == 0 else 1 << (bits - 1)


def classify(sec):
    name = sec["name"]
    if name == TEXT:
        return "text"
    if name in DATA:
        return "data"
    if name == BSS:
        return "bss"
    if name in SKIP or name.startswith(b".debug"):
        return "skip"
    if sec["size"] == 0 and sec["nreloc"] == 0:
        return "skip"
    raise ObjError("unsupported section %r (size %d, relocs %d)" %
                   (name.decode("latin-1"), sec["size"], sec["nreloc"]))


def build(objects):
    tables = [parse_obj(p) for p in objects]
    blobs = [open(p, "rb").read() for p in objects]
    machines = {t[2] for t in tables}
    if len(machines) != 1:
        raise ObjError("mixed object machines: %s" %
                       ", ".join("0x%x" % m for m in sorted(machines)))
    arch = ARCH[machines.pop()]
    texts, datas, bsses = [], [], []
    entry_piece = None
    entry_value = 0
    for oi, (secs, syms, mach) in enumerate(tables):
        for si, s in enumerate(secs):
            kind = classify(s)
            if kind == "skip":
                continue
            piece = dict(obj=oi, sec=si, kind=kind,
                         align=section_align(s["chars"]))
            if kind == "text":
                texts.append(piece)
                for sym in syms.values():
                    if sym["name"] in arch["entry"] and sym["section"] == si + 1:
                        entry_piece = piece
                        entry_value = sym["value"]
            elif kind == "data":
                datas.append(piece)
            else:
                bsses.append(piece)
    if not texts:
        raise ObjError("no .text$mn sections")
    if entry_piece is None:
        raise ObjError("stub_entry symbol missing")

    # Data first, then code, entry last: the slot area stays past the blob.
    ordered = datas + bsses + [p for p in texts if p is not entry_piece]
    ordered.append(entry_piece)

    place = {}
    out = bytearray()
    for p in ordered:
        while len(out) % p["align"]:
            out.append(0)
        place[(p["obj"], p["sec"])] = len(out)
        s = tables[p["obj"]][0][p["sec"]]
        out += b"\0" * s["size"] if p["kind"] == "bss" else s["raw"]

    entry_off = place[(entry_piece["obj"], entry_piece["sec"])] + entry_value
    for slot in SLOT_OFFSETS:
        if entry_off + slot < len(out):
            raise ObjError("stub_entry body reaches the entry/table slots "
                           "(0x%X bytes past entry, slot +0x%X)" %
                           (len(out) - entry_off, slot))

    # Global symbol table: cross-object references (e.g. anti_debug ->
    # as_find_export defined in stub.obj) are resolved by name.
    defined = {}
    for oi, (secs, syms, mach) in enumerate(tables):
        for sym in syms.values():
            if sym["section"] > 0 and (oi, sym["section"] - 1) in place:
                defined.setdefault(sym["name"],
                                   (oi, sym["section"] - 1, sym["value"]))

    abs_fixups = []
    for p in ordered:
        secs, syms, mach = tables[p["obj"]]
        s = secs[p["sec"]]
        for r in range(s["nreloc"]):
            o = s["reloc_off"] + 10 * r
            va, si, typ = struct.unpack_from("<IIH", blobs[p["obj"]], o)
            is_abs = typ in arch.get("abs32", ())
            if typ not in arch["rel32"] and not is_abs:
                raise ObjError("unsupported %s relocation type 0x%X in %s" %
                               (arch["name"], typ, objects[p["obj"]]))
            sym = syms[si]
            if sym["section"] <= 0:
                if sym["name"] not in defined:
                    raise ObjError("relocation to extern symbol %r in %s" %
                                   (sym["name"], objects[p["obj"]]))
                oi2, si2, val2 = defined[sym["name"]]
                target = place[(oi2, si2)] + val2
            else:
                key = (p["obj"], sym["section"] - 1)
                if key not in place:
                    secname = secs[sym["section"] - 1]["name"]
                    raise ObjError("relocation to non-carried section %r "
                                   "(symbol %r) - the blob must stay "
                                   "self-contained" %
                                   (secname.decode("latin-1"), sym["name"]))
                target = place[key] + sym["value"]
            site = place[(p["obj"], p["sec"])] + va
            addend = struct.unpack_from("<i", out, site)[0]
            if is_abs:
                # Absolute reference: write the blob-relative target now and
                # let the stub add its section base at runtime.
                value = target + addend
                struct.pack_into("<I", out, site, value)
                abs_fixups.append((site, value))
                continue
            value = target + addend - (site + 4 + (typ - arch["base"]))
            struct.pack_into("<i", out, site, value)

    if abs_fixups:
        # Table at the blob start (the stub finds .stub0's base, reads it and
        # patches each site once); flag word at +8 is the first-stage-done
        # marker the stub uses instead of an absolute static.
        shift = ABS_HEADER + 8 * len(abs_fixups)
        table = bytearray(struct.pack("<III", ABS_MAGIC, len(abs_fixups), 0))
        for site, target in abs_fixups:
            table += struct.pack("<II", site + shift, target + shift)
        out = table + out
        entry_off += shift
    return bytes(out), entry_off


def main():
    argv = sys.argv[1:]
    # Legacy single-object form: build_stub.py stub.obj [stub.bin] [meta].
    if argv and argv[0].endswith(".obj"):
        objects = [argv[0]]
        binp = argv[1] if len(argv) > 1 else "stub.bin"
        meta = argv[2] if len(argv) > 2 else "stub_meta.txt"
    else:
        if len(argv) < 3:
            print(__doc__, file=sys.stderr)
            return 1
        binp, meta, objects = argv[0], argv[1], argv[2:]
    try:
        blob, entry_off = build(objects)
    except (ObjError, OSError, IndexError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    with open(binp, "wb") as f:
        f.write(blob)
    with open(meta, "w") as f:
        f.write("0x%X\n" % entry_off)
    print("%s -> %s: %d bytes, stub_entry at 0x%X" %
          (", ".join(objects), binp, len(blob), entry_off))
    return 0


if __name__ == "__main__":
    sys.exit(main())
