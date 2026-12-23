
import argparse
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import import_protect
import inflate_sections as pe_tools
import integrity_tool
import lzma_sections
import slot_codec
import umbra_crypto
import fingerprint

SLOT_NXIC = 0x404
SLOT_CONFIG = 0x40C
STUB_CONFIG_INTEGRITY = 1 << 2
SLOT_GUARD = 0x41C
SLOT_GUARD_SIZE = 0x420
SLOT_MARKER = 0x424
SLOT_GUARD2 = 0x428
SLOT_GUARD2_SIZE = 0x42C
SLOT_GUARD3 = 0x430
SLOT_GUARD3_SIZE = 0x434
SLOT_GUARD_MASK = 0x438
SLOT_ENTRY = 0x3F8
SLOT_TABLE = 0x3FC
SLOT_CONFIG = 0x40C
SLOT_BLOCK_START = 0x3F8
SLOT_DATA_END = 0x440
SLOT_BLOCK_END = 0x460
ENTRY_BODY = 0x3F4
CONFIG_GUARD = 1 << 3
GUARD_MAX_REGION_PAGES = 8
NXIT_HEADER = 44
NXIT_RECORD = 16
NXIC_REC_DYNAMIC = 0x80000000
NXIC_MAX_DYNAMIC = 8
SCN_RX = 0x60000020
SCN_RW = 0x40000040
LEGACY_MARKER = b".nx"
LEGACY_RESERVED = (b".nxit", b".nxres", b".nxiat")


def find_section(pe, name):
    for section in pe["sections"]:
        if section["name"].rstrip(b"\0") == name:
            return section
    return None


def find_stub(pe, stub_entry):
    """The stub section is the one holding the entry point minus its offset."""
    rva = pe["entry"] - stub_entry
    if rva < 0:
        return None
    for section in pe["sections"]:
        if section["va"] <= rva < section["va"] + max(section["vs"],
                                                      section["rs"]):
            return section
    return None


def stub_entry_offset(pe, stub_entry):
    stub = find_stub(pe, stub_entry)
    if stub is None:
        raise SystemExit("no stub section at the entry point")
    return stub["rp"] + stub_entry


def set_slot(data, stub_entry, slot, value):
    slot_codec.set_slot(data, stub_entry, slot, value)


def marker_of(data, pe, stub_entry):
    entry = stub_entry_offset(pe, stub_entry)
    word = slot_codec.get_slot(data, entry, SLOT_MARKER)
    if word == 0:
        return LEGACY_MARKER
    return struct.pack("<I", word)[:3]


def decoys(pe, marker):
    result = []
    for section in pe["sections"]:
        name = section["name"].rstrip(b"\0")
        if not name.startswith(marker) or name in LEGACY_RESERVED:
            continue
        if section["rp"] == 0 or section["vs"] < 8:
            continue
        result.append(section)
    return result


def add_section(data, name, payload, chars):
    import_protect.expand_headers(import_protect.PE(data), 40)
    pe = pe_tools.parse(data)
    last = pe["sections"][-1]
    va = pe_tools.align(last["va"] + max(last["vs"], last["rs"]), pe["sa"])
    raw = pe_tools.align(len(data), pe["fa"])
    if raw > len(data):
        data.extend(b"\0" * (raw - len(data)))
    data.extend(payload)
    padded = pe_tools.align(len(payload), pe["fa"])
    data.extend(b"\0" * (padded - len(payload)))
    header = pe["sec"] + 40 * pe["nsec"]
    data[header:header + 40] = struct.pack(
        "<8sIIIIIIHHI", name, len(payload), va, padded, raw, 0, 0, 0, 0, chars)
    struct.pack_into("<H", data, pe["e"] + 6, pe["nsec"] + 1)
    struct.pack_into("<I", data, pe["opt"] + 56,
                     pe_tools.align(va + len(payload), pe["sa"]))
    return va


def apply_lzma(data, marker):
    pe = pe_tools.parse(data)
    changed = 0
    for section in decoys(pe, marker):
        size = section["vs"] - 4
        if size <= 0 or size > 0x1000:
            continue
        key = struct.unpack_from("<I", data, section["rp"])[0]
        payload = bytes(data[section["rp"] + 4:section["rp"] + section["vs"]])
        blob = struct.pack("<I", key) + lzma_sections.pack(payload)
        room = min(section["vs"], section["rs"])
        if len(blob) > room:
            continue
        data[section["rp"]:section["rp"] + len(blob)] = blob
        for index in range(section["rp"] + len(blob), section["rp"] + room):
            data[index] = 0
        changed += 1
    return changed


def nxit_iat_slots(data, pe, table_rva):
    """IAT RVAs recorded in the NXIT side table (header 44, records 16)."""
    off = pe_tools.rva_to_off(pe, table_rva, NXIT_HEADER)
    if off is None or off + NXIT_HEADER > len(data):
        return []
    count = struct.unpack_from("<I", data, off + 8)[0]
    if count == 0 or count > 0x10000:
        return []
    if off + NXIT_HEADER + NXIT_RECORD * count > len(data):
        return []
    return [struct.unpack_from("<I", data,
                               off + NXIT_HEADER + NXIT_RECORD * i + 8)[0]
            for i in range(count)]


def guard_span(slots, max_pages=GUARD_MAX_REGION_PAGES):
    """Page span covering the hottest IAT page cluster."""
    if not slots:
        return None
    pages = {}
    for rva in slots:
        page = rva & ~0xFFF
        pages[page] = pages.get(page, 0) + 1
    lo, hi = min(pages), max(pages) + 0x1000
    if (hi - lo) >> 12 > max_pages:
        hot = max(pages, key=lambda page: (pages[page], -page))
        lo, hi = hot, hot + 0x1000
    return lo, hi - lo


def apply_guard(data, stub_entry, marker):
    pe = pe_tools.parse(data)
    targets = [section for section in decoys(pe, marker)
               if section["vs"] >= 0x1000]
    entry = stub_entry_offset(pe, stub_entry)
    regions = []

    def overlaps(rva, size):
        return any(rva < r + s and r < rva + size for _, r, s in regions)

    def add(index, label, rva, size):
        if not rva or size <= 0 or rva >= pe["size_of_image"]:
            return False
        size = min(size, pe["size_of_image"] - rva)
        if overlaps(rva, size):
            return False
        regions.append((label, rva, size))
        return True

    armed = {}
    if targets:
        start = min(section["va"] for section in targets)
        end = max(section["va"] + section["vs"] for section in targets)
        if add(0, "decoy", start, end - start):
            armed[0] = regions[-1]
    stub = find_stub(pe, stub_entry)
    words = slot_words(data, stub, stub_entry) if stub else []
    if words:
        # OEP page: the entry itself is the plaintext the guard hides.
        # Slot 0x3F8 is the encoded OEP delta, not a plain RVA (i3).
        try:
            oep = slot_codec.get_entry(data, entry, pe["entry"]) or 0
        except ValueError:
            raise SystemExit("--guard: OEP slot tag mismatch")
        if oep and add(1, "oep", oep & ~0xFFF, 0x1000):
            armed[1] = regions[-1]
        # IAT pages: every import slot recorded in NXIT.
        table = slot_value(words, SLOT_TABLE)
        if table:
            span = guard_span(nxit_iat_slots(data, pe, table))
            if span and add(2, "iat", span[0], span[1]):
                armed[2] = regions[-1]
    slot_of = {0: (SLOT_GUARD, SLOT_GUARD_SIZE),
               1: (SLOT_GUARD2, SLOT_GUARD2_SIZE),
               2: (SLOT_GUARD3, SLOT_GUARD3_SIZE)}
    mask = 0
    for index, (_, rva, size) in armed.items():
        set_slot(data, entry, slot_of[index][0], rva)
        set_slot(data, entry, slot_of[index][1], size)
        mask |= 1 << index
    if not mask:
        raise SystemExit("--guard: no region to guard")
    set_slot(data, entry, SLOT_GUARD_MASK, mask)
    config = slot_value(words, SLOT_CONFIG) if words else 0
    set_slot(data, entry, SLOT_CONFIG, config | CONFIG_GUARD)
    return regions


def entry_body_bytes(data, pe, stub, stub_entry, fp):
    """Bytes of [stub_entry, stub_entry+ENTRY_BODY) as seen at runtime.

    patch_abs_relocs() in the stub rewrites x86 absolute fixups before the
    integrity check runs, so the expected hash must be taken over the patched
    image, not the on-disk bytes.
    """
    raw = stub["rp"] + stub_entry
    body = bytearray(data[raw:raw + ENTRY_BODY])
    if struct.unpack_from("<I", data, stub["rp"])[0] != fp["abs_magic"]:
        return bytes(body)
    count = struct.unpack_from("<I", data, stub["rp"] + 4)[0]
    if count > (stub["vs"] - 12) // 8:
        return bytes(body)
    base = (pe["image_base"] + stub["va"]) & 0xFFFFFFFF
    for i in range(count):
        site = struct.unpack_from("<I", data, stub["rp"] + 12 + 8 * i)[0]
        target = struct.unpack_from("<I", data, stub["rp"] + 16 + 8 * i)[0]
        if stub_entry <= site < stub_entry + ENTRY_BODY:
            struct.pack_into("<I", body, site - stub_entry,
                             (base + target) & 0xFFFFFFFF)
    return bytes(body)


def slot_words(data, stub, stub_entry):
    """Decoded slot block of the .stub0 section (see slot_codec.py)."""
    return slot_codec.decode(data, stub["rp"] + stub_entry)


def slot_value(words, slot):
    return words[(slot - SLOT_BLOCK_START) // 4]


def complement(size, excluded):
    """[0, size) minus the excluded intervals, merged and sorted."""
    spans = []
    pos = 0
    for lo, hi in sorted(excluded):
        lo, hi = max(lo, pos), min(hi, size)
        if hi <= lo:
            continue
        if lo > pos:
            spans.append((pos, lo))
        pos = hi
    if pos < size:
        spans.append((pos, size))
    return spans


def stub_regions(data, pe, stub, stub_entry, bss, key, abs_magic):
    """Static NXIC regions over .stub0.

    Everything is covered except:
      * .bss - runtime state (checkpoint pointers, guard pointer, ...);
      * the slot block - hashed separately (its NXIC slot is written after
        this table is built);
      * pages touched by the absolute-fixup pass - their values are
        rebased at load time and depend on ASLR.  On x86 page 0 also holds
        the first-stage flag word (+8), so it is excluded as a whole.
    """
    rp, va, vs = stub["rp"], stub["va"], stub["vs"]
    raw = bytes(data[rp:rp + vs])
    if len(raw) < vs:
        return []
    excluded = []
    if bss:
        off, size = bss
        if size and off + size <= vs:
            excluded.append((off, off + size))
    excluded.append((stub_entry + SLOT_BLOCK_START,
                     min(stub_entry + SLOT_BLOCK_END, vs)))
    if not pe["pe32p"]:
        excluded.append((0, min(0x1000, vs)))
    if vs >= 12 and struct.unpack_from("<I", raw, 0)[0] == abs_magic:
        count = struct.unpack_from("<I", raw, 4)[0]
        if count <= (vs - 12) // 8:
            for i in range(count):
                site = struct.unpack_from("<I", raw, 12 + 8 * i)[0]
                page = site & ~0xFFF
                excluded.append((page, min(page + 0x1000, vs)))
    return [(va + lo, hi - lo, integrity_tool.hash_region(raw[lo:hi], key))
            for lo, hi in complement(vs, excluded)]


def apply_integrity(data, stub_entry, key, fp, names, bss=None):
    pe = pe_tools.parse(data)
    stub = find_stub(pe, stub_entry)
    if stub is None:
        raise SystemExit("no stub section at the entry point")
    if stub_entry + ENTRY_BODY > stub["vs"]:
        raise SystemExit("stub entry body is outside the stub section")
    base_rva = stub["va"] + stub_entry
    raw = stub["rp"] + stub_entry
    # Mark the build as carrying NXIC before the slot block is hashed below:
    # the stub then treats a missing/invalid table as fatal (enforce) or as a
    # capped hard signal (log-only) instead of silently disabling integrity.
    cfg = slot_codec.get_slot(data, raw, SLOT_CONFIG)
    slot_codec.set_slot(data, raw, SLOT_CONFIG, cfg | STUB_CONFIG_INTEGRITY)
    words = slot_words(data, stub, stub_entry)
    regions = stub_regions(data, pe, stub, stub_entry, bss, key,
                           fp["abs_magic"])
    if not regions:
        # No stub layout metadata: keep the original entry-body scope.
        regions = [(base_rva, ENTRY_BODY,
                    integrity_tool.hash_region(
                        entry_body_bytes(data, pe, stub, stub_entry, fp), key))]
    # Slot block data words: everything except the NXIC slot itself (written
    # after the table is built) and the MAC tag (it covers the NXIC slot, so
    # hashing it here would be circular; the slot MAC protects it instead).
    for lo, hi in ((SLOT_BLOCK_START, SLOT_NXIC),
                   (SLOT_NXIC + 4, SLOT_DATA_END)):
        regions.append((base_rva + lo, hi - lo,
                        integrity_tool.hash_region(
                            bytes(data[raw + lo:raw + hi]), key)))
    guard_rva = slot_value(words, SLOT_GUARD)
    if guard_rva:
        off = pe_tools.rva_to_off(pe, guard_rva, 4)
        if off is not None:
            # the guard keys its page cipher from the first word and never
            # rewrites it, so it can be pinned down at build time
            regions.append((guard_rva, 4,
                            integrity_tool.hash_region(bytes(data[off:off + 4]),
                                                       key)))
    table = integrity_tool.build_table(key, regions)
    name = names.nxic
    table_rva = add_section(data, name, table, SCN_RW)
    pe = pe_tools.parse(data)
    set_slot(data, stub_entry_offset(pe, stub_entry), SLOT_NXIC, table_rva)
    print("integrity: %d regions over stub, guard key and slot block"
          % len(regions))
    return table_rva


def fake_payload(arch, index):
    names = [b"kernel32.dll", b"VirtualProtect", b"IsDebuggerPresent",
             b"GetProcAddress", b"cmd.exe /c whoami", b"ntdll.dll",
             b"NtQueryInformationProcess"]
    rotated = names[index % len(names):] + names[:index % len(names)]
    strings = b"\0".join(rotated) + b"\0"
    code = bytearray()
    if arch == "x64":
        code += b"\x48\xB8" + struct.pack("<Q", 0x1827364554637280)
        code += b"\x48\xBA" + struct.pack("<Q", 0x1020304050607080)
        code += b"\xFF\x15" + struct.pack("<i", 0)
        code += b"\x48\x8D\x0D" + struct.pack("<i", 0)
        code += b"\xFF\x15" + struct.pack("<i", 0)
    else:
        code += b"\xB8" + struct.pack("<I", 0x18273645)
        code += b"\xBA" + struct.pack("<I", 0x10203040)
        code += b"\xFF\x15" + struct.pack("<i", 0)
        code += b"\x8D\x0D" + struct.pack("<i", 0)
        code += b"\xFF\x15" + struct.pack("<i", 0)
    strings_off = len(code)
    offsets = [2 + 8 + 2, 2 + 8 + 2 + 2 + 4 + 2 + 3]
    for position in offsets:
        disp = strings_off - (position + 6)
        struct.pack_into("<i", code, position, disp)
    filler = bytes((index * 37 + step * 11) & 0xFF for step in range(64))
    return bytes(code) + strings + filler


def apply_fake_sections(data, arch, count, names):
    added = []
    for index in range(count):
        name = names.fake(index)
        added.append(add_section(data, name, fake_payload(arch, index), SCN_RX))
    return added


def main(argv):
    ap = argparse.ArgumentParser(prog="umbra_post.py",
                                 description="Umbra post-processing stage")
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--stub-entry", required=True,
                    type=lambda text: int(text, 0))
    ap.add_argument("--seed", default="0")
    ap.add_argument("--lzma", action="store_true")
    ap.add_argument("--integrity", action="store_true")
    ap.add_argument("--guard", action="store_true")
    ap.add_argument("--stub-bss", default=None, metavar="OFF:SIZE",
                    help=".bss span inside the stub blob (excluded from NXIC)")
    ap.add_argument("--fake-sections", type=int, default=0)
    ap.add_argument("--fp", default=None, help="fingerprint fp.json")
    args = ap.parse_args(argv)
    key = umbra_crypto.parse_key(args.seed)
    seed = int.from_bytes(key, "little")
    fp = fingerprint.load(args.fp)
    bss = None
    if args.stub_bss:
        off, _, size = args.stub_bss.partition(":")
        bss = (int(off, 0), int(size, 0))

    with open(args.input, "rb") as handle:
        data = bytearray(handle.read())
    pe = pe_tools.parse(data)
    arch = "x64" if pe["pe32p"] else "x86"
    marker = marker_of(data, pe, args.stub_entry)
    names = fingerprint.Names(seed, marker=marker)

    if args.lzma:
        changed = apply_lzma(data, marker)
        print("lzma: %d decoy sections re-encoded" % changed)
    if args.guard:
        regions = apply_guard(data, args.stub_entry, marker)
        print("guard: %d regions (%s)" % (
            len(regions),
            ", ".join("%s RVA 0x%X size 0x%X" % item for item in regions)))
    if args.integrity:
        table_rva = apply_integrity(data, args.stub_entry, key, fp, names, bss)
        print("integrity: NXIC RVA 0x%X" % table_rva)
    if args.fake_sections:
        added = apply_fake_sections(data, arch, args.fake_sections, names)
        print("fake: %d sections at RVA %s" %
              (len(added), ", ".join("0x%X" % rva for rva in added)))

    with open(args.output, "wb") as handle:
        handle.write(data)
    print("post: %s (%d bytes)" % (args.output, len(data)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except pe_tools.PeError as exc:
        print("error: %s" % exc, file=sys.stderr)
        sys.exit(1)
