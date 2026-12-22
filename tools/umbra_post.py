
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

STUB_SECTION = b".stub0"
SLOT_NXIC = 0x404
SLOT_CONFIG = 0x40C
SLOT_GUARD = 0x41C
SLOT_GUARD_SIZE = 0x420
ENTRY_BODY = 0x3F4
SCN_RX = 0x60000020
SCN_RW = 0x40000040
MARKER = b".nx"
RESERVED = (b".nxit", b".nxres", b".nxiat")


def find_section(pe, name):
    for section in pe["sections"]:
        if section["name"].rstrip(b"\0") == name:
            return section
    return None


def stub_entry_offset(pe, stub_entry):
    stub = find_section(pe, STUB_SECTION)
    if stub is None:
        raise SystemExit("no %s section" % STUB_SECTION.decode())
    return stub["rp"] + stub_entry


def set_slot(data, stub_entry, slot, value):
    slot_codec.set_slot(data, stub_entry, slot, value)


def decoys(pe):
    result = []
    for section in pe["sections"]:
        name = section["name"].rstrip(b"\0")
        if not name.startswith(MARKER) or name in RESERVED:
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


def apply_lzma(data):
    pe = pe_tools.parse(data)
    changed = 0
    for section in decoys(pe):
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


def apply_guard(data, stub_entry):
    pe = pe_tools.parse(data)
    target = next((section for section in decoys(pe)
                   if section["vs"] >= 0x1000), None)
    if target is None:
        raise SystemExit("--guard: no decoy section large enough")
    entry = stub_entry_offset(pe, stub_entry)
    set_slot(data, entry, SLOT_GUARD, target["va"])
    set_slot(data, entry, SLOT_GUARD_SIZE, target["vs"])
    return target


def entry_body_bytes(data, pe, stub, stub_entry):
    """Bytes of [stub_entry, stub_entry+ENTRY_BODY) as seen at runtime.

    patch_abs_relocs() in the stub rewrites x86 absolute fixups before the
    integrity check runs, so the expected hash must be taken over the patched
    image, not the on-disk bytes.
    """
    raw = stub["rp"] + stub_entry
    body = bytearray(data[raw:raw + ENTRY_BODY])
    if struct.unpack_from("<I", data, stub["rp"])[0] != 0x3152584E:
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


def apply_integrity(data, stub_entry, seed):
    pe = pe_tools.parse(data)
    stub = find_section(pe, STUB_SECTION)
    if stub is None:
        raise SystemExit("no %s section" % STUB_SECTION.decode())
    if stub_entry + ENTRY_BODY > stub["vs"]:
        raise SystemExit("stub entry body is outside %s" %
                         STUB_SECTION.decode())
    base_rva = stub["va"] + stub_entry
    raw = stub["rp"] + stub_entry
    regions = [
        (base_rva, ENTRY_BODY,
         integrity_tool.hash_region(entry_body_bytes(data, pe, stub, stub_entry),
                                    seed)),
        (base_rva + SLOT_CONFIG, 4,
         integrity_tool.hash_region(bytes(data[raw + SLOT_CONFIG:
                                               raw + SLOT_CONFIG + 4]), seed)),
        (base_rva + SLOT_GUARD, 8,
         integrity_tool.hash_region(bytes(data[raw + SLOT_GUARD:
                                               raw + SLOT_GUARD + 8]), seed)),
    ]
    table = integrity_tool.build_table(seed, regions)
    rng = random.Random(seed ^ 0x4E584943)
    name = (".k" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                          for _ in range(5)))[:8].encode()
    table_rva = add_section(data, name, table, SCN_RW)
    pe = pe_tools.parse(data)
    set_slot(data, stub_entry_offset(pe, stub_entry), SLOT_NXIC, table_rva)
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


def apply_fake_sections(data, arch, count):
    added = []
    for index in range(count):
        name = (".fake%d" % index).encode()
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
    ap.add_argument("--fake-sections", type=int, default=0)
    args = ap.parse_args(argv)
    seed = int(args.seed, 0) if isinstance(args.seed, str) else args.seed

    with open(args.input, "rb") as handle:
        data = bytearray(handle.read())
    pe = pe_tools.parse(data)
    arch = "x64" if pe["pe32p"] else "x86"

    if args.lzma:
        changed = apply_lzma(data)
        print("lzma: %d decoy sections re-encoded" % changed)
    if args.guard:
        target = apply_guard(data, args.stub_entry)
        print("guard: %s RVA 0x%X size 0x%X" %
              (target["name"].rstrip(b"\0").decode(), target["va"],
               target["vs"]))
    if args.integrity:
        table_rva = apply_integrity(data, args.stub_entry, seed)
        print("integrity: NXIC RVA 0x%X over stub entry body" % table_rva)
    if args.fake_sections:
        added = apply_fake_sections(data, arch, args.fake_sections)
        print("fake: %d sections at RVA %s" %
              (len(added), ", ".join("0x%X" % rva for rva in added)))

    with open(args.output, "wb") as handle:
        handle.write(data)
    print("post: %s (%d bytes)" % (args.output, len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
