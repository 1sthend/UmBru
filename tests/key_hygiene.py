#!/usr/bin/env python3
"""Check that table keys are not stored in plaintext in a protected image.

Runs against the max-profile hello built by tests\\stub_selftest.py (or an
exe given on the command line) with the selftest seed.  Verifies that the
NXIT/NXRS header key fields differ from the seed and unwrap to it under the
stub-derived master key, that the NXIT record keys are derived rather than
stored, and that the NXIC (v3, self-hashing) header verifies.
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.join(ROOT, "tools") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "tools"))

import import_protect  # noqa: E402
import inflate_sections as pe_tools  # noqa: E402
import integrity_tool  # noqa: E402
import slot_codec  # noqa: E402
import umbra_crypto  # noqa: E402

SLOT_TABLE = 0x3FC
SLOT_RES = 0x400
SLOT_NXIC = 0x404


def main():
    default = os.path.join(ROOT, "build", "selftest",
                           "hello_max.protected.exe")
    src = sys.argv[1] if len(sys.argv) > 1 else default
    seed = sys.argv[2] if len(sys.argv) > 2 else "1234ABCD"
    if not os.path.exists(src):
        raise SystemExit("%s missing - run python tests\\stub_selftest.py" % src)
    data = bytearray(open(src, "rb").read())
    pe = pe_tools.parse(data)
    entry = pe_tools.rva_to_off(pe, pe["entry"], 4)
    words = slot_codec.decode(data, entry)
    master = umbra_crypto.master_key(slot_codec.slot_key(data, entry))
    key = umbra_crypto.parse_key(seed)
    ok = True

    def check(label, cond):
        nonlocal ok
        print("%s %s" % ("PASS" if cond else "FAIL", label))
        ok = ok and bool(cond)

    checks = (("NXIT", words[(SLOT_TABLE - 0x3F8) // 4], b"NXIT-KEY"),
              ("NXRS", words[(SLOT_RES - 0x3F8) // 4], b"NXRS-KEY"))
    for name, rva, label in checks:
        if not rva:
            print("SKIP %s table absent" % name)
            continue
        off = pe_tools.rva_to_off(pe, rva, 44)
        stored = bytes(data[off + 12:off + 44])
        check("%s header key is not the seed" % name, stored != key)
        check("%s header key unwraps to the seed" % name,
              umbra_crypto.wrap_key(stored, master, label) == key)

    nxic_rva = words[(SLOT_NXIC - 0x3F8) // 4]
    if nxic_rva:
        off = pe_tools.rva_to_off(pe, nxic_rva, integrity_tool.NXIC_HEADER_SIZE)
        header = bytes(data[off:off + integrity_tool.NXIC_HEADER_SIZE])
        magic, version, reserved, count = struct.unpack_from("<4sHHI", header)
        stored_key = header[12:44]
        tag = header[44:76]
        # NXIC v3 stores its key in the header but authenticates the whole
        # header with a self-hash, so an edited key/count/version is rejected.
        check("NXIC header is the current version",
              version == integrity_tool.NXIC_VERSION and reserved == 0)
        check("NXIC header magic matches its key",
              magic == integrity_tool.nxic_magic(stored_key))
        check("NXIC header self-hash verifies",
              tag == integrity_tool.header_tag(stored_key, magic, version,
                                              reserved, count))

    nxit_rva = words[(SLOT_TABLE - 0x3F8) // 4]
    if nxit_rva:
        off = pe_tools.rva_to_off(pe, nxit_rva, 44)
        st = import_protect.parse_side_table(data, off, key)
        check("NXIT magic matches the unwrapped key",
              st["magic"] == import_protect.nxit_magic(key))
        stored_keys = [struct.unpack_from("<I", data,
                                          off + 44 + 12 * i + 8)[0]
                       for i in range(st["count"])]
        derived = [import_protect.record_key(key, i)
                   for i in range(st["count"])]
        check("NXIT records do not store their derived keys",
              all(stored != rkey
                  for stored, rkey in zip(stored_keys, derived)))
        check("NXIT records recover mapped IAT slots",
              all(rva and pe_tools.rva_to_off(
                      pe, rva, 8 if pe["pe32p"] else 4) is not None
                  for _, _, rva, _ in st["records"]))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
