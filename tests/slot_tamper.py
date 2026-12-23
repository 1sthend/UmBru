#!/usr/bin/env python3
"""Craft slot-block patches and check that the stub fails closed.

Runs against the max-profile hello built by tests\\stub_selftest.py (or an
exe given on the command line).  Each variant flips one bit in the encoded
slot block without recomputing its HMAC, so the stub must refuse to run and
exit with 0xC0000001 instead of handing control to the OEP.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.join(ROOT, "tools") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "tools"))

import inflate_sections as pe_tools  # noqa: E402
import slot_codec  # noqa: E402

FAIL_CLOSED = 0xC0000001
SLOTS = [("oep", 0x3F8), ("nxic", 0x404), ("config", 0x40C),
         ("guard", 0x41C), ("mac", 0x440)]


def main():
    default = os.path.join(ROOT, "build", "selftest",
                           "hello_max.protected.exe")
    src = sys.argv[1] if len(sys.argv) > 1 else default
    if not os.path.exists(src):
        raise SystemExit("%s missing - run python tests\\stub_selftest.py" % src)
    data = bytearray(open(src, "rb").read())
    pe = pe_tools.parse(data)
    off = pe_tools.rva_to_off(pe, pe["entry"], 4)
    words = slot_codec.decode(data, off)
    print("slot block decodes at file offset 0x%X (%d data words)"
          % (off, len(words)))
    ok = True
    for name, slot in SLOTS:
        patched = bytearray(data)
        patched[off + slot] ^= 0x01
        try:
            slot_codec.decode(patched, off)
        except ValueError:
            pass
        else:
            print("FAIL %s: patched block still decodes" % name)
            ok = False
            continue
        out = src + ".slot-%s.exe" % name
        with open(out, "wb") as handle:
            handle.write(patched)
        code = subprocess.run([out], capture_output=True).returncode & 0xFFFFFFFF
        good = code == FAIL_CLOSED
        print("%s %-6s patch -> exit 0x%08X"
              % ("PASS" if good else "FAIL", name, code))
        ok = ok and good
        os.remove(out)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
