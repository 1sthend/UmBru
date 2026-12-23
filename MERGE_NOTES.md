# Hardening merge notes (P1, P2, P3, P5)

Base: public `main` at 1c15af6 ("remove private API from public repository"),
which is two hardening commits ahead of the patches' common baseline ea23c5e.

Patches applied with `git apply -3`, in the order P3, P1, P2, P5 (P3 has the
newest crypto design and its baseline ea23c5e is the newest patch baseline).

## Applied

| Patch | Result |
|---|---|
| p3.patch (ChaCha20 / HMAC-SHA256 crypto) | Applied. `api/protect_api.py` excluded (not part of the public repo). |
| p1.patch (fingerprint constants) | Applied. |
| p2.patch (NXIC range + RX hardening) | Applied, with NXIC dynamic-record path dropped (see below). |
| p5.patch (VM heuristics, CLR thread exclusion, profiling, bench) | Applied cleanly. |
| p5-ci.patch | Skipped: CI references `tests.test_api`, which is not in the public repo. |

## Conflict resolutions

Patches were written against ea23c5e while the public repo already carries an
earlier hardening pass (853878d). Where both sides rewrote the same scheme,
the newer, authenticated design from P3 was kept and P1/P2 features were
re-ported onto it.

- **NXIC/ NXIT / NXRS magic and hashing (stub.cpp, integrity.cpp,
  integrity_tool.py, import_protect.py, resource_protect.py, umbra_post.py)**:
  kept P3's HMAC-SHA256 keyed magic and 32-byte tags (header 44 / record 40)
  over the older xorshift/mix32 32-bit scheme.
- **Slot block (stub.cpp, slot_codec.py)**: kept P3's SHA-256 key +
  ChaCha20 keystream over the FNV/xorshift32 keystream.
- **Decoy sections (stub.cpp)**: kept P3's ChaCha20 decoy decryption and
  decoy key derivation.
- **Dropper (src/dropper.cpp)**: kept the public in-memory
  `CreateFileMapping`/`MapViewOfFile` payload path over the older temp-file
  variant (the P1 side would not compile against the shared code).
- **P1 fingerprint plumbing**: kept `fp.h`, `fingerprint.py`, fp-based
  decoy/section naming in inflate_sections.py and umbra_post.py; removed its
  obsolete `tag=` / `seed_key=` arguments where P3 replaced those APIs.
- **P2 NXIC dynamic records**: the merged NXIC record is P3's authenticated
  `{rva, size, tag[32]}` with no `expected_hash`/`seed` fields, so P2's
  arm-time xxhash snapshot path could not compile. It was dropped; P2's NXIC
  range checks and the guard/RX changes were kept.
- **P2 duplicate `first_stage` call (stub.cpp)**: removed the 7-argument
  call left by P2; kept P3's 9-argument call inside the `VirtualProtect`
  block.
- **seed_key derivation (stub.cpp)**: P3's `slot_key()` returns a 32-byte
  key, while P1's plumbing expects a u32; derived it from the first four key
  bytes at both call sites.
- **Build (build.py)**: added `lzma_decode.cpp` and
  `third-party/lzma/LzmaDecode.cc` to the stub sources/objects - the merged
  stub references `lzma_decode_table`, and neither file was listed.

## Verification

- `python build.py --clean`: OK (x64 + x86 stubs, umbra.exe, dropper.exe).
- `python tests/stub_selftest.py`: all scenarios PASS - hello light/medium/max
  exit 0 with expected output, bare64 exit 16, .NET CLR light PASS,
  gate_test PASS, clr_test PASS.
- Tools selftests: lzma 7/7, integrity 8/8, import 9/9, resource 1/1.
