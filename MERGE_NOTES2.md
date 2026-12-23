# Scan-fix merge notes (w1, w2)

Base: `main` at e9d3f1e ("merge hardening patches P1 P2 P3 P5").

`git apply -3` could not resolve either patch on its own: their preimage
blobs are older than the hardened tree and the postimage blobs are absent
from the clone, so every hunk fell back to direct application and failed.
The two patches were merged by hand, keeping the newer hardened logic and
re-porting each fix onto it.

## Applied

| Patch | Result |
|---|---|
| w1 (GFIDS sign, WOW64 `__stdcall` VEH, config bit 0, pointer truncation) | Applied, re-ported. |
| w2 (TLS walk bounds, AddressOfIndex validation, PEB image base, DLL pool sizing, dropper temp race, PE parse errors) | Applied except the dropper hunk (see below). |

## Conflict resolutions

- **`load_dll_from_pool` (stub.cpp)**: w2 assumes the old seed/xorshift pool;
  the hardened stub decrypts the pool with ChaCha20 under `h->key`. Kept the
  keyed design and added w2's `pool_size` bound (the caller now derives the
  pool's real end from the section table instead of a fixed 4KB guess).
- **`resolve_imports` (stub.cpp)**: kept the keyed NXIT header/records and
  added w2's `sizeof(NXIT_HEADER)` range check, section-based `pool_end`
  overflow guard and `pool_size` argument.
- **`patch_abs_relocs` (stub.cpp)**: kept the hardened per-page RX loop; w1's
  full-width pointer write was re-ported on top. Pointer writes are now
  byte-wise so a pointer straddling a page boundary is still written
  completely, pages are held RWX only while being written, and the final
  header write is protected too.
- **`get_image_base` / `self_image_base` (stub.cpp, integrity.cpp)**: kept
  the PEB->ImageBaseAddress lookup from w2 in place of both page-walk
  variants (x86: `fs:[0x30]` + 0x08, x64: `gs:[0x60]` + 0x10).
- **VEH typedefs (stub.cpp)**: kept w1's `__stdcall` function pointers and
  the WOW64 CONTEXT comment.
- **`inflate_sections.parse` (tools)**: kept w2's `PeError`/`need()`
  validation, TLS directory/`AddressOfIndex`/callback-walk bounds and
  `rva_to_off`-checked callback reads on top of the current parser.
- **Dropper (src/dropper.cpp)**: w2's temp-file race hunk was dropped. The
  hardened dropper no longer writes a payload to `%TEMP%` at all - it
  decrypts the payload into a `CreateFileMapping` view and runs it in a
  suspended process - so the race it fixes no longer exists.

## Additional fix required for x86

With the patches merged, x86 targets still faulted before the stub could
run: absolute (DIR32) fixups were only patched in `extended_layer()`, after
`find_slots_in_section()`/`slots_decode()`/`slot_key()` had already used
relocated addresses, and `patch_abs_relocs()` itself used an unrelocated
`&patch_abs_relocs` and wrote its final header word without protection.
`patch_abs_relocs()` is now invoked from `find_slots_in_section()` (used by
both the normal and TLS entry) as soon as the stub section is located, and
it no longer depends on its own relocations.

## Verification

- `python build.py --clean`: OK (x64 + x86 stubs, umbra.exe, dropper.exe).
- `python tests/stub_selftest.py`: all scenarios PASS (hello light/medium/max
  exit 0 with output, bare64 exit 16, .NET CLR light, gate_test, clr_test).
- Protected hello exit 0, bare64 exit 16, hostname.exe exit 0, where.exe
  exit 0, and `x86 --guard hello32` exit 0.
