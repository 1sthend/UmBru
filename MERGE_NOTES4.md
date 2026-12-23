# Final merge notes (i1-i9)

Base: UmBru `main` at ac09023 ("merge polish patches w1-w6").

The nine final patches were merged with `git apply -3` in the requested
order **i2, i1, i3, i6, i4, i5, i7, i8, i9**. Eight of them are UmBru
patches; i9 is a VMProtect unit-test patch (see below).

## Applied

| Patch | Feature | Result |
|---|---|---|
| i2 | NXIC integrity v3 (76-byte header, header self-hash, `required` bit) | Applied cleanly; docs conflict. |
| i1 | Slot-block MAC (26 words), master key for NXIT/NXRS, fail-closed decode | Applied; conflicts with i2 in `integrity.*` and docs. |
| i3 | OEP stored as an encoded delta with its own HMAC tag; guard span and guard debug signals | Applied; slot-table conflicts. |
| i6 | Guard regions 0/1/2, guard mask, `guard_verify`, W^X page locking | Applied; slot/config conflicts with i2/i3. |
| i4 | Startup hard floor, `extended_layer()` returns a refusal, x86 checkpoint, probe builds | Applied; checkpoint conflicts with i5/i3. |
| i5 | Startup cost: deferred anti-debug scans, NXIT pool cache, batched IAT protection, gated `region_check` | Applied; `resolve_imports` conflict with i1. |
| i7 | False-positive policy: EDR trust, decision-engine tweaks, `--enterprise`, EDR tests | Applied cleanly. |
| i8 | Restructure: `stub/freestanding.h`, `tools/pe_common.py`, option schema/generator | Applied last among UmBru patches; conflicts in options/pipeline. |
| i9 | SEH_x32 hermetic test (`unit-tests/pefile_tests.cc`) | Not an UmBru file; applied to the VMProtect workspace instead. |

### i9

`i9.patch` only touches `unit-tests/pefile_tests.cc`, which does not exist in
UmBru (preimage `f6d14f0` matches the VMProtect tree in the session
workspace). It was applied there with `git apply`; the result is
`f767217`, matching the patch's postimage. It is intentionally not part of
the UmBru commit.

## Conflict resolutions

- **Slot `0x428` (i3 vs i6)**: i3's `STUB_OEP_MAC_SLOT` was relocated from
  `0x428` to `0x43C`; i6 keeps guard region 1 at `0x428/0x42C`, region 2 at
  `0x430/0x434` and the mask at `0x438`. `0x43C` was the only free data word.
  Updated in `stub/stub.cpp`, `tools/slot_codec.py`, `tools/umbra_post.py`
  and the docs.
- **Config bit 2 (i2 vs i6)**: bit 2 stays "NXIC is part of this build"
  (i2, `STUB_CONFIG_INTEGRITY`); the guard requirement moved to bit 3
  (`STUB_CONFIG_GUARD`). The enum is documented in `docs/STUB_DESIGN.md`,
  `docs/cli.md` and the option help.
- **Checkpoint / anti-debug (i4 vs i5)**: kept i5's deferral (startup only
  runs the in-process checks, the window/process/thread/handle scans run in
  the checkpoint thread on both architectures) and i4's x86 checkpoint
  enablement, startup hard floor and `extended_layer()` refusal. The signal
  array stays `sig[5]` (i3's guard-debug signal) and i4's probe is kept.
- **NXIC design (i1 vs i2)**: i2's v3 design wins (header self-hash,
  `required` flag). i1's NXIC key wrapping and record-0 self-hash are
  dropped; i1's master key is kept for the NXIT/NXRS header-key wrapping.
  `tools/umbra_post.py` follows i2 (`build_table(key, regions)`), and
  `tests/key_hygiene.py` checks the v3 header instead of the wrapped-key
  layout.
- **`resolve_imports` (i1 vs i5)**: kept i5's `POOL_CACHE` and batched
  `IAT_PAGE` protection, and re-ported i1's per-record derived key
  (`key_derive32_idx`) and master-unwrapped table key into that loop.
- **`find_slots_in_section` (i1 vs i3)**: one candidate decode returns both
  the MAC verdict (i1) and the OEP state (i3); a plausible block with a bad
  MAC is still surfaced so the caller fails closed.
- **`transfer_to_oep` (i3 vs i6)**: i3's handoff function owns the guard
  arming; i6's required-mask checks and `0xE0000003`/`0xE0000004` exits were
  folded into it.
- **i8 restructure**: merged the generated option schema with i7's
  `--enterprise` (new `EXTRA_LOG_ONLY`) and updated the guard/stub-config
  help. `python tools/gen_options.py` regenerated `src/option_schema.h`,
  `src/option_defaults.h`, `docs/cli.md` and the four README tables.
- **Probe test**: `DE_TEST_FORCE_HARD` now also forces the anti-VM family,
  because i7 caps a lone hard family at `DEGRADE` (the false-positive
  policy). The startup-refusal probe therefore still expects `0xC0000002`.

## Final slot map (stub_entry-relative, block `0x3F8..0x460`)

| Offset | Word | Use |
|---|---|---|
| `0x3F4` | magic | `FP_STUB_MAGIC ^ FP_STUB_MAGIC_KEY` (outside the block) |
| `0x3F8` | `STUB_ENTRY_OFFSET` | encoded OEP delta `(oep - stub_entry) ^ oep_mask` |
| `0x3FC` | `STUB_TABLE_SLOT` | NXIT RVA |
| `0x400` | `STUB_RES_SLOT` | NXRS RVA |
| `0x404` | `STUB_NXIC_SLOT` | NXIC RVA |
| `0x408` | `STUB_DECISION_SLOT` | decision record |
| `0x40C` | `STUB_CONFIG_SLOT` | config bits |
| `0x410` | `STUB_TLS_INDEX_SLOT` | TLS index RVA |
| `0x414` | `STUB_TLS_ORIG_SLOT` | original TLS callback RVA |
| `0x418` | `STUB_REGION_SLOT` | region record |
| `0x41C`/`0x420` | `STUB_GUARD_SLOT`/`_SIZE` | guard region 0 (decoy span) |
| `0x424` | `STUB_MARKER_SLOT` | decoy marker word |
| `0x428`/`0x42C` | `STUB_GUARD2_SLOT`/`_SIZE` | guard region 1 (OEP page) |
| `0x430`/`0x434` | `STUB_GUARD3_SLOT`/`_SIZE` | guard region 2 (IAT pages) |
| `0x438` | `STUB_GUARD_MASK_SLOT` | armed guard regions |
| `0x43C` | `STUB_OEP_MAC_SLOT` | 32-bit HMAC over the encoded OEP word |
| `0x440..0x45F` | slot MAC | HMAC-SHA256 over the 18 data words |

`STUB_CONFIG_SLOT` bits: 0 = enforce (0 = log-only), 1 = Korea region
refusal, 2 = NXIC required, 3 = guard required.

## Verification

- `python build.py --clean`: OK (x64 + x86 stubs, `umbra.exe`, `dropper.exe`).
- `python tests\stub_selftest.py`: all scenarios PASS (hello light/medium/max,
  bare64 exit 16, .NET light, x86 integrity exit 7, forced-hard refusal
  `0xC0000002`, x86 checkpoint probe `0xC0DE0001`, gate/clr/decision/EDR,
  guard W^X).
- Protected `hostname.exe` and `where.exe`: exit 0.
- x86 `--guard` on a hello32 payload: exit 0 (the i4 fixture itself returns 7
  after its 4 s sleep, and the guard preserves that exit code).
- `python bench\profile_startup.py`: recorded in `docs/bench/STARTUP.md`
  (baseline 8.66 ms -> protected 27.76 ms, extended layer 62.5 M cycles).
- `python tests\slot_tamper.py`: every tampered slot word (OEP, NXIC, config,
  guard, MAC) exits `0xC0000001`.
- `python tests\key_hygiene.py`: pass.
- `python tests\oep_dump_test.py`: not conclusive here - the guarded
  debugger run hung and was killed; the guard path itself is covered by
  `guard_test_wx`, the max-profile run and the x86 guard run.
