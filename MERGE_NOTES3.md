# Polish merge notes (w1-w6)

Base: public `main` at 62b98fa ("merge scan fixes w1 w2").

The six patches were merged by hand in the requested order
**w4, w5, w2, w3, w1, w6** (sign, x86 region, enforcement, perf,
CLI/checkpoint/private-IAT, refactor). Most hunks applied directly; the
overlaps below needed a decision. Where two patches carry the same hunk the
newest version was kept once.

## Applied

| Patch | Result |
|---|---|
| w4 (GFIDS `stub-` sign) | Already fixed in main, see below. |
| w5 (x86 region_check PEB/LDR offsets) | Applied cleanly. |
| w2 (enforce by default, hard floor, decision docs/tests) | Applied; one pipeline hunk re-ported. |
| w3 (anti-hook family split, profile build) | Applied cleanly. |
| w1 (`--stub-config`, checkpoint re-checks, private IAT stub, NXIC v2) | Applied; stub.cpp and pipeline.py hunks re-ported. |
| w6 (stub helper refactor, `docs/STUB_DESIGN.md`) | Applied; three stub.cpp hunks re-ported. |

## Conflict resolutions

- **w4 encoding and preimage (tools/inflate_sections.py)**: w4.patch is
  UTF-16 LE, so it was converted to UTF-8 first. Its only code hunk then
  failed: main already keeps the separator's sign with
  `offset = int(s[4:], 0) if s[4] in "+-" else int(s[5:], 0)`, a newer form
  of the same fix. Kept main's version; nothing to change.
- **w2 `--log-only` (tools/pipeline.py)**: main already enforced by default
  (`config = 1 | (2 if args.korean_gate else 0)`), so w2's hunk failed.
  Kept the default and added w2's opt-out (`--log-only` clears bit 0).
- **w1 startup anti-hook (stub.cpp)**: w1 replaces `anti_hook_scan()` with
  `ah_check_iat()`, but that was written before w3 renamed the masks -
  in the merged tree `ah_check_iat` is the *deep* IAT + full EAT pass.
  Kept w3's `anti_hook_scan_mask(&s, AH_MASK_FAST)`: it reaches w1's goal
  (no ntdll/SSN scan at startup) without undoing w3's measured win.
- **w1 checkpoint re-checks (stub.cpp)**: kept w3's rotating deep anti-hook
  masks and added w1's anti-VM probe by hand (`sig[4]`). w1's explicit
  `ah_check_ntdll()` signal was dropped: the rotation's `AH_MASK_FRESH`
  already does the full fresh-ntdll compare (a superset of the SSN check)
  every third tick. w2's `hard_floor = TERMINATE` is kept.
- **w1 profile plumbing (stub.cpp)**: the `prof_out`/`prof_emit` hunks were
  already present from w3; kept once.
- **w1 `--stub-config` (tools/pipeline.py)**: merged with w2's default:
  explicit `--stub-config` is the base, otherwise bit 0 is set; the Korea
  gate ORs bit 1; `--log-only` clears bit 0. `stub_config` was added to the
  JSON summary beside w2's `log_only`.
- **w6 TLS/entry helpers (stub.cpp)**: rejected because w1/w3 made the
  surrounding code newer. Re-ported by hand as `stub_image()`,
  `locate_stub()`, `stub_config()` and `first_stage_flag()`; `locate_stub`
  keeps the newer `vp`-aware `find_slots_in_section()` call and the
  `idx_rva` bounds check is preserved.

## Additional fix required

`/DUMBRA_PROFILE` did not compile after the merge: w1 had added a profile
parameter to `run_extended_layer()`, while w3 had moved the sink into
`EXT_CTX.prof_out`. Removed the redundant parameter; the function uses
`e->prof_out`.

## Verification

- `python build.py --clean`: OK (x64 + x86 stubs, umbra.exe, dropper.exe).
- `python tests/stub_selftest.py`: all scenarios PASS (hello light/medium/max
  exit 0 with output, bare64 exit 16, .NET light, gate_test, clr_test,
  decision_test).
- Protected `hostname.exe` exit 0, protected `where.exe` exit 0.
- x86 `--guard hello32` exit 0 (output `hello`).
- Protected `procdump64.exe` exits -1, same as the original.
- Startup profile (`python bench\profile_startup.py`, merged build):
  baseline 9.36 ms -> protected **83.67 ms**; extended layer
  **202258465 cycles** (88106.3 us). Per-module table in
  `docs/bench/STARTUP.md` (anti_debug 69.9%, anti_vm 21.8%,
  region_check 4.2%, anti_hook 1.3%).
