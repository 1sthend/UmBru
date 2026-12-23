# Stub Design

Architecture of the freestanding first-stage stub in `stub\`. The stub is a
position-independent blob injected into a protected PE. It runs from the TLS
callback and from the image entry point, resolves its own imports by hash,
decrypts the protected import/resource/decoy data, runs the heuristic layer,
and then transfers control to the original entry point (OEP).

## 1. Scope

The stub has no CRT, no static initializers and no writable `.data` of its own
beyond what the blob carries. Everything it needs at run time is either:

* derived from the PE headers of the host image,
* read from the encrypted slot block next to `stub_entry`,
* resolved dynamically from `kernel32.dll`, or
* allocated with `VirtualAlloc`.

`stub\stub.cpp` is the orchestrator. The other translation units provide one
subsystem each and are linked into the same blob by `stub\build_stub.py`.

## 2. Module map

| Module | Role |
|---|---|
| `stub.cpp` | Image/stub discovery, slot decode, NXIT/NXRS/NXIC dispatch, extended layer, checkpoint thread, guard VEH and TLS state machine, `stub_tls_entry`, `stub_entry`. |
| `region_check.cpp` | Machine-region gate. Scores registry, locale, timezone and user-interaction evidence into a packed region record. |
| `anti_debug.cpp` | Debugger checks: PEB/heap flags, hardware breakpoints, debug objects, window/process/thread scanning, timing, with CLR/JIT thread exclusion. Returns an integer score. |
| `anti_vm.cpp` | VM/sandbox heuristics grouped by family (CPUID, firmware, registry, services, sandbox DLLs, MAC, disk/GPU, hardware size, uptime, interaction, screen). Produces `ANTI_VM_RESULT` and a score. |
| `anti_hook.cpp` | Inline/IAT hook scan of loaded modules, ntdll SSN and prologue checks, private-module detection. Fills `AH_SIGNALS`. |
| `integrity.cpp` | NXIC table validation and HMAC-SHA256 region-tag verification. |
| `pcs.cpp` | Check scheduler: RNG, exponential inter-arrival sampling, shuffling, decoy insertion, and a small decision helper used by the tests. |
| `decision_engine.cpp` | Signal aggregation, per-family caps, response bands, escalation/de-escalation hysteresis. |
| `lzma_decode.cpp`, `third-party/lzma` | LZMA decoder used for compressed decoy payloads. |
| `x86crt.cpp` | Freestanding x86 CRT shims: 64-bit integer shift/multiply/divide helpers and `_chkstk`. |
| `guard_lock.h` | Per-page lock and W^X policy for the guard subsystem. |
| `fp.h` | Fingerprint constants shared by the stub and the packer tools. |
| `umbra_crypto.h` | ChaCha20, SHA-256 and HMAC-SHA256 (header-only). |
| `anti_vm.h`, `anti_hook.h`, `anti_signals.h`, `pcs.h`, `decision_engine.h`, `integrity.h`, `region_check.h` | Subsystem interfaces. |

Packer-side counterparts live in `tools\`: `pipeline.py` (stage driver),
`inflate_sections.py` (stub/decoy/NXIT/NXRS injection, TLS rewrite),
`umbra_post.py` (LZMA re-encoding, guard arming, NXIC, fake sections),
`slot_codec.py` (slot block codec), `fingerprint.py` (per-build constants),
`api_manifest.py`, `region_check.py`, `private_iat.py`, `import_protect.py`,
`resource_protect.py`.

## 3. Blob layout and slot map

### 3.1 Blob assembly

`stub\build_stub.py` concatenates the carried COFF sections of every object:

1. `.rdata` / `.data` pieces,
2. `.bss` pieces (zero-filled in the blob),
3. `.text$mn` pieces in object order, with the piece that defines
   `stub_entry` forced last.

Only REL32 relocations are accepted (plus `IMAGE_REL_I386_DIR32` on x86,
which feeds the absolute-fixup table). If the objects contain absolute
fixups, a relocation table is prepended and the entry offset is shifted by
its size:

```
[ abs-fixup header: magic, count, 0 ][ count * {site, target} ][ padding to 16 ]
[ .rdata/.data/.bss ][ .text$mn ... ][ stub_entry ... ][ slot block ]
```

The table header uses `FP_ABS_MAGIC`; `patch_abs_relocs()` rewrites each site
in place and changes the header to `FP_ABS_MAGIC_DONE` so the pass is
idempotent.

`build_stub.py` refuses to produce a blob if the `stub_entry` body reaches
the slot area at `stub_entry+0x3F4`.

### 3.2 Slot block

The slot area is addressed relative to `stub_entry`:

| Offset | Name | Meaning |
|---|---|---|
| `0x3F4` | `STUB_MAGIC_SLOT` | `FP_STUB_MAGIC ^ FP_STUB_MAGIC_KEY`; used to locate the slot block. |
| `0x3F8` | `STUB_ENTRY_OFFSET` | Original entry RVA. `stub_entry` falls back to `AddressOfEntryPoint` when zero. |
| `0x3FC` | `STUB_TABLE_SLOT` | NXIT import table RVA. |
| `0x400` | `STUB_RES_SLOT` | NXRS resource table RVA. |
| `0x404` | `STUB_NXIC_SLOT` | NXIC integrity table RVA. |
| `0x408` | `STUB_DECISION_SLOT` | Packed decision record written by the extended layer. |
| `0x40C` | `STUB_CONFIG_SLOT` | Runtime configuration (see below). |
| `0x410` | `STUB_TLS_INDEX_SLOT` | RVA of the TLS index cell that must be restored around TLS chaining. |
| `0x414` | `STUB_TLS_ORIG_SLOT` | RVA of the original first TLS callback. |
| `0x418` | `STUB_REGION_SLOT` | Region record written by `region_check()`. |
| `0x41C` | `STUB_GUARD_SLOT` | RVA of the guard target. |
| `0x420` | `STUB_GUARD_SIZE_SLOT` | Size of the guard target. |
| `0x424` | `STUB_MARKER_SLOT` | Section-name marker for decoy sections. |
| `0x428`..`0x43F` | reserved | Part of the encoded block. |
| `0x440` | `SLOT_BLOCK_END` | End of the encoded block (18 words). |

`STUB_CONFIG_SLOT` bits:

| Bit | Meaning |
|---|---|
| 0 | Enforce the decision engine. `0` means log-only (`dcfg.log_only = 1`). |
| 1 | Refuse to run outside Korea when the region record is valid. |

### 3.3 Slot encoding

`0x3F8..0x43F` is stored XORed with a ChaCha20 keystream:

* key = `SHA-256("UMBRA-SLOT-v2" || <128 bytes of stub code before stub_entry>)`
* nonce = `"SLOTBLOCK\0\0\1"`, counter = 0
* each 32-bit word is XORed with one keystream word.

The stub decodes the block into a stack copy (`slots_decode`) and the packer
writes it through `tools\slot_codec.py`. Nothing in the block is readable at
rest. The magic word at `0x3F4` is outside the encoded range and is checked
separately during location.

## 4. Control flow

### 4.1 TLS entry

`inflate_sections.py` rewrites the first TLS callback to `stub_tls_entry` and
records the original callback RVA and the TLS index RVA in slots `0x410` /
`0x414`. When the loader runs the TLS callback with `reason == 1`
(`DLL_PROCESS_ATTACH`):

1. `stub_image()` locates the image base (backward `MZ`/`PE` scan) and reads
   `NumberOfSections` and `SizeOfImage`.
2. `locate_stub()` returns the stub base: `stub_entry` on x64; on x86 it scans
   the section containing the return address for the encoded magic word.
3. `stub_config()` decodes the slot block and derives `seed_key` from the
   slot key.
4. `kernel32_module()`, `load_library_a()` and `virtual_protect_fn()` resolve
   the only three APIs needed this early, by hash.
5. `first_stage_flag()` returns the once-only flag (`g_first_stage_done` on
   x64, a word derived from the stub section on x86).
6. `first_stage()` runs if the flag is clear and the flag page can be made
   writable.
7. The saved TLS index cell value is restored, then the original TLS callback
   is chained.

### 4.2 First stage

`first_stage()` is idempotent and runs at most once per image:

1. Walk the section table. For every section whose name matches the marker
   and that is not the guard section, NXIT table or NXRS table:
   * make the section writable,
   * try `decrypt_section_lzma()`, otherwise `decrypt_section()`
     (ChaCha20 with a key derived from the per-section key word, RVA and
     size),
   * restore the original protection.
2. `resolve_imports()` for NXIT:
   * validate the HMAC-derived header magic and version,
   * decrypt each record's DLL/function hash with the record key and a
     `NXIT-SALT` derivation,
   * find the loaded module by hash, or load one from the encrypted pool,
   * resolve by name hash or ordinal, with a fallback across all loaded
     modules,
   * make the IAT page writable, store the pointer, restore protection.
3. `decrypt_resources()` for NXRS:
   * validate the header magic and version,
   * for each record find the live resource entry by type/name/lang,
   * derive a per-leaf key and decrypt the resource payload in place,
   * restore protection.

### 4.3 Extended layer

`stub_entry` (the image entry point) repeats the image/slot discovery, runs
`first_stage()` if the flag is still clear, and then calls
`extended_layer()`:

1. `find_self_section()` locates the stub's own section.
2. `patch_abs_relocs()` applies the absolute-fixup table described in 3.1.
3. `integrity_arm()` validates the NXIC header and stores the table pointer
   and size in `NXIC_CTX`.
4. `run_extended_layer()`:
   * builds four `pcs::CheckDef` entries (anti-debug, anti-VM, anti-hook,
     integrity) plus two decoys,
   * builds a schedule (section 6.3),
   * busy-waits for each arrival with `_mm_pause()` and runs the real checks
     through `run_check()`,
   * feeds the resulting `de_signal` array to `de_step()`,
   * packs the result into `STUB_DECISION_SLOT`.
5. `region_check()` writes `STUB_REGION_SLOT`.
6. Resolves `CreateThread`, `Sleep`, `ExitProcess`, `GetCurrentThreadId` and
   `VirtualAlloc`, allocates `CP_STATE`, copies the NXIC context, and starts
   the checkpoint thread (x64 only).
7. If config bit 1 is set and the region record is valid but not Korea,
   `ExitProcess(0xC0000003)`.

### 4.4 Checkpoint thread

The checkpoint thread keeps watching after startup:

* sleep `CP_DELAY` (1200 ms) once,
* loop forever:
  * run `integrity_check()` and `run_antidebug_checks()`,
  * build two signals and step a private decision engine,
  * if not log-only and the applied response is `TERMINATE`, call
    `ExitProcess(0xC0000002)`,
  * sleep `CP_INTERVAL` (3000 ms), or spin with `_mm_pause()` if `Sleep`
    could not be resolved.

### 4.5 OEP handoff

After the extended layer, `arm_guard()` optionally arms the guard subsystem
(section 5), then the stub calls `image + entry_rva`. If the OEP returns, the
stub spins forever. The stub never returns to the loader.

### 4.6 Flow diagram

```
loader
  |
  +-- TLS callback: stub_tls_entry
  |     find image/stub -> decode slots -> resolve k32/load/vp
  |     -> first_stage (once)
  |          decoy sections -> NXIT imports -> NXRS resources
  |     -> restore TLS index -> chain original callback
  |
  +-- entry point: stub_entry
        find image/stub -> decode slots -> first_stage (if not done)
        -> extended_layer
             patch relocations -> arm NXIC
             -> PCS checks -> decision engine -> decision record
             -> region check -> checkpoint thread (x64)
        -> optional region refusal
        -> arm_guard (optional)
        -> OEP
             checkpoint thread: integrity + anti-debug every 3 s
```

## 5. Guard subsystem

### 5.1 Arming

`arm_guard()` runs only when the guard RVA and size slots are non-zero and
`VirtualProtect`/`kernel32` are available. It:

1. resolves `AddVectoredExceptionHandler`, `VirtualQuery`, `VirtualAlloc`,
   `TlsAlloc`, `TlsGetValue`, `TlsSetValue`, `SwitchToThread` and
   `GetCurrentThreadId`,
2. allocates a TLS index and a `GUARD_CTX` with `VirtualAlloc`,
3. fills the context with the image, guard range, key (first word of the
   guarded range) and resolver pointers,
4. temporarily makes the page holding `g_guard` writable and publishes the
   context,
5. registers `guard_veh` as a vectored exception handler,
6. sets the guarded range to `GUARD_PROT` (`PAGE_GUARD | PAGE_READONLY`).

Up to `GUARD_MAX_PAGES` (64) pages are tracked.

### 5.2 TLS state word

The per-thread state is stored through TLS and encodes the handler frame:

| Bits | Field | Meaning |
|---|---|---|
| 0-1 | phase | `IDLE=0`, `HANDLER=1`, `TRAP=2`, `KEPT=3` |
| 2-7 | page | page currently being handled |
| 8-11 | depth | nesting depth |
| 12+ | stack | 6 bits per nesting level |

`GUARD_MAX_DEPTH` is 8 on x64 and 2 on x86. `guard_restore_frame()` pops one
level and returns to `TRAP` (or clears the TLS word at depth 0).

### 5.3 Page state machine

Each `GUARD_PAGE` has a lock state and counters:

| State | Meaning |
|---|---|
| `GP_GUARDED` (0) | Page is encrypted and under `PAGE_GUARD`. |
| `GP_DECRYPTING` (1) | One faulting thread owns the decryption. |
| `GP_READY` (2) | Page is decrypted and usable. |

Counters: `users` (threads inside the page), `waiters`, `faults`, `shared`,
`exec_seen`, `rwx`.

Transitions:

```
             fault, CAS wins
GP_GUARDED ----------------> GP_DECRYPTING ---------------> GP_READY
    ^                              |                          |
    |                              | vp failure               | single-step,
    |                              v                          | quiescent
    +-------------------------- abort                          |
    |                                                         |
    +--------------------- rearm (re-encrypt, PAGE_GUARD) <--+
```

* `gp_claim_decrypt()` returns `1` if another thread already published the
  page, `0` if the caller must decrypt, and `-1` after a bounded wait
  (`0x400000` spins) so the handler can bail out instead of deadlocking.
* `gp_enter()` increments `users` and sets `shared` when more than one thread
  is inside; `gp_leave()` decrements it.
* `gp_claim_rearm()` only succeeds when the page is `READY`, has no users and
  is not shared.

### 5.4 Fault handling

`guard_veh()` handles three exception codes:

| Code | Case | Action |
|---|---|---|
| `0x80000001` | Guard page | Validate the fault address (fall back to `ExceptionAddress`), claim the page, decrypt it, set it to RW or RX depending on access/execute intent, publish `READY`, set the trap flag, and return `EXCEPTION_CONTINUE_EXECUTION`. |
| `0xC0000005` | Access violation, execute | Same claim/decrypt path, always restoring RX; a page already decrypted by another thread is marked `exec_seen` and dropped to RX. Ignored when already in the handler phase. |
| `0xC0000005` | Access violation, write | Only when not nested in a foreign phase, the page is `GUARDED`, and `VirtualQuery` still reports `PAGE_GUARD`. Claim, decrypt to RW, publish, trap. |
| `0x80000004` | Single step | Clear the trap flag, release pages that no longer contain the IP, remember the page holding the IP as `KEPT`, and re-arm idle pages after a quiescence check (256 yields and an unchanged fault sequence). |

### 5.5 W^X and concurrency rules

* `gp_want_prot(exec)` returns RX for execute faults and RW for write
  faults; a page that was executed before is not promoted to RWX because it
  is written later.
* Pages are temporarily RWX only when the faulting page is the page the VEH
  itself runs from; the `rwx` flag records that and the single-step handler
  drops such a page back to RX.
* `first_tid` is claimed with a CAS; a second thread sets `multi`, which
  suppresses page re-arming to avoid racing other threads.
* Re-arming waits for `users == 0`, `shared == 0`, a stable fault sequence,
  and then re-encrypts the page and restores `PAGE_GUARD`.

## 6. Decision engine

### 6.1 Inputs

Each sample is an array of `de_signal`:

```
family : 0 = anti-debug, 1 = anti-VM, 2 = anti-hook, 3 = integrity
id     : per-family signal id (0..15)
weight : 0..255
flags  : DE_SIG_HARD (1) or the internal hostile bit (2)
```

Producers:

| Family | Producer | Weight | Hard flag |
|---|---|---|---|
| anti-debug | `run_antidebug_checks()` | score, capped at 255 | score >= `AD_THRESHOLD` (6) |
| anti-VM | `anti_vm_score()` | score, capped at 255 | `ANTI_VM_RESULT.hard` (sandbox DLL family) |
| anti-hook | `anti_hook_scan()` | `AH_SIGNALS.score`, capped at 255 | never |
| integrity | `integrity_check()` | `2 * mismatches`, capped at 10 | any mismatch |

The extended layer also passes scheduler metadata (`shape`, `cost`) but the
signal content is only family/weight/hard.

### 6.2 Aggregation and bands

`de_step()`:

1. Keeps the maximum weight per `(family, id)` pair.
2. Sums each family, capped by `family_cap` (anti-debug 8, anti-VM 8,
   anti-hook 3, integrity 10).
3. Adds the family sums into `total`; counts non-zero families.
4. Selects a band:
   * `LOG` at `total >= 4`,
   * `DEGRADE` at `total >= 12` with at least 2 families,
   * `TERMINATE` at `total >= 20` with at least 2 families,
   * `TERMINATE` is downgraded to `DEGRADE` when there is no hard signal, no
     hostile signal and no integrity contribution,
   * hard signals raise the band to `hard_floor` (degrade).
5. Updates the per-level escape streaks and queues an escalation
   (`pending` + `countdown`) after 2 samples for degrade or 4 for terminate.
6. De-escalates when the score stays below the exit line (6 for degrade, 10
   for terminate) for 3 samples.
7. Applies the queued level after the configured delay (1 or 2 samples) and
   returns the result. In log-only mode `applied` is clamped to `LOG`.

The decision record written to `STUB_DECISION_SLOT` packs: bits 0-7 total,
8-11 family count, 12-13 band, 16-17 held level, 20-21 applied level, 24 hard.

### 6.3 PCS scheduler

`pcs::build_schedule()` receives:

* `CheckDef[4]`: family = check id, weight = 1, shape = id & 3, cost = id & 1,
  `fn = 0`; each real scheduled item keeps its check id in `source`, which the
  dispatcher maps back to `run_check`.
* `ScheduleConfig`: `mean_interval = 300`, `start_offset = 40`,
  `decoy_count = 2`.
* Seed: `__rdtsc() ^ ((u64)slots << 12) ^ (u64)image`.

It inserts the real checks, adds decoys that mirror random real checks,
shuffles the items, then assigns exponential inter-arrival times (Q16
log/exp approximation) starting at `start_offset`. The extended layer
busy-waits to each arrival, skips decoys, and records at most four real
signals.

## 7. Region gate

`region_check()` returns a 32-bit record:

| Bits | Field |
|---|---|
| 0-7 | raw score |
| 8-15 | effective score |
| 16-19 | user-interaction hits |
| 20 | install-language hit |
| 21 | capped (no interaction/language evidence) |
| 22 | valid |
| 23 | Korea |

The Korea decision is `effective >= REGION_THRESHOLD` (15); the maximum score
is 41. Evidence includes registry locale/timezone values, the install
language, and user-interaction signals. The stub refuses to continue only
when config bit 1 is set, the record is valid, and Korea is not set.

## 8. Integrity (NXIC)

The NXIC table is a 44-byte header (`magic[4]`, version, reserved, count,
`key[32]`) followed by 40-byte records (`rva`, `size`, `tag[32]`).
`integrity_arm()` validates the header magic (HMAC-SHA256 of `"NXIC"` with
the table key), version 2, reserved field and count bounds. `integrity_check()`
recomputes the HMAC-SHA256 tag of every region, compares it in constant time,
and returns the mismatch count (or `-1` for an invalid table/image). The size
field is masked with `NXIC_SIZE_MASK`; the high bit is reserved as a dynamic
marker in the format.

## 9. Import and resource protection (NXIT/NXRS)

* NXIT header: `magic[4]`, version, flags, count, `key[32]`; records carry
  `dll_hash`, `func_hash`, `iat_rva`, `key`. A 4096-byte encrypted DLL-name
  pool follows the records.
* NXRS header: `magic[4]`, version, flags, count, `key[32]`; records carry
  `type`, `name`, `lang`, `data_rva`, `size`, `nonce`.
* Header magics are HMAC-SHA256 tags over the literal `"NXIT"`, `"NXRS"` or
  `"NXIC"`, truncated to four bytes; per-record keys are domain-separated
  HMAC derivations.

## 10. Build and test

```
python build.py --clean
python tests\stub_selftest.py
```

The self-test compiles `tests\fixtures\hello.c` and `bare64.c`, protects them
with the light/medium/max profiles, and expects hello to exit 0 and bare64 to
exit 16. It also builds the .NET fixture and the `gate_test` / `clr_test`
harnesses.

## 11. Refactor notes

`stub.cpp` was reorganised without changing behaviour. Repeated bootstrap and
resolver code was replaced by small named helpers:

| Helper | Replaces |
|---|---|
| `kernel32_module()`, `load_library_a()`, `virtual_protect_fn()` | Three copies of the kernel32/LoadLibraryA pair and two copies of VirtualProtect. |
| `resolve_name()` | The `find_export_hash(module, hash_name(name), load, 0)` boilerplate at 12 call sites. |
| `exit_process_fn()`, `virtual_alloc_fn()` | Two copies each of the ExitProcess and VirtualAlloc name/resolve pairs. |
| `key_seed32()`, `stub_config()` | Two copies of the slot-key seed derivation and slot decode/marker logic. |
| `stub_image()`, `locate_stub()`, `first_stage_flag()` | Duplicated image/stub/once-flag prologue in the TLS entry and entry point. |
| `put_u32le()` | Seven manual little-endian packing loops in `leaf_key()` and `decoy_key()`. |
| `copy_component()` | The manual forwarder DLL-name split in `resolve_forwarder()`. |
| `guard_contains()`, `guard_page_index()`, `guard_trap()`, `guard_vp_fail()`, `guard_begin_fault()` | Three near-identical claim/decrypt/trap sequences and the repeated page-containment tests in the VEH. |

Measured stub blob size change (same build flags, MSVC 14.50):

| Arch | Before | After | Delta |
|---|---|---|---|
| x64 | 104,629 B | 105,194 B | +565 B (+0.54%) |
| x86 | 89,672 B | 89,378 B | -294 B (-0.33%) |

`stub.cpp` stays comment-free; this document is the only prose added.
