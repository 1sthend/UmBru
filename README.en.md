# Umbra

A first-stage PE protection layer for Windows x64/x86. It runs under an outer protector's shell and hardens the image between that shell and the original entry point.

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

Umbra is a first-stage protection layer injected into an already-protected PE image. Even after the outer protector has finished unpacking and handling virtualization or licensing, the image is still exposed until the original application runs. Umbra covers that window: it hides imports and resources, plants decoy sections and integrity checks, and collects debugger, VM and hooking evidence into a weighted response. It does not virtualize code or manage licenses, and it does not replace an outer protector. MIT licensed.

## Scope

What Umbra does:

- PE import hiding (NXIT) and resource leaf protection (NXRS)
- A private IAT with per-slot keys
- An HMAC-SHA256 integrity table (NXIC)
- User-mode anti-debug, anti-VM/OEM and anti-hook signal collection
- `PAGE_GUARD` + VEH lazy decryption and dump resistance
- A weighted decision engine with family caps and hysteresis
- An optional Korea region gate

What Umbra does not do:

- Code virtualization, whole-image encryption, license or activation management
- System-level checks such as boot mode or OS genuineness
- Replacing the outer protector's packing, virtualization or licensing

The split is deliberate. Umbra is designed as the inner layer of an outer protector, and it respects the ordering contract: the outer stub unwraps first, Umbra runs next, and the original entry point follows.

## Architecture

Layer placement:

```
[outer protector shell]   packing . virtualization . licensing   (outer layer)
    +-- [Umbra first-stage layer]                                  <- this project
    |     entry stub -> first stage -> extended layer -> decision engine -> OEP
    +-- [original application]
```

Execution flow:

```
loader
  |
  +-- TLS callback: stub_tls_entry
  |     locate image/stub -> decode slot block -> verify MAC
  |     -> first stage (once per image)
  |          decoy sections -> NXIT imports -> NXRS resources
  |     -> restore TLS index -> chain the original callback
  |
  +-- entry point: stub_entry
        locate image/stub -> first stage (if not done)
        -> extended layer
             arm NXIC integrity
             anti-debug | anti-VM/OEM | anti-hook
             region gate (optional)
        -> weighted decision engine
             family caps -> bands -> hysteresis -> decision record
        -> checkpoint thread (keeps checking every 3 s)
        -> arm guard (optional) -> OEP handoff
                                   -> original entry point
```

### Entry stub and slot block

The stub is freestanding code from `stub\`: no CRT, no static initializers, position independent. It runs from both the TLS callback (`stub_tls_entry`) and the image entry point (`stub_entry`).

A 26-word slot block sits at `0x3F4..0x45F` after `stub_entry`. The OEP is not stored in plaintext: it is a masked delta (`delta ^ mask`) plus a separate HMAC tag, so the original entry point never appears in the file or in the decoded stack copy. The whole block is XORed with a ChaCha20 keystream and authenticated with HMAC-SHA256. On a MAC mismatch, `fail_closed()` terminates with `ExitProcess(0xC0000001)`.

### First stage: NXIT, NXRS, NXIC

The first stage runs once per image.

- **NXIT (import protection)** - DLL and function names are replaced by hashes, fields are wrapped with a per-record key `HMAC-SHA256(table key, "NXIT-REC" || index)`, and the DLL name pool is encrypted under the table key. The original import descriptors and names are removed and IAT relocations are stripped. The stub finds modules by hash, loads one from the encrypted pool when needed, and resolves functions by name hash or ordinal.
- **NXRS (resource protection)** - The resource tree stays intact; only leaf data is encrypted in place. At run time the stub finds the live resource entry by type/name/lang, derives a per-leaf key, decrypts the payload and restores the original protection.
- **NXIC (integrity)** - A 76-byte header (magic, version, count, key, header self-hash) followed by 40-byte records (rva, size, HMAC-SHA256 tag). Every comparison is constant time: a zeroed header or an edited version, count or key is rejected rather than silently treated as an empty table.

Section payloads use ChaCha20 and compressed decoys use LZMA. Keys are domain-separated derivations of the slot key, and the seed itself is never stored in the image.

### Extended layer

Runs at the entry point and combines:

- **anti-debug** - PEB/heap flags, hardware breakpoints (DRx), debug objects, window/process/thread/handle scans and timing, with CLR/JIT threads excluded. Startup runs only the cheap checks; the heavy scans move to the checkpoint thread.
- **anti-VM/OEM** - eleven families: CPUID hypervisor traces, firmware/ACPI, registry, services, sandbox DLLs, MAC OUI, disk/GPU, hardware size, uptime, user interaction and screen configuration. VDI and corporate VMs are whitelisted; signed EDR modules are trusted by anti-hook.
- **anti-hook** - IAT/EAT bounds and owning-module validation, ntdll SSN and prologue comparison, comparison against a fresh ntdll mapping, and private-module detection. Startup runs the fast mask only; the checkpoint rotates through the deep masks.
- **region gate (optional)** - Scores registry locale and timezone, install language and user-interaction evidence. Threshold 15 out of 44; it refuses with `0xC0000003` only when the record is valid and the machine is not in Korea.

### Guard subsystem

With `--guard`, up to three regions (decoy span, OEP page, IAT pages) are armed as `PAGE_GUARD | PAGE_READONLY`. The VEH claims the first fault, lazily decrypts the page, publishes it as RW or RX according to the access intent, and tracks state with the trap flag. W^X rules, per-page locks and a quiescence check before re-encryption apply, and the VEH's own chain linkage and handler byte hash are verified. Faults outside the stub section and hardware breakpoints feed the anti-debug signals.

### Decision engine and checkpoint thread

The decision engine consumes `de_signal {family, id, weight, flags}`, keeps the maximum weight per `(family, id)`, applies family caps (anti-debug 8, anti-VM 8, anti-hook 3, integrity 10) and sums. `LOG` starts at 4, `DEGRADE` at 12 with at least two families, `TERMINATE` at 20 with at least two families, and `TERMINATE` is downgraded to `DEGRADE` without a hard signal, a hostile flag or integrity evidence. Escalation needs 2 samples for DEGRADE and 4 for TERMINATE; de-escalation needs 3 samples below the exit line. In log-only mode the applied level is clamped to `LOG`.

The checkpoint thread takes its first pass after 200 ms and re-runs integrity, anti-debug and rotating deep anti-hook checks every 3 s. In enforce mode, an applied `TERMINATE` exits with `0xC0000002`.

### OEP handoff

When the extended layer finishes, the stub rebuilds the OEP from the tagged slot delta, optionally arms the guard, wipes the decoded slot copy and jumps to the original entry point. If the OEP returns, control never goes back to the loader.

## Technique matrix

| Module | What it does | What it counters |
|---|---|---|
| NXIT (import protection) | Replaces DLL/function names with hashes, per-record keys and an encrypted DLL name pool. Scrubs import descriptors and strips IAT relocations | Static import reconstruction, IAT-based analysis |
| NXRS (resource protection) | Keeps the resource tree, encrypts leaf payloads in place; the stub finds live entries by type/name/lang and decrypts | Resource extraction tools |
| Private IAT | Rebuilds the IAT in a `.piat` section with per-slot keys | IAT hooking and rewriting |
| NXIC (integrity) | Per-region HMAC-SHA256 tags plus a header self-hash, compared in constant time | Patching, tampering, dumped sections |
| anti-debug | PEB/heap flags, DRx, debug objects, window/process/thread/handle scans, timing; CLR/JIT threads excluded | User-mode debuggers, dumpers, instrumentation |
| anti-VM/OEM | Eleven families: CPUID, firmware, registry, services, sandbox DLLs, MAC, disk/GPU, hardware size, uptime, interaction, screen. VDI whitelist | VM and sandbox analysis |
| anti-hook | IAT/EAT bounds, SSN, prologues, fresh ntdll mapping, private modules, rotating deep scans. Signed EDR allowed | API hooking, inline patches |
| Guard + VEH | `PAGE_GUARD` on decoy/OEP/IAT pages, lazy decryption, W^X, re-arming, VEH integrity verification | Memory dumps, breakpoints, page inspection |
| TLS chaining | Rewrites the first TLS callback, restores the TLS index and chains the original callback | TLS-based bypasses |
| LZMA | Compresses decoy section payloads | Static signature and entropy scans |
| PCS scheduler | Poisson inter-arrivals, shuffling, decoy checks | Check-order fingerprinting |
| Decision engine | Family caps, bands, minimum families, hysteresis, hard floor | Single-signal false positives and slow-burn evasion |
| Region gate | Weighted registry/locale/timezone/interaction score. Threshold 15 of 44 | Out-of-region execution (optional) |
| Fake sections | Adds N fake sections | Static section analysis |

## Benchmarks

The harness and raw numbers live in `docs\bench\BENCHMARKS.md` and `docs\bench\results.csv`. Five Windows targets (Sysinternals strings64/handle64/procdump64, a .NET hello-world and a minimal Win32 GUI) were protected with the light/medium/max profiles, all with `--seed 1234ABCD`; runtime is the median of 5 runs.

| Profile | Options |
|---|---|
| light | `--decoys 2` |
| medium | `--import-protect --resource-protect --decoys 4` |
| max | `--import-protect --resource-protect --integrity --guard --lzma --fake-sections 2 --decoys 8` |

### Runtime

![runtime](docs/bench/runtime.svg)

| Target | Baseline ms | light | medium | max |
|---|---|---|---|---|
| strings64 | 45.7 | 429.2 (+840%) | 327.2 (+616%) | 295.3 (+546%) |
| handle64 | 24.4 | 326.6 (+1236%) | 258.3 (+957%) | 366.5 (+1399%) |
| procdump64 | 38.8 | 4544.0 (+11609%) | 4626.0 (+11820%) | 4456.6 (+11384%) |
| hello_net | 69.7 | 76.1 (+9%) | 94.3 (+35%) | 63.8 (-8%) |
| gui_probe | 24.5 | 260.2 (+962%) | 268.1 (+994%) | 292.4 (+1093%) |

### Size

![size](docs/bench/size.svg)

| Target | Baseline B | light | medium | max |
|---|---|---|---|---|
| strings64 | 478088 | 581632 (+21.7%) | 579584 (+21.2%) | 581632 (+21.7%) |
| handle64 | 416144 | 519680 (+24.9%) | 532480 (+28.0%) | 552448 (+32.8%) |
| procdump64 | 743752 | 848896 (+14.1%) | 848384 (+14.1%) | 850432 (+14.3%) |
| hello_net | 3584 | 94720 (+2542.9%) | 103936 (+2800.0%) | 123904 (+3357.1%) |
| gui_probe | 98816 | 202240 (+104.7%) | 208384 (+110.9%) | 210432 (+113.0%) |

Protection itself took 240.6-758.7 ms depending on target and profile. On short runs the fixed stub startup cost dominates, which is why the relative overhead is largest on the fastest targets. The protected `procdump64` returns exit code 3221226505 instead of the baseline -1.

### Stub startup cost

Profile from `docs\bench\STARTUP.md` (short CLI payload, `/DUMBRA_PROFILE` build, median of 5 runs, TSC cycles):

| Measurement | Value | Source |
|---|---|---|
| Baseline hello.exe | 8.66 ms | `docs\bench\STARTUP.md` |
| Protected, before startup optimization | 83.67 ms (baseline 9.36 ms) | `MERGE_NOTES3.md` |
| Protected, current | 27.76 ms | `docs\bench\STARTUP.md` |

The extended layer currently costs 62,514,528 cycles (~27.2 ms at 2.30 GHz), down from 202,258,465 cycles (~88.1 ms) before the optimization. In the current profile anti-VM accounts for 95.7% of the extended layer, anti-hook for 2.4% and `ah_iat` for 0.8%; the rest is module/SSN checks, anti-debug and integrity.

## Research references

The design is based on analysis documents covering:

- **Layered protector design** - separating the responsibilities of the outer shell and the inner layer, PE header/exception/virtual-memory interactions, and the ordering contract when both layers are active.
- **Windows anti-debug reference** - PEB/TEB, `NtQueryInformationProcess`, debug objects, DRx, handle tables, timing, .NET runtime checks and the known bypass for each.
- **Anti-analysis research compilation** - anti-VM/sandbox heuristics, anti-dump and self-defense, kernel-mode constraints (PatchGuard, HVCI, CET), and bypass resistance.
- **PE/packer internals** - import/export/resource/TLS/CFG/load-config rewriting, section injection, and the interaction between rebasing and the IAT.
- **Runtime hypothesis log** - experiments and results on loader behaviour, IAT/rebase interaction, SEH/unwind and x86/x64 differences.
- **Weighted response engine design** - family caps, minimum independent families, bands and hysteresis.
- **Hardening checklist and risk register** - prioritization and release readiness.

## Build

Requires Windows, MSVC (`cl`, `lib`) and Python 3.

```
python build.py
```

`build.py` imports the MSVC environment (`vcvars64.bat` / `vcvars32.bat`) and builds everything in Release (`cl /O2 /DNDEBUG`):

- `build\umbra.exe` - the CLI (`src\*.cpp` except `dropper.cpp`)
- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\dropper.exe` - the dropper with an embedded payload (default: `build\umbra.exe`)

Switches: `--clean`, `--payload PATH`, `--no-dropper`.

Verification:

```
python tests\stub_selftest.py
python tests\oep_dump_test.py
```

`stub_selftest.py` protects and runs the fixtures under the light/medium/max profiles and compiles the anti-VM, anti-debug/CLR and decision-engine harnesses. `oep_dump_test.py` dumps at the OEP with and without `--guard` and checks whether decoy plaintext survives and whether every guarded page is under `PAGE_GUARD`. Details are in `docs\STUB_DESIGN.md`.

## GUI

`gui\umbra_gui.pro` builds a Qt Widgets front-end around `build\umbra.exe`:

```
cd gui
qmake umbra_gui.pro
nmake
build\umbra_gui.exe
```

Every CLI option is available as a control (flags, decoy/fake-section counts, seed, stub paths, CFG policy, extra arguments). The log view captures the CLI's stdout/stderr, and Run/Cancel control the job. The CLI passthrough is unchanged:

```
build\umbra_gui.exe --cli hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
```

The window and executable icon is `gui\umbra.ico`, generated by `python gui\make_icon.py` (needs Pillow).

## Usage

```
umbra.exe input.exe output.exe [options]
```

<!-- options:begin -->
| option | meaning |
|---|---|
| `--import-protect` | protect the import table (NXIT) |
| `--resource-protect` | protect resources (NXRS) |
| `--resource-tree` | protect the whole resource tree (NXRS; implies --resource-protect) |
| `--private-iat` | build a private IAT with per-slot keys |
| `--lzma` | LZMA-compress decoy section payloads |
| `--decoys N` | number of decoy sections (default 8) |
| `--seed HEX` | master key, 1..64 hex digits (default random) |
| `--stub PATH` | stub blob (default `build\stub\<arch>\stub.bin`) |
| `--stub-entry HEX` | stub entry offset |
| `--stub-tls-entry HEX` | TLS entry offset (implies --allow-tls) |
| `--stub-config HEX` | stub config bits (bit0 = enforce, bit1 = region gate, bit2 = NXIC required, bit3 = guard required) |
| `--cfg-policy POLICY` | guard CFG policy: `remap`, `preserve`, `strict` |
| `--allow-tls` | allow TLS callback chaining |
| `--integrity` | build an NXIC integrity table |
| `--korean-gate` | refuse to run outside Korea (region gate) |
| `--log-only` | keep dynamic checks log-only (default: enforce) |
| `--enterprise` | enterprise-safe profile: log-only dynamic checks for signed/VDI/EDR deployments (implies `--log-only`) |
| `--fake-sections N` | add N fake sections |
| `--guard` | arm `PAGE_GUARD` + VEH on decoy, OEP and IAT pages |
| `--keep-crt` | keep CRT import descriptors |
| `--scrub-delay` | scrub delay-load descriptors |
| `--analyze` | analyze the input |
| `--verbose` | echo every step |
| `--dry-run` | print commands and a JSON summary |
| `--help` | show help |
<!-- options:end -->

Examples:

```
umbra.exe hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
umbra.exe hello.exe hello_p.exe --import-protect --resource-protect --seed 89ABCDEF
umbra.exe bare64.exe bare_p.exe --import-protect --resource-protect
```

`--stub-entry` defaults to the value in `stub_meta.txt` next to the stub blob. `--stub-tls-entry` implies `--allow-tls`, and TLS chaining is used only when the target has a TLS directory. `--stub-config` bits are written into the stub slot area: bit0 = enforce the decision engine, bit1 = region gate, bit2 = NXIC required, bit3 = guard required. `--enterprise` implies `--log-only` so signed/VDI/EDR deployments cannot terminate on a false positive.

## Pipeline

`tools\pipeline.py` accepts the same options as `umbra.exe` and can be used standalone:

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

Stages:

1. `analyze` - API manifest (`api_manifest.py`) when `pefile`/`capstone` are installed, machine region profile (`region_check.py`) otherwise.
2. `private-iat` - `private_iat.py` (needs `private_iat_stub.cpp` or a prebuilt `build\private_iat_stub.obj`).
3. `inflate` - `inflate_sections.py`: stub injection, decoy sections, NXIT import protection, NXRS resource protection, CFG rebuild, IAT split, TLS rewrite.
4. `post` - `umbra_post.py`: LZMA re-encoding, guard slot arming, NXIC integrity table, fake sections.

## Dropper

`build\dropper.exe` carries its payload as a C array encrypted with a fresh 256-bit ChaCha20 key and nonce per build (`tools\make_payload.py` writes `payload.h`; `src\dropper.cpp` decrypts it). Instead of writing it to `%TEMP%`, it maps it in memory and runs it as the image of a suspended child process, returning the payload exit code.

## Layout

```
src\        C++ sources: umbra CLI (main, options, pipeline, process) + dropper.cpp
stub\       freestanding first-stage stub sources, build_stub.py, third-party\lzma
tools\      Python pipeline and PE tooling (pipeline.py, umbra_post.py, ...)
bench\      benchmarks (bench.py, charts.py, profile_startup.py)
tests\      self-tests and fixtures
docs\       design, tooling and benchmark documents
build.py    Release build driver
build\      outputs (umbra.exe, dropper.exe, stub\<arch>\stub.bin)
```

One project, one build: `build.py` produces every artifact from the same tree.

## API

The interfaces shipped here are the local CLI (`umbra.exe`) and the local Python pipeline (`tools\pipeline.py`). No network API, server or hosted service is included. Both interfaces accept the same option set, and `--dry-run` shows the resolved plan and a JSON summary before anything runs.

## Security and legal notice

- Educational and authorized research/testing only. Use it only on binaries you own or have permission to modify. No warranty; you are responsible for your use.
- An independent protection layer, not a replacement for an outer protector. It contains no third-party protector engine sources, binaries, licenses or documentation.
- It makes no claim to virtualize code or provide complete protection. The decision engine's verdicts are heuristics and can produce false positives and false negatives.
- Do not use it for malware or any illegal purpose.

## License

MIT - see [LICENSE](LICENSE).
