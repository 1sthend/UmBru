# Umbra First-Stage

Umbra 1차 스테이지(PE 섹션 복호화 + IAT/리소스 복원 스텁)와 샘플 드로퍼의 독립 구현입니다.
An independent implementation of the Umbra first-stage (PE section decryptor +
IAT/resource resolver stub) and a small sample dropper.

## 구조 / Architecture

```
 payload.exe
     |
     v
 dropper.exe        payload.h 를 XOR 로 복호화해 %TEMP% 에 쓰고 실행
     |              (decrypts payload.h, drops to %TEMP%, runs it)
     v
 Umbra stub (.stub0) 주입된 1차 스테이지 / injected first stage
     |  - .nx* 섹션 복호화 / decrypts .nx* sections
     |  - NXIT: import / IAT 재구성 / rebuild
     |  - NXRS: 리소스 리프 복호화 / resource leaves
     |  - anti-debug/VM/hook + PCS + decision engine, region gate
     v
 original entry point -> payload program
```

- `stub/` - freestanding stub sources (`stub.cpp`, `anti_*.cpp`, `integrity`,
  `pcs`, `decision_engine`, `region_check`, `guard_lock`, `lzma_decode`,
  `x86crt`) and `build_stub.py`. `third-party/lzma` is the public-domain LZMA SDK
  decoder used by `lzma_decode.cpp`.
- `tools/` - PE tooling: `inflate_sections.py` (injector),
  `import_protect.py`, `resource_protect.py`, `private_iat.py`,
  `region_check.py`, `integrity_tool.py`, `lzma_sections.py`,
  `api_manifest.py`.
- `dropper/` - `dropper.cpp` and `make_payload.py` (generates `payload.h`).

## 빌드 요구사항 / Build requirements

- Windows, MSVC (cl, lib) - x64 and/or x86 toolset
- Python 3
- `api_manifest.py` only: `pip install pefile capstone`

## 빌드 / Build

```powershell
# both stubs + dropper (payload optional)
.\build.ps1 -Arch both -Payload .\hello.exe

# stub only -> build\stub\x64\stub.bin + stub_meta.txt
.\build.ps1 -Arch x64
```

수동 빌드 / manual build:

```bat
cd stub
cl /c /O1 /GS- /guard:cf- /EHsc- /nologo stub.cpp region_check.cpp anti_debug.cpp anti_vm.cpp anti_hook.cpp integrity.cpp pcs.cpp decision_engine.cpp
python build_stub.py stub.bin stub_meta.txt pcs.obj decision_engine.obj integrity.obj anti_vm.obj anti_hook.obj anti_debug.obj region_check.obj chkstk.obj stub.obj
```

(`chkstk.obj` is the CRT stack probe, extracted from `libcmt.lib`; x86 adds
`x86crt.cpp` instead. `build.ps1` does this automatically.)

Dropper:

```bat
cd dropper
python make_payload.py ..\hello.exe payload.h
cl /nologo /O1 /EHsc /I. dropper.cpp
```

## 사용 예 / Usage

`--stub-entry` 값은 `build\stub\x64\stub_meta.txt` 에서 읽습니다.
Read `--stub-entry` from `build\stub\x64\stub_meta.txt`.

```powershell
# stub injection only
python tools\inflate_sections.py hello.exe hello_packed.exe 8 1234ABCD `
  --stub build\stub\x64\stub.bin --stub-entry 0xF670

# plus import and resource protection
python tools\inflate_sections.py hello.exe hello_packed.exe 8 1234ABCD `
  --stub build\stub\x64\stub.bin --stub-entry 0xF670 `
  --import-protect --resource-protect

# PE32 target uses the x86 stub
python tools\inflate_sections.py hello32.exe hello32_packed.exe 8 1234ABCD `
  --stub32 build\stub\x86\stub.bin --stub-entry 0xD4C3
```

## 보안 / 법적 고지 / Security & legal notice

- Educational / authorized research and testing only. Use only on binaries
  you own or have permission to modify. No warranty; you are responsible for
  your use.
- This is an independent protection layer. It contains no third-party
  protector engine sources, binaries, licenses or documentation. Do not add or
  publish any third-party/commercial protector sources here.
- `third-party/lzma` is the public-domain LZMA SDK; keep its notice intact.

---

## License

MIT - see [LICENSE](LICENSE).

## Scope

This repository ships **only the Umbra first-stage layer and the dropper**:

- `stub/` + `tools/` - the inner protection layer (PE post-processing + freestanding stub)
- `dropper/` - a small mapper that embeds a protected payload and runs it from memory

It does **not** include an outer protector (packing / code virtualization / licensing).
If you want the full chain `[outer protector] -> [dropper] -> [Umbra] -> [payload]`,
bring your own outer protector and apply it after the dropper is built.

## Dependencies

- Windows 10/11 (x64 host, x64/x86 targets)
- MSVC (Visual Studio 2019 or newer) and a Windows SDK
- Python 3.10+ for the tooling in `tools/`
- `api_manifest.py` additionally needs `pefile` and `capstone`

## Anti-analysis techniques and which protector they pair with

| Technique | Defeats | Pairs well with |
|---|---|---|
| Encrypted / inflated decoy sections + freestanding stub | Static section analysis, naive dumps, signature scanning | Any packer or VM-based protector as the outer layer |
| Import protection (NXIT): descriptor removal, PEB -> Ldr -> export hash resolution, per-slot VirtualProtect | IAT-based API tracing, import reconstruction, static string extraction | Packers that keep the OS-visible import table; complements an outer protector's own import handling |
| Resource protection (NXRS / NXR2): live-tree lookup, manifest kept plaintext | Resource extraction (strings, version info, icons, dialogs) | Outer protectors that rebuild `.rsrc` (the stub resolves the live tree) |
| Private IAT with per-slot keys | IAT dumps, API name/address extraction | Outer packers that leave the IAT structure intact |
| Integrity check (NXIC, xxHash32) + periodic re-check thread | Code patching, IAT tampering, post-dump modification | Protectors that own the memory CRC (avoid overlapping ranges) |
| Multi-signal anti-debug (DRx, timing, debugger windows, process names, hidden threads, handle rights, debug objects, PEB/NtGlobalFlag, INT probes, parent chain, exception probes) | User-mode and some kernel debuggers, tracers | VM-based protectors (the outer layer hides statics, this catches runtime) |
| Anti-VM / OEM / VPN gate | Virtual machines, sandboxes, analysis environments | Any protector; keep a whitelist for legitimate VMs |
| Anti-hook (IAT/EAT validation, syscall-stub validation, fresh ntdll compare, module bounds) | Inline/IAT/EAT hookers, instrumentation | EDR-heavy environments (classify before scoring) |
| Polymorphic check scheduler + decoys | Signature-based detection of check order, patch-one-bypass | Long-running protectors with many checks |
| Weighted decision engine (family caps, hysteresis) | Single-signal false positives, flapping | Preventers that need "never kill on one signal" |
| Korean region gate (weighted signals) | Use outside the intended region | Distributions limited to a region |
| PAGE_GUARD + VEH lazy decryption | Memory dumpers, static code scanners | Outer protectors without their own VEH (coordinate ranges) |
| TLS callback chaining | Bypass/dump before TLS callbacks run | Packed binaries with TLS |
| LZMA section payloads | Entropy/size based detection | Any protector (smaller payloads) |
| Fake sections with dummy code / fake API / fake cmd / fake register use | Static tools, disassembler CFG pollution, YARA-like signatures | Any protector |

### Pairing notes

- **VM-based protectors** (code virtualization + packing): the best match - the outer layer hides the file statically, Umbra adds runtime behavior signals.
- **Plain packers** (e.g. UPX-style): compatible, but you lose virtualization; Umbra is then the main behavioral layer.
- **Another protector with memory CRC**: keep Umbra writes inside writable sections excluded from the CRC, or the CRC will flag them (see the `.nxiat` design).
- **Do not stack two writers on the same pages**: coordinate which layer owns import/resource rewriting.

## Provenance / legal notice

This is an independent protection layer. It contains no third-party protector sources
or binaries. Some loader patterns were re-implemented from publicly known PE/loader
behavior; review your own policy before publishing. Do not use it for malware or any
illegal purpose.