# Umbra Tool

Release console front-end for the Umbra first-stage protection pipeline.
`umbra.exe` parses the protection options, prints VMProtectCon-style progress
and drives `tools\pipeline.py` as a subprocess. The pipeline orchestrates the
PE tooling and the freestanding stub from `stub\`.

## Layout

```
src\        C++ CLI (options, process runner, pipeline driver)
tools\      Python pipeline and PE tooling (pipeline.py, umbra_post.py, ...)
stub\       freestanding first-stage stub sources + build_stub.py
dropper\    payload dropper (dropper.cpp, make_payload.py)
build\      outputs (umbra.exe, stub\<arch>\stub.bin, dropper\dropper.exe)
build.py    Release build driver
```

## Build

Requires Windows, MSVC (`cl`, `lib`) and Python 3.

```
python build.py
```

`build.py` imports the MSVC environment (`vcvars64.bat` / `vcvars32.bat`),
then builds everything in Release (`cl /O2 /DNDEBUG`):

- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\umbra.exe`
- `build\dropper\dropper.exe` (payload: `build\umbra.exe`, or `--payload PATH`)

Useful switches: `--clean`, `--payload PATH`, `--no-dropper`.

## Usage

```
umbra.exe input.exe output.exe [options]
```

| option | meaning |
|---|---|
| `--import-protect` | protect the import table (NXIT) |
| `--resource-protect` | protect resources (NXRS) |
| `--resource-tree` | protect the whole resource tree (implies `--resource-protect`) |
| `--private-iat` | build a private IAT with per-slot keys |
| `--lzma` | LZMA-compress decoy section payloads |
| `--decoys N` | number of decoy sections (default 8) |
| `--seed HEX` | 32-bit seed (default random) |
| `--stub PATH` | stub blob (default `build\stub\<arch>\stub.bin`) |
| `--stub-entry HEX` | entry offset inside the stub blob |
| `--stub-tls-entry HEX` | TLS entry offset inside the stub blob |
| `--cfg-policy POLICY` | guard CFG policy: `remap`, `preserve`, `strict` |
| `--allow-tls` | allow TLS callback chaining |
| `--integrity` | build an NXIC integrity table |
| `--korean-gate` | refuse to run outside Korea (region gate) |
| `--fake-sections N` | add N fake sections |
| `--guard` | arm `PAGE_GUARD` + VEH on a decoy section |
| `--keep-crt` | keep CRT import descriptors |
| `--scrub-delay` | scrub delay-load descriptors |
| `--analyze` | analyze the input before protecting |
| `--verbose` | echo every pipeline step |
| `--dry-run` | print resolved commands and a JSON summary |
| `--help` | show help |

Examples:

```
umbra.exe hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
umbra.exe hello.exe hello_p.exe --import-protect --resource-protect --seed 89ABCDEF
umbra.exe bare64.exe bare_p.exe --import-protect --resource-protect
```

`--stub-entry` defaults to the value in `stub_meta.txt` next to the stub blob.
`--stub-tls-entry` implies `--allow-tls`; TLS chaining is only used when the
target has a TLS directory.

## Pipeline

`tools\pipeline.py` accepts the same options as `umbra.exe` and can be used
standalone:

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

Stages:

1. `analyze` - API manifest (`api_manifest.py`) when `pefile`/`capstone` are
   installed, machine region profile (`region_check.py`) otherwise.
2. `private-iat` - `private_iat.py` (needs `private_iat_stub.cpp` or a
   prebuilt `build\private_iat_stub.obj`).
3. `inflate` - `inflate_sections.py`: stub injection, decoy sections, NXIT
   import protection, NXRS resource protection, CFG rebuild, IAT split.
4. `post` - `umbra_post.py`: LZMA re-encoding, guard slot arming, NXIC
   integrity table, fake sections.

Stub runtime configuration is written into the stub slot area:
bit 0 = enforce the decision engine, bit 1 = refuse outside Korea
(`--korean-gate`).

## Notes

- `stub\third-party\lzma` is the public-domain LZMA SDK; its notice is kept.
- `--lzma` only re-encodes a decoy when the packed payload fits in the
  section; random decoy payloads rarely compress.
- The stub slot area starts at `stub_entry + 0x3F4`; `build_stub.py` refuses
  a blob whose entry body reaches it.
