# Tools

The `tools\` directory holds the Python side of Umbra: the pipeline driver,
the PE transformations it runs, and the shared modules they build on.  All
scripts are plain Python 3 with no third-party requirement unless noted.

## Entry points

| Tool | Role |
|---|---|
| `pipeline.py` | Stage driver used by `umbra.exe` and directly: analyze, private IAT, inflate (stub/decoy/NXIT/NXRS), post (LZMA/guard/NXIC/fake sections). Its argparse options come from `option_schema.py`. |
| `inflate_sections.py` | Injects the stub and decoy sections, protects imports/resources, rebuilds CFG/load-config, splits the IAT, rewrites TLS, and grows the headers. CLI is argparse-based. |
| `umbra_post.py` | Post-processing: LZMA re-encoding, guard slot arming, NXIC integrity table, fake sections. |

## PE transformation tools

| Tool | Role |
|---|---|
| `import_protect.py` | NXIT import protection: hashes DLL/function names, builds the side table and encrypted DLL pool, scrubs import descriptors, and strips IAT relocations. |
| `resource_protect.py` | NXRS resource protection: walks the resource tree, encrypts leaf payloads, and appends the side table. |
| `private_iat.py` | Builds a private IAT (`.piat`) with per-slot keys from a stub object, optionally chaining TLS. |
| `api_manifest.py` | Optional API analysis of the input (requires `pefile` and `capstone`). |
| `region_check.py` | Machine-region profile used by the analyze stage; also emits a JSON record. |
| `fingerprint.py` | Generates the per-build fingerprint constants (`fp.json`) shared by the stub and the packer. |
| `slot_codec.py` | Encodes/decodes the stub slot block (`0x3F8..0x43F`). |
| `umbra_crypto.py` | ChaCha20, SHA-256, HMAC-SHA256 and key parsing for the tools. |
| `lzma_sections.py` | LZMA helpers for decoy section payloads. |
| `integrity_tool.py` | Builds NXIC integrity tables. |
| `make_payload.py` | Generates `payload.h` for the dropper (ChaCha20 key/nonce per build). |

## Shared modules

| Module | Role |
|---|---|
| `pe_common.py` | One PE wrapper (`PE`, `PeError`, `ProtectError`), `u16`/`u32`/`u64`/`align`, `parse_imports`, `append_section`, `update_checksum`, `strip_iat_relocs`. Imported by `import_protect.py`, `private_iat.py`, `resource_protect.py` and `inflate_sections.py`. |
| `option_schema.py` | Single source of truth for the CLI options. `gen_options.py` renders `src\option_schema.h`, `docs\cli.md` and the README tables; `pipeline.py` builds its argparse parser from it. |

## Generated files

```
python tools\gen_options.py           regenerate the header/docs/README tables
python tools\gen_options.py --check   fail if any generated file is stale
```

`src\option_schema.h` and `src\option_defaults.h` are generated from
`option_schema.py`; do not edit them by hand.  The option tables in the four READMEs live between
`<!-- options:begin -->` and `<!-- options:end -->` markers.

## Tests

`tests\stub_selftest.py` builds the fixtures, protects them with the light,
medium and max profiles, runs the results, and compiles the anti-VM,
anti-debug/CLR and decision-engine harnesses.  `import_protect.py`,
`private_iat.py` and `resource_protect.py` also keep `self_test` entry points
for their own round-trip checks.
