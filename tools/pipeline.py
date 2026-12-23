
import argparse
import importlib.util
import json
import os
import struct
import subprocess
import sys

import umbra_crypto

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
BUILD = os.path.join(ROOT, "build")
PYTHON = sys.executable or "python"

MACHINES = {0x8664: "x64", 0x14C: "x86"}


def log(message=""):
    print(message, flush=True)


def hex_key(key):
    return "0x" + umbra_crypto.key_hex(key)


def parse_int(text, base=16):
    return int(text, 0) if base == 0 else int(text, base)


def pe_machine(path):
    with open(path, "rb") as handle:
        head = handle.read(0x40)
        if len(head) < 0x40 or head[:2] != b"MZ":
            raise ValueError("%s is not a PE file" % path)
        offset = struct.unpack_from("<I", head, 0x3C)[0]
        handle.seek(offset)
        nt = handle.read(6)
        if len(nt) < 6 or nt[:4] != b"PE\0\0":
            raise ValueError("%s is not a PE file" % path)
        return struct.unpack_from("<H", nt, 4)[0]


def module_available(name):
    return importlib.util.find_spec(name) is not None


def parse_args(argv):
    ap = argparse.ArgumentParser(
        prog="pipeline.py",
        description="Umbra protection pipeline driver")
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--import-protect", action="store_true")
    ap.add_argument("--resource-protect", action="store_true")
    ap.add_argument("--resource-tree", action="store_true")
    ap.add_argument("--private-iat", action="store_true")
    ap.add_argument("--lzma", action="store_true")
    ap.add_argument("--decoys", type=int, default=8)
    ap.add_argument("--seed", default=None)
    ap.add_argument("--stub", default=None)
    ap.add_argument("--stub-entry", default=None)
    ap.add_argument("--stub-tls-entry", default=None)
    ap.add_argument("--stub-config", default=None,
                    help="stub config bits (bit0 = enforce, bit1 = region gate)")
    ap.add_argument("--cfg-policy", default="remap",
                    choices=("remap", "preserve", "strict"))
    ap.add_argument("--allow-tls", action="store_true")
    ap.add_argument("--integrity", action="store_true")
    ap.add_argument("--korean-gate", action="store_true")
    ap.add_argument("--log-only", action="store_true",
                    help="keep dynamic checks log-only (default: enforce)")
    ap.add_argument("--fake-sections", type=int, default=0)
    ap.add_argument("--guard", action="store_true")
    ap.add_argument("--keep-crt", action="store_true")
    ap.add_argument("--scrub-delay", action="store_true")
    ap.add_argument("--analyze", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if args.resource_tree:
        args.resource_protect = True
    if args.decoys < 0:
        ap.error("--decoys must be >= 0")
    if args.fake_sections < 0:
        ap.error("--fake-sections must be >= 0")
    if args.allow_tls and not args.stub_tls_entry:
        ap.error("--allow-tls requires --stub-tls-entry")
    return args


def resolve_stub(args, arch):
    path = args.stub or os.path.join(BUILD, "stub", arch, "stub.bin")
    entry = None
    symbols = {}
    meta = os.path.splitext(path)[0] + "_meta.txt"
    if os.path.exists(meta):
        with open(meta) as handle:
            lines = [line.strip() for line in handle if line.strip()]
        if lines:
            entry = int(lines[0].split()[0], 16)
            for line in lines[1:]:
                name, sep, value = line.partition("=")
                if sep:
                    symbols[name.strip()] = int(value, 0)
    if args.stub_entry is not None:
        entry = parse_int(args.stub_entry)
    return os.path.abspath(path), entry, symbols


def tool(name):
    return os.path.join(TOOLS, name)


def stage(name, argv, note=""):
    return {"name": name, "argv": argv, "note": note}


def build_stages(args, arch, stub, stub_entry, stub_symbols, key):
    stages = []
    if args.analyze:
        if module_available("pefile") and module_available("capstone"):
            stages.append(stage(
                "analyze-apis",
                [PYTHON, tool("api_manifest.py"), args.input,
                 "--json", os.path.join(BUILD, "analysis.json")],
                "API manifest"))
        stages.append(stage(
            "analyze-region",
            [PYTHON, tool("region_check.py"), "--json"],
            "machine region profile"))

    current = args.input
    work = os.path.join(BUILD, "pipeline", umbra_crypto.key_hex(key)[:8])
    os.makedirs(work, exist_ok=True)
    stem = os.path.splitext(os.path.basename(args.input))[0]

    def next_path(tag):
        return os.path.join(work, "%s_%s.exe" % (stem, tag))

    if args.private_iat:
        out = next_path("piat")
        argv = [PYTHON, tool("private_iat.py"), current, out,
                "--seed", hex_key(key),
                "--table-json", os.path.join(work, "private_iat.json")]
        obj = os.path.join(BUILD, "private_iat_stub.obj")
        if os.path.exists(obj):
            argv += ["--obj", obj]
        stages.append(stage("private-iat", argv, "private IAT with per-slot keys"))
        current = out

    post_needed = args.integrity or args.guard or args.lzma or args.fake_sections
    packed = args.output if not post_needed else next_path("packed")

    argv = [PYTHON, tool("inflate_sections.py"), current, packed,
            str(args.decoys), hex_key(key),
            "--stub", stub,
            "--stub-entry", hex(stub_entry) if stub_entry is not None else "0x0",
            "--cfg-policy", args.cfg_policy]
    fp_path = os.path.join(os.path.dirname(stub), "fp.json")
    if os.path.exists(fp_path):
        argv += ["--fp", fp_path]
    if args.import_protect:
        argv.append("--import-protect")
    if args.resource_protect:
        argv.append("--resource-protect")
    if args.stub_tls_entry is not None:
        argv += ["--stub-tls-entry", hex(parse_int(args.stub_tls_entry))]
    if "checkpoint_thread" in stub_symbols:
        delta = stub_symbols["checkpoint_thread"]
        argv += ["--thread-start",
                 "stub+0x%X" % delta if delta >= 0 else "stub-0x%X" % -delta]
    if args.allow_tls:
        argv.append("--allow-tls")
    if args.keep_crt:
        argv.append("--keep-crt")
    if args.scrub_delay:
        argv.append("--scrub-delay")
    # bit 0 = enforce the decision engine (default; --log-only clears it),
    # bit 1 = region gate.  An explicit --stub-config is the base value.
    config = int(args.stub_config, 0) if args.stub_config else 1
    if args.korean_gate:
        config |= 2
    if args.log_only:
        config &= ~1
    argv += ["--stub-config", hex(config)]
    stages.append(stage("inflate", argv, "inject stub and decoy sections"))
    current = packed

    if post_needed:
        argv = [PYTHON, tool("umbra_post.py"), current, args.output,
                "--stub-entry",
                hex(stub_entry) if stub_entry is not None else "0x0",
                "--seed", hex_key(key)]
        if os.path.exists(fp_path):
            argv += ["--fp", fp_path]
        if "bss_off" in stub_symbols and "bss_size" in stub_symbols:
            argv += ["--stub-bss", "0x%X:0x%X" % (stub_symbols["bss_off"],
                                                 stub_symbols["bss_size"])]
        if args.lzma:
            argv.append("--lzma")
        if args.integrity:
            argv.append("--integrity")
        if args.guard:
            argv.append("--guard")
        if args.fake_sections:
            argv += ["--fake-sections", str(args.fake_sections)]
        stages.append(stage("post", argv, "integrity, guard, lzma, fake sections"))
    return stages


def summary(args, arch, stub, stub_entry, key, stages):
    return {
        "input": os.path.abspath(args.input),
        "output": os.path.abspath(args.output),
        "arch": arch,
        "seed": hex_key(key),
        "stub": stub,
        "stub_entry": hex(stub_entry) if stub_entry is not None else None,
        "options": {
            "import_protect": args.import_protect,
            "resource_protect": args.resource_protect,
            "resource_tree": args.resource_tree,
            "private_iat": args.private_iat,
            "lzma": args.lzma,
            "decoys": args.decoys,
            "cfg_policy": args.cfg_policy,
            "allow_tls": args.allow_tls,
            "stub_tls_entry": args.stub_tls_entry,
            "stub_config": args.stub_config,
            "integrity": args.integrity,
            "korean_gate": args.korean_gate,
            "log_only": args.log_only,
            "fake_sections": args.fake_sections,
            "guard": args.guard,
            "keep_crt": args.keep_crt,
            "scrub_delay": args.scrub_delay,
            "analyze": args.analyze,
        },
        "stages": [
            {"name": item["name"],
             "command": [os.path.basename(item["argv"][0])] + item["argv"][1:],
             "note": item["note"]}
            for item in stages
        ],
    }


def run_stages(stages, verbose):
    total = len(stages)
    for index, item in enumerate(stages, 1):
        log("[%d/%d] %s%s" % (index, total, item["name"],
                             (" - " + item["note"]) if item["note"] else ""))
        if verbose:
            log("      " + subprocess.list2cmdline(item["argv"]))
        result = subprocess.run(item["argv"])
        if result.returncode != 0:
            log("error: stage '%s' failed (exit %d)" %
                (item["name"], result.returncode))
            return result.returncode
    return 0


def main(argv):
    args = parse_args(argv)
    if not os.path.exists(args.input):
        log("error: input not found: %s" % args.input)
        return 1
    if os.path.abspath(args.input) == os.path.abspath(args.output):
        log("error: input and output are the same file")
        return 1
    try:
        machine = pe_machine(args.input)
    except ValueError as exc:
        log("error: %s" % exc)
        return 1
    arch = MACHINES.get(machine)
    if arch is None:
        log("error: unsupported machine 0x%04X" % machine)
        return 1
    seed = (umbra_crypto.parse_key(args.seed) if args.seed
            else os.urandom(32))
    stub, stub_entry, stub_symbols = resolve_stub(args, arch)
    stages = build_stages(args, arch, stub, stub_entry, stub_symbols, seed)
    data = summary(args, arch, stub, stub_entry, seed, stages)

    if args.dry_run:
        log("Umbra pipeline dry run (%s, seed %s)" % (arch, hex_key(seed)))
        for index, item in enumerate(stages, 1):
            log("[%d/%d] %s" % (index, len(stages), item["name"]))
            log("      " + subprocess.list2cmdline(item["argv"]))
        log("")
        log(json.dumps(data, indent=2))
        return 0

    if stub_entry is None:
        log("error: stub entry unknown: pass --stub-entry or build the stub")
        return 1
    if not os.path.exists(stub):
        log("error: stub not found: %s (run build.py)" % stub)
        return 1
    if args.private_iat and not os.path.exists(
            os.path.join(TOOLS, "private_iat_stub.cpp")) and not os.path.exists(
            os.path.join(BUILD, "private_iat_stub.obj")):
        log("error: --private-iat needs tools\\private_iat_stub.cpp "
            "or build\\private_iat_stub.obj")
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)

    log("Umbra pipeline (%s, seed %s)" % (arch, hex_key(seed)))
    code = run_stages(stages, args.verbose)
    if code != 0:
        return code
    size = os.path.getsize(args.output)
    log("")
    log("output: %s (%d bytes)" % (args.output, size))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
