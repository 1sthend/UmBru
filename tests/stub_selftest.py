#!/usr/bin/env python3
"""Stub self-test: heuristics plus end-to-end protected fixtures.

Builds the small fixtures in tests\\fixtures with the MSVC environment
(imported from build.py), protects them with the built umbra.exe under the
light/medium/max profiles and runs the results.  Also compiles the two
unit harnesses that include the stub sources directly:

  * gate_test.cpp - anti_vm combination gating (core/RAM, screen, input
    only count when at least two agree);
  * clr_test.cpp  - anti_debug CLR/JIT thread exclusion by module name.

Prints a scenario table and exits non-zero if any expectation fails.
Run from the repository root: python tests\\stub_selftest.py
"""

import glob
import os
import shutil
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import build  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")
WORK = os.path.join(ROOT, "build", "selftest")
STUB = os.path.join(ROOT, "stub")
UMBRA = os.path.join(ROOT, "build", "umbra.exe")
SEED = "1234ABCD"

PROFILES = [
    ("light", ["--decoys", "2"]),
    ("medium", ["--import-protect", "--resource-protect", "--decoys", "4"]),
    ("max", ["--import-protect", "--resource-protect", "--integrity",
             "--guard", "--lzma", "--fake-sections", "2", "--decoys", "8"]),
]

ROWS = []


def record(scenario, expected, observed, ok):
    ROWS.append((scenario, expected, str(observed), "PASS" if ok else "FAIL"))
    print("%s %s (expected %s, got %s)" %
          ("PASS" if ok else "FAIL", scenario, expected, observed))
    return ok


def tool(env, name):
    found = shutil.which(name, path=env.get("PATH"))
    if not found:
        raise SystemExit("%s not found in the MSVC environment" % name)
    return found


def compile_all(env):
    os.makedirs(WORK, exist_ok=True)
    cl = tool(env, "cl")

    def run(argv):
        subprocess.run([cl, "/nologo"] + argv, env=env, cwd=WORK,
                       check=True, capture_output=True)

    run([os.path.join(FIXTURES, "hello.c"), "/Fe:hello.exe"])
    run(["/GS-", os.path.join(FIXTURES, "bare64.c"), "/Fe:bare64.exe",
         "/link", "/entry:entry", "/subsystem:console", "/nodefaultlib",
         "kernel32.lib"])
    run(["/EHsc", "/I" + STUB, os.path.join(FIXTURES, "gate_test.cpp"),
         "/Fe:gate_test.exe"])
    run(["/EHsc", "/I" + STUB, os.path.join(FIXTURES, "clr_test.cpp"),
         "/Fe:clr_test.exe"])
    run(["/EHsc", "/I" + STUB, os.path.join(FIXTURES, "decision_test.cpp"),
         "/Fe:decision_test.exe"])
    run(["/EHsc", os.path.join(ROOT, "tests", "guard_test_wx.cpp"),
         "/Fe:guard_test_wx.exe"])
    run(["/EHsc", "/I" + STUB, os.path.join(FIXTURES, "edr_test.cpp"),
         "/Fe:edr_test.exe"])
    return {name: os.path.join(WORK, name + ".exe")
            for name in ("hello", "bare64", "gate_test", "clr_test",
                         "decision_test", "guard_test_wx", "edr_test")}


def compile_dotnet():
    source = os.path.join(FIXTURES, "hello_net.cs")
    exe = os.path.join(WORK, "hello_net.exe")
    compilers = glob.glob(os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe"))
    if not compilers:
        return None
    subprocess.run([compilers[0], "/nologo", "/out:" + exe, source],
                   check=True, capture_output=True)
    return exe


def compile_x86(env):
    os.makedirs(WORK, exist_ok=True)
    cl = tool(env, "cl")
    subprocess.run([cl, "/nologo", os.path.join(FIXTURES, "hello32.c"),
                    "/Fe:hello32.exe"], env=env, cwd=WORK, check=True,
                   capture_output=True)
    return os.path.join(WORK, "hello32.exe")


def run_exe(path, timeout=120):
    proc = subprocess.run([path], capture_output=True, text=True,
                          errors="replace", stdin=subprocess.DEVNULL,
                          timeout=timeout)
    return proc.returncode, proc.stdout


def protect(source, name, options):
    output = os.path.join(WORK, name + ".protected.exe")
    subprocess.run([UMBRA, source, output, "--seed", SEED] + options,
                   check=True, capture_output=True, text=True)
    return output


def nxic_context(path):
    """Protected image plus its stub section and stub entry offset."""
    tools = os.path.join(ROOT, "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    import umbra_post
    with open(path, "rb") as handle:
        data = bytearray(handle.read())
    with open(os.path.join(ROOT, "build", "stub", "x64", "stub_meta.txt")) as f:
        entry = int(f.readline().split()[0], 16)
    pe = umbra_post.pe_tools.parse(data)
    stub = umbra_post.find_stub(pe, entry)
    if stub is None:
        raise SystemExit("no stub section in %s" % path)
    return umbra_post, pe, data, stub, entry


def save(path, data):
    with open(path, "wb") as handle:
        handle.write(data)


def zero_nxic_slot(path):
    """Zero STUB_NXIC_SLOT in a protected image (simulates a stripped NXIC)."""
    up, _, data, stub, entry = nxic_context(path)
    up.set_slot(data, stub["rp"] + entry, 0x404, 0)
    save(path, data)


def zero_nxic_count(path):
    """Set the NXIC header count to 0, keeping magic/key/version intact."""
    up, pe, data, stub, entry = nxic_context(path)
    rva = up.slot_codec.get_slot(data, stub["rp"] + entry, 0x404)
    off = up.pe_tools.rva_to_off(pe, rva, up.integrity_tool.NXIC_HEADER_SIZE)
    struct.pack_into("<I", data, off + 8, 0)
    save(path, data)


def main():
    if not os.path.exists(UMBRA):
        raise SystemExit("build\\umbra.exe missing - run python build.py first")
    env = build.vc_env("x64")
    bins = compile_all(env)
    dotnet = compile_dotnet()
    ok = True

    base_exit, _ = run_exe(bins["hello"])
    ok &= record("hello baseline", "exit 0", base_exit, base_exit == 0)
    base_exit, _ = run_exe(bins["bare64"])
    ok &= record("bare64 baseline", "exit 16", base_exit, base_exit == 16)

    for profile, options in PROFILES:
        packed = protect(bins["hello"], "hello_" + profile, options)
        code, out = run_exe(packed)
        ok &= record("hello %s" % profile, "exit 0", code, code == 0)
        ok &= record("hello %s output" % profile, "hello", out.strip(),
                     "hello" in out)
        if profile == "max":
            zeroed = os.path.join(WORK, "hello_max_zero_nxic.exe")
            shutil.copyfile(packed, zeroed)
            zero_nxic_slot(zeroed)
            code, _ = run_exe(zeroed)
            ok &= record("hello max zeroed NXIC (enforce)",
                         "exit 0xC0000002", "exit 0x%08X" % (code & 0xFFFFFFFF),
                         (code & 0xFFFFFFFF) == 0xC0000002)
            count0 = os.path.join(WORK, "hello_max_nxic_count0.exe")
            shutil.copyfile(packed, count0)
            zero_nxic_count(count0)
            code, _ = run_exe(count0)
            ok &= record("hello max NXIC count=0 (self-hash)",
                         "exit 0xC0000002", "exit 0x%08X" % (code & 0xFFFFFFFF),
                         (code & 0xFFFFFFFF) == 0xC0000002)

    logged = protect(bins["hello"], "hello_integrity_logonly",
                     ["--integrity", "--log-only", "--decoys", "2"])
    zero_nxic_slot(logged)
    code, _ = run_exe(logged)
    ok &= record("hello zeroed NXIC (log-only)", "exit 0", code, code == 0)

    packed = protect(bins["bare64"], "bare64_light", PROFILES[0][1])
    code, _ = run_exe(packed)
    ok &= record("bare64 light", "exit 16", code, code == 16)

    # x86: the checkpoint thread is started on 32-bit too.  hello32 sleeps
    # past the first checkpoint tick and exits 7; --integrity also covers the
    # absolute-fixup pages excluded from NXIC on x86.
    env86 = build.vc_env("x86")
    hello32 = compile_x86(env86)
    packed = protect(hello32, "hello32_integrity",
                     ["--integrity", "--decoys", "2"])
    code, out = run_exe(packed)
    ok &= record("hello32 x86 integrity", "exit 7", code, code == 7)
    ok &= record("hello32 x86 output", "hello", out.strip(), "hello" in out)

    def build_probe(define):
        saved = build.STUB_FLAGS
        build.STUB_FLAGS = saved + ["/D" + define]
        try:
            build.build_stub("x86", env86)
        finally:
            build.STUB_FLAGS = saved

    try:
        build_probe("DE_TEST_FORCE_HARD")
        packed = protect(hello32, "hello32_force_hard", ["--decoys", "2"])
        code, _ = run_exe(packed)
        ok &= record("forced hard signal refuses at startup",
                     "exit 0xC0000002", "exit 0x%08X" % (code & 0xFFFFFFFF),
                     code == 0xC0000002)
        build_probe("CP_TEST_PROBE")
        packed = protect(hello32, "hello32_cp_probe", ["--decoys", "2"])
        code, _ = run_exe(packed)
        ok &= record("x86 checkpoint probe", "exit 0xC0DE0001",
                     "exit 0x%08X" % (code & 0xFFFFFFFF),
                     code == 0xC0DE0001)
    finally:
        build.build_stub("x86", env86)

    if dotnet:
        packed = protect(dotnet, "hello_net_light", PROFILES[0][1])
        code, out = run_exe(packed)
        ok &= record("hello .NET light (CLR/JIT threads)", "exit 0", code,
                     code == 0)
        ok &= record("hello .NET light output", "hello .NET", out.strip(),
                     "hello .NET" in out)
    else:
        record("hello .NET light", "csc.exe present", "skipped", False)

    for harness in ("gate_test", "clr_test", "decision_test", "edr_test"):
        code, out = run_exe(bins[harness])
        for line in out.splitlines():
            if line.startswith(("PASS ", "FAIL ")):
                status, _, name = line.partition(" ")
                ok &= record("%s: %s" % (harness, name), "PASS", status,
                             status == "PASS")
        ok &= record("%s exit code" % harness, 0, code, code == 0)

    code, _ = run_exe(bins["guard_test_wx"])
    ok &= record("guard_test_wx (W^X, rearm, linger)", "exit 0", code, code == 0)

    print("\n| scenario | expected | observed | result |")
    print("|---|---|---|---|")
    for row in ROWS:
        print("| %s | %s | %s | %s |" % row)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
