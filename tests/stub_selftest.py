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
    return {name: os.path.join(WORK, name + ".exe")
            for name in ("hello", "bare64", "gate_test", "clr_test",
                         "decision_test")}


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

    packed = protect(bins["bare64"], "bare64_light", PROFILES[0][1])
    code, _ = run_exe(packed)
    ok &= record("bare64 light", "exit 16", code, code == 16)

    if dotnet:
        packed = protect(dotnet, "hello_net_light", PROFILES[0][1])
        code, out = run_exe(packed)
        ok &= record("hello .NET light (CLR/JIT threads)", "exit 0", code,
                     code == 0)
        ok &= record("hello .NET light output", "hello .NET", out.strip(),
                     "hello .NET" in out)
    else:
        record("hello .NET light", "csc.exe present", "skipped", False)

    for harness in ("gate_test", "clr_test", "decision_test"):
        code, out = run_exe(bins[harness])
        for line in out.splitlines():
            if line.startswith(("PASS ", "FAIL ")):
                status, _, name = line.partition(" ")
                ok &= record("%s: %s" % (harness, name), "PASS", status,
                             status == "PASS")
        ok &= record("%s exit code" % harness, 0, code, code == 0)

    print("\n| scenario | expected | observed | result |")
    print("|---|---|---|---|")
    for row in ROWS:
        print("| %s | %s | %s | %s |" % row)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
