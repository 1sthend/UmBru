#!/usr/bin/env python3
"""Per-module startup cost of the Umbra stub.

Builds a profiling stub (``/DUMBRA_PROFILE``), protects a tiny CLI payload,
runs the protected binary under a minimal debugger and collects the
``module=<tsc cycles>`` lines the stub emits through ``OutputDebugStringA``.
Short CLI runs are dominated by this fixed startup work, so the table shows
where the cycles go.

Run from the repository root: python bench\\profile_startup.py
"""

import ctypes
import os
import statistics
import subprocess
import sys
import time
from ctypes import wintypes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
BUILD = os.path.join(ROOT, "build")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
DOCS = os.path.join(ROOT, "docs", "bench")
UMBRA = os.path.join(BUILD, "umbra.exe")
SEED = "1234ABCD"
RUNS = 5

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

DEBUG_ONLY_THIS_PROCESS = 0x2
CREATE_NEW_CONSOLE = 0x10
DBG_CONTINUE = 0x00010001
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_DEBUG_EVENT = 1
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_PROCESS_DEBUG_EVENT = 5
OUTPUT_DEBUG_STRING_EVENT = 8


class STARTUPINFOA(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD),
                ("lpReserved", wintypes.LPSTR),
                ("lpDesktop", wintypes.LPSTR),
                ("lpTitle", wintypes.LPSTR),
                ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD),
                ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", wintypes.HANDLE),
                ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE),
                ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD),
                ("dwThreadId", wintypes.DWORD)]


class OUTPUT_DEBUG_STRING_INFO(ctypes.Structure):
    _fields_ = [("lpDebugStringData", ctypes.c_void_p),
                ("fUnicode", wintypes.WORD),
                ("nDebugStringLength", wintypes.WORD)]


class CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("hFile", wintypes.HANDLE),
                ("hProcess", wintypes.HANDLE),
                ("hThread", wintypes.HANDLE),
                ("lpBaseOfImage", ctypes.c_void_p),
                ("dwDebugInfoFileOffset", wintypes.DWORD),
                ("nDebugInfoSize", wintypes.DWORD),
                ("lpThreadLocalBase", ctypes.c_void_p),
                ("lpStartAddress", ctypes.c_void_p),
                ("lpImageName", ctypes.c_void_p),
                ("fUnicode", wintypes.WORD)]


class DEBUG_EVENT_UNION(ctypes.Union):
    _fields_ = [("DebugString", OUTPUT_DEBUG_STRING_INFO),
                ("CreateProcessInfo", CREATE_PROCESS_DEBUG_INFO),
                ("ExitProcess", wintypes.DWORD),
                ("pad", ctypes.c_byte * 160)]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [("dwDebugEventCode", wintypes.DWORD),
                ("dwProcessId", wintypes.DWORD),
                ("dwThreadId", wintypes.DWORD),
                ("u", DEBUG_EVENT_UNION)]


kernel32.CreateProcessA.argtypes = [
    wintypes.LPCSTR, wintypes.LPSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCSTR,
    ctypes.POINTER(STARTUPINFOA), ctypes.POINTER(PROCESS_INFORMATION)]
kernel32.CreateProcessA.restype = wintypes.BOOL
kernel32.WaitForDebugEvent.argtypes = [ctypes.POINTER(DEBUG_EVENT),
                                      wintypes.DWORD]
kernel32.ContinueDebugEvent.argtypes = [wintypes.DWORD, wintypes.DWORD,
                                        wintypes.DWORD]
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t)]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]


def run_capture(path, timeout_s=30):
    """Run ``path`` as a debuggee; return (exit code, debug strings)."""
    si = STARTUPINFOA()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()
    cmdline = ctypes.create_string_buffer(path.encode("mbcs"))
    ok = kernel32.CreateProcessA(
        None, cmdline, None, None, False,
        DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE, None,
        ROOT.encode("mbcs"), ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())

    lines = []
    hprocess = pi.hProcess
    exit_code = None
    deadline = time.time() + timeout_s
    event = DEBUG_EVENT()
    try:
        while time.time() < deadline:
            left = max(1, int((deadline - time.time()) * 1000))
            if not kernel32.WaitForDebugEvent(ctypes.byref(event), left):
                break
            code = event.dwDebugEventCode
            status = DBG_CONTINUE
            if code == CREATE_PROCESS_DEBUG_EVENT:
                hprocess = event.u.CreateProcessInfo.hProcess
            elif code == OUTPUT_DEBUG_STRING_EVENT:
                info = event.u.DebugString
                size = info.nDebugStringLength
                raw = ctypes.create_string_buffer(size + 2)
                read = ctypes.c_size_t(0)
                if kernel32.ReadProcessMemory(
                        hprocess, info.lpDebugStringData, raw, size,
                        ctypes.byref(read)) and read.value:
                    data = raw.raw[:read.value]
                    if info.fUnicode:
                        text = data.decode("utf-16-le", "replace")
                    else:
                        text = data.decode("mbcs", "replace")
                    lines.append(text.rstrip("\0"))
            elif code == EXCEPTION_DEBUG_EVENT:
                status = DBG_EXCEPTION_NOT_HANDLED
            elif code == EXIT_PROCESS_DEBUG_EVENT:
                exit_code = event.u.ExitProcess
                kernel32.ContinueDebugEvent(event.dwProcessId, event.dwThreadId,
                                            status)
                break
            kernel32.ContinueDebugEvent(event.dwProcessId, event.dwThreadId,
                                        status)
    finally:
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(pi.hProcess)
    return exit_code, lines


def find_cl(env):
    import shutil
    found = shutil.which("cl", path=env.get("PATH"))
    if not found:
        raise SystemExit("cl not found in the MSVC environment")
    return found


def compile_fixtures(env):
    out = os.path.join(BUILD, "profile")
    os.makedirs(out, exist_ok=True)
    cl = find_cl(env)
    hello = os.path.join(out, "hello.exe")
    cal = os.path.join(out, "tsc_cal.exe")
    subprocess.run([cl, "/O2", "/nologo",
                    os.path.join(FIXTURES, "hello.c"), "/Fe:" + hello],
                   env=env, cwd=out, check=True, capture_output=True)
    subprocess.run([cl, "/O2", "/nologo",
                    os.path.join(FIXTURES, "tsc_cal.c"), "/Fe:" + cal],
                   env=env, cwd=out, check=True, capture_output=True)
    return hello, cal


def build_profile_stub(env):
    import build as buildmod
    saved_build = buildmod.BUILD
    saved_flags = list(buildmod.STUB_FLAGS)
    buildmod.BUILD = os.path.join(BUILD, "profile")
    buildmod.STUB_FLAGS = saved_flags + ["/DUMBRA_PROFILE"]
    try:
        buildmod.build_stub("x64", env)
    finally:
        buildmod.BUILD = saved_build
        buildmod.STUB_FLAGS = saved_flags
    stub_dir = os.path.join(BUILD, "profile", "stub", "x64")
    with open(os.path.join(stub_dir, "stub_meta.txt")) as fh:
        entry = fh.readline().strip()
    return os.path.join(stub_dir, "stub.bin"), entry


def run_runs(path, runs=5):
    times = []
    codes = []
    for _ in range(runs):
        start = time.perf_counter()
        proc = subprocess.run([path], capture_output=True,
                              stdin=subprocess.DEVNULL)
        times.append((time.perf_counter() - start) * 1000.0)
        codes.append(proc.returncode)
    return statistics.median(times), codes


def parse_profile(lines):
    values = {}
    for line in lines:
        if "=" not in line:
            continue
        tag, _, raw = line.partition("=")
        try:
            values[tag] = int(raw, 16)
        except ValueError:
            pass
    return values


def tsc_hz(cal):
    out = subprocess.run([cal], capture_output=True, text=True,
                         stdin=subprocess.DEVNULL)
    return float(out.stdout.strip() or 3e9)


def main():
    if not os.path.exists(UMBRA):
        raise SystemExit("build\\umbra.exe missing - run python build.py first")

    import build as buildmod
    env = buildmod.vc_env("x64")
    hello, cal = compile_fixtures(env)
    stub, entry = build_profile_stub(env)

    packed = os.path.join(BUILD, "profile", "hello_profile.exe")
    subprocess.run([UMBRA, hello, packed, "--seed", SEED, "--decoys", "2",
                    "--stub", stub, "--stub-entry", entry],
                   check=True, capture_output=True)

    hz = tsc_hz(cal)
    base_ms, _ = run_runs(hello)
    packed_ms, _ = run_runs(packed)

    samples = []
    for _ in range(RUNS):
        exit_code, lines = run_capture(packed)
        if exit_code != 0:
            raise SystemExit("profiled binary failed (exit %s)" % exit_code)
        values = parse_profile(lines)
        if not values:
            raise SystemExit("no profile lines captured from the stub")
        samples.append(values)

    tags = []
    for sample in samples:
        for tag in sample:
            if tag not in tags and tag != "extended_total":
                tags.append(tag)
    tags.sort(key=lambda tag: -statistics.median(
        [s.get(tag, 0) for s in samples]))

    total = statistics.median([s.get("extended_total", 0) for s in samples])
    rows = []
    for tag in tags:
        cycles = statistics.median([s.get(tag, 0) for s in samples])
        share = 100.0 * cycles / total if total else 0.0
        rows.append((tag, cycles, share, cycles / hz * 1e6))

    print("short CLI: %s" % os.path.basename(hello))
    print("baseline %.2f ms -> protected %.2f ms (median of %d)" %
          (base_ms, packed_ms, RUNS))
    print("extended layer total: %d cycles (%.1f us)" %
          (total, total / hz * 1e6))
    print()
    print("| module | cycles | share | est. us |")
    print("|---|---|---|---|")
    for tag, cycles, share, us in rows:
        print("| %s | %d | %.1f%% | %.1f |" % (tag, cycles, share, us))

    os.makedirs(DOCS, exist_ok=True)
    path = os.path.join(DOCS, "STARTUP.md")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# Umbra stub startup profile\n\n")
        fh.write("Per-module cost of the stub's extended layer on a short CLI "
                 "payload (`tests\\fixtures\\hello.c`), captured with "
                 "`bench\\profile_startup.py` from a `/DUMBRA_PROFILE` stub "
                 "build through `OutputDebugStringA` (median of %d runs, TSC "
                 "cycles). The extended layer is fixed startup cost: it runs "
                 "before the payload entry point and dominates short CLI "
                 "runs.\n\n" % RUNS)
        fh.write("Baseline `hello.exe` %.2f ms -> protected %.2f ms "
                 "(median of %d runs). Extended layer total: %d cycles "
                 "(%.1f us at %.2f GHz TSC).\n\n" %
                 (base_ms, packed_ms, RUNS, total, total / hz * 1e6,
                  hz / 1e9))
        fh.write("| module | cycles | share | est. us |\n")
        fh.write("|---|---|---|---|\n")
        for tag, cycles, share, us in rows:
            fh.write("| %s | %d | %.1f%% | %.1f |\n" %
                     (tag, cycles, share, us))
        fh.write("\n")
    print("\nwrote %s" % path)


if __name__ == "__main__":
    sys.exit(main())
