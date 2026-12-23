#!/usr/bin/env python3
"""Umbra protection benchmark on real Windows binaries.

Targets: Sysinternals CLI tools (strings64, handle64, procdump64), a .NET
hello-world (compiled with the in-box csc) and a minimal Win32 GUI window
(timed until its first window appears, then terminated).

For every target:
  * baseline runtime - 5 runs of the original binary, wall time in ms;
  * protect with Umbra under the light / medium / max profiles,
    recording protection time and output size;
  * protected runtime - 5 runs of the protected binary;
  * deltas and a composite protection score:
        score = option_count + size_ratio + runtime_delta_ratio

Writes docs/bench/results.csv.  Sysinternals targets are downloaded
separately:

  https://download.sysinternals.com/files/Strings.zip   -> bench/Strings
  https://download.sysinternals.com/files/Handle.zip    -> bench/Handle
  https://download.sysinternals.com/files/Procdump.zip  -> bench/Procdump

Run from the repository root: python bench\\bench.py
"""

import csv
import ctypes
import glob
import os
import shutil
import statistics
import subprocess
import sys
import time
from ctypes import wintypes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "bench")
OUT = os.path.join(BENCH, "out")
DOCS = os.path.join(ROOT, "docs", "bench")
UMBRA = os.path.join(ROOT, "build", "umbra.exe")
DOTNET_DIR = os.path.join(BENCH, "DotNet")

RUNS = 5
SEED = "1234ABCD"
GUI_TIMEOUT = 15.0


def build_dotnet_target():
    """Compile the .NET hello target with the in-box C# compiler."""
    os.makedirs(DOTNET_DIR, exist_ok=True)
    exe = os.path.join(DOTNET_DIR, "hello_net.exe")
    if os.path.exists(exe):
        return exe
    source = os.path.join(BENCH, "targets", "hello_net.cs")
    compilers = glob.glob(os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe"))
    compilers += glob.glob(os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "Microsoft.NET", "Framework", "v4.0.30319", "csc.exe"))
    if not compilers:
        raise SystemExit("csc.exe not found - cannot build the .NET target")
    subprocess.run([compilers[0], "/nologo", "/out:" + exe, source],
                   check=True, capture_output=True)
    return exe


def build_gui_target():
    """Compile the minimal Win32 GUI fixture used as the GUI target."""
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    import build

    env = build.vc_env("x64")
    out_dir = os.path.join(ROOT, "build", "bench")
    os.makedirs(out_dir, exist_ok=True)
    exe = os.path.join(out_dir, "gui_probe.exe")
    if os.path.exists(exe):
        return exe
    cl = shutil.which("cl", path=env.get("PATH"))
    subprocess.run([cl, "/O2", "/nologo", "/Fe:" + exe,
                    os.path.join(ROOT, "tests", "fixtures", "gui.c"),
                    "/link", "/SUBSYSTEM:WINDOWS", "user32.lib"],
                   env=env, cwd=out_dir, check=True, capture_output=True)
    return exe


# name, kind, path, args.  "cli" targets are timed until they exit; "gui"
# targets are timed until their first visible top-level window appears and
# are then terminated (a GUI app does not exit on its own).
TARGETS = [
    dict(name="strings64", kind="cli",
         path=os.path.join(BENCH, "Strings", "strings64.exe"),
         args=["-accepteula", "-n", "6",
               os.path.join(ROOT, "tools", "pipeline.py")]),
    dict(name="handle64", kind="cli",
         path=os.path.join(BENCH, "Handle", "handle64.exe"),
         args=["-accepteula", "-?"]),
    dict(name="procdump64", kind="cli",
         path=os.path.join(BENCH, "Procdump", "procdump64.exe"),
         args=["-accepteula"]),
    # .NET images cannot use import/resource protection, so this target uses
    # the same profile names with the PE rewriting options left out.
    dict(name="hello_net", kind="cli", path=None, args=[],
         prepare=build_dotnet_target, profiles=[
             ("light", ["--decoys", "2"]),
             ("medium", ["--decoys", "4"]),
             ("max", ["--integrity", "--guard", "--lzma",
                      "--fake-sections", "2", "--decoys", "8"]),
         ]),
    # Win11 Notepad is a packaged app: starting notepad.exe forwards the file
    # to the already running instance (a new tab, no new window), so the GUI
    # target is a minimal Win32 window fixture instead.
    dict(name="gui_probe", kind="gui", path=None, args=[],
         prepare=build_gui_target),
]


_next = None
_user32 = ctypes.WinDLL("user32", use_last_error=True)
_WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND,
                                 wintypes.LPARAM)
_user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND,
                                             ctypes.POINTER(wintypes.DWORD)]
_user32.IsWindowVisible.argtypes = [wintypes.HWND]


def visible_windows():
    found = []

    def callback(hwnd, _):
        pid = wintypes.DWORD()
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if _user32.IsWindowVisible(hwnd):
            found.append((hwnd, pid.value))
        return True

    _user32.EnumWindows(_WNDENUMPROC(callback), 0)
    return found


def run_gui_runs(path, args):
    """Time launch -> first new visible top-level window, then terminate."""
    times, codes = [], []
    for _ in range(RUNS):
        before = {hwnd for hwnd, _ in visible_windows()}
        start = time.perf_counter()
        proc = subprocess.Popen([path] + args, stdin=subprocess.DEVNULL)
        hit = None
        deadline = start + GUI_TIMEOUT
        while time.perf_counter() < deadline:
            new = [(hwnd, pid) for hwnd, pid in visible_windows()
                   if hwnd not in before]
            if new:
                hit = new[0]
                break
            if proc.poll() is not None:
                break
            time.sleep(0.005)
        times.append((time.perf_counter() - start) * 1000.0)
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
        if hit and hit[1] != proc.pid:
            # a GUI helper window owned by a child: close it too
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           capture_output=True)
        codes.append("gui" if hit else "gui-timeout")
    return statistics.median(times), codes

PROFILES = [
    ("light", ["--decoys", "2"]),
    ("medium", ["--import-protect", "--resource-protect", "--decoys", "4"]),
    ("max", ["--import-protect", "--resource-protect", "--integrity",
             "--guard", "--lzma", "--fake-sections", "2", "--decoys", "8"]),
]


def run_runs(path, args):
    """Run the binary RUNS times; return (median_ms, exit codes)."""
    times, codes = [], []
    for _ in range(RUNS):
        start = time.perf_counter()
        proc = subprocess.run([path] + args, capture_output=True,
                              stdin=subprocess.DEVNULL)
        times.append((time.perf_counter() - start) * 1000.0)
        codes.append(proc.returncode)
    return statistics.median(times), codes


def protect(target, output, options):
    cmd = [UMBRA, target, output, "--seed", SEED] + options
    start = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    ms = (time.perf_counter() - start) * 1000.0
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit("umbra failed (%d) for %s" % (proc.returncode, output))
    return ms


def main():
    if not os.path.exists(UMBRA):
        raise SystemExit("build\\umbra.exe missing - run python build.py first")
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(DOCS, exist_ok=True)

    rows = []
    for spec in TARGETS:
        name = spec["name"]
        target = spec["path"]
        if spec.get("prepare"):
            target = spec["prepare"]()
        if not target or not os.path.exists(target):
            raise SystemExit("target missing: %s (unzip the Sysinternals archive)"
                             % target)
        args = spec["args"]
        profiles = spec.get("profiles", PROFILES)
        runner = run_gui_runs if spec["kind"] == "gui" else run_runs
        in_size = os.path.getsize(target)
        base_ms, base_codes = runner(target, args)
        print("%-12s baseline %.1f ms  (%d bytes)" % (name, base_ms, in_size))
        for profile, options in profiles:
            output = os.path.join(OUT, "%s.%s.exe" % (name, profile))
            protect_ms = protect(target, output, options)
            out_size = os.path.getsize(output)
            prot_ms, prot_codes = runner(output, args)
            size_ratio = out_size / float(in_size)
            delta_ms = prot_ms - base_ms
            delta_ratio = delta_ms / base_ms
            score = len(options) + size_ratio + delta_ratio
            row = {
                "target": name,
                "profile": profile,
                "options": " ".join(options),
                "protect_ms": round(protect_ms, 1),
                "base_size": in_size,
                "out_size": out_size,
                "size_ratio": round(size_ratio, 3),
                "base_ms": round(base_ms, 1),
                "prot_ms": round(prot_ms, 1),
                "runtime_delta_ms": round(delta_ms, 1),
                "runtime_delta_pct": round(delta_ratio * 100.0, 1),
                "score": round(score, 3),
                "base_exit": base_codes[0],
                "prot_exit": prot_codes[0],
            }
            rows.append(row)
            print("  %-7s protect %7.1f ms  size %8d (%+5.1f%%)  "
                  "run %6.1f ms (%+6.1f%%)  score %.3f  exit %s"
                  % (profile, protect_ms, out_size,
                     (size_ratio - 1) * 100, prot_ms, delta_ratio * 100,
                     score, prot_codes[0]))

    path = os.path.join(DOCS, "results.csv")
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print("wrote %s (%d rows)" % (path, len(rows)))


if __name__ == "__main__":
    main()
