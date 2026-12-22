#!/usr/bin/env python3
"""Umbra protection benchmark on real Sysinternals CLI binaries.

For every target:
  * baseline runtime - 5 runs of the original binary, wall time in ms;
  * protect with Umbra under the light / medium / max profiles,
    recording protection time and output size;
  * protected runtime - 5 runs of the protected binary;
  * deltas and a composite protection score:
        score = option_count + size_ratio + runtime_delta_ratio

Writes docs/bench/results.csv.  Targets are downloaded separately:

  https://download.sysinternals.com/files/Strings.zip   -> bench/Strings
  https://download.sysinternals.com/files/Handle.zip    -> bench/Handle
  https://download.sysinternals.com/files/Procdump.zip  -> bench/Procdump

Run from the repository root: python bench\\bench.py
"""

import csv
import os
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "bench")
OUT = os.path.join(BENCH, "out")
DOCS = os.path.join(ROOT, "docs", "bench")
UMBRA = os.path.join(ROOT, "build", "umbra.exe")

RUNS = 5
SEED = "1234ABCD"

# (name, path, args): a short, bounded invocation per tool.  handle64 with no
# arguments scans every handle on the system (tens of seconds), and piping it
# into `head` only looked fast because the pipe was closed early.
TARGETS = [
    ("strings64", os.path.join(BENCH, "Strings", "strings64.exe"),
     ["-accepteula", "-n", "6", os.path.join(ROOT, "tools", "pipeline.py")]),
    ("handle64", os.path.join(BENCH, "Handle", "handle64.exe"),
     ["-accepteula", "-?"]),
    ("procdump64", os.path.join(BENCH, "Procdump", "procdump64.exe"),
     ["-accepteula"]),
]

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
    for name, target, args in TARGETS:
        if not os.path.exists(target):
            raise SystemExit("target missing: %s (unzip the Sysinternals archive)" % target)
        in_size = os.path.getsize(target)
        base_ms, base_codes = run_runs(target, args)
        print("%-12s baseline %.1f ms  (%d bytes)" % (name, base_ms, in_size))
        for profile, options in PROFILES:
            output = os.path.join(OUT, "%s.%s.exe" % (name, profile))
            protect_ms = protect(target, output, options)
            out_size = os.path.getsize(output)
            prot_ms, prot_codes = run_runs(output, args)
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
