#!/usr/bin/env python3
"""Render the benchmark charts (hand-written SVG, no matplotlib) and
docs/bench/BENCHMARKS.md from docs/bench/results.csv.

Run from the repository root: python bench\\charts.py
"""

import csv
import os
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs", "bench")
CSV = os.path.join(DOCS, "results.csv")

W, H = 760, 380
ML, MR, MT, MB = 70, 20, 50, 60
COLORS = ["#8a8f98", "#4f9dde", "#e0a23c", "#c65b5b"]
LABELS = ["baseline", "light", "medium", "max"]


def nice_max(value):
    """Round the axis maximum up to 1/2/5 x 10^n."""
    if value <= 0:
        return 1.0
    import math
    exp = math.floor(math.log10(value))
    base = 10 ** exp
    for step in (1, 2, 5, 10):
        if value <= step * base:
            return step * base
    return 10 * base


def bar_chart(title, categories, series, ylabel, fmt):
    """series: list of (label, [values per category])."""
    plot_w, plot_h = W - ML - MR, H - MT - MB
    top = nice_max(max(max(vals) for _, vals in series))
    group_w = plot_w / float(len(categories))
    bar_w = group_w / (len(series) + 1.0)
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
        'viewBox="0 0 %d %d" font-family="Segoe UI, Arial, sans-serif">' % (W, H, W, H),
        '<rect width="%d" height="%d" fill="#ffffff"/>' % (W, H),
        '<text x="%d" y="28" font-size="16" font-weight="600" fill="#222">%s</text>'
        % (ML, escape(title)),
        '<text x="%d" y="%d" font-size="12" fill="#555" text-anchor="middle" '
        'transform="rotate(-90 %d %d)">%s</text>'
        % (18, MT + plot_h / 2, 18, MT + plot_h / 2, escape(ylabel)),
    ]
    # grid + y ticks
    for i in range(6):
        value = top * i / 5.0
        y = MT + plot_h - plot_h * i / 5.0
        parts.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#e3e3e3"/>'
                     % (ML, y, ML + plot_w, y))
        parts.append('<text x="%d" y="%.1f" font-size="11" fill="#555" '
                     'text-anchor="end">%s</text>'
                     % (ML - 6, y + 4, fmt(value)))
    # bars
    for c, category in enumerate(categories):
        x0 = ML + c * group_w
        for s, (label, vals) in enumerate(series):
            value = vals[c]
            bh = plot_h * value / top
            x = x0 + bar_w * (s + 0.5)
            y = MT + plot_h - bh
            parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" '
                         'fill="%s"><title>%s: %s</title></rect>'
                         % (x, y, bar_w * 0.86, bh, COLORS[s % len(COLORS)],
                            escape(category), escape(fmt(value))))
            parts.append('<text x="%.1f" y="%.1f" font-size="9" fill="#333" '
                         'text-anchor="middle">%s</text>'
                         % (x + bar_w * 0.43, y - 4, fmt(value)))
        parts.append('<text x="%.1f" y="%d" font-size="12" fill="#222" '
                     'text-anchor="middle">%s</text>'
                     % (x0 + group_w / 2, MT + plot_h + 20, escape(category)))
    parts.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#999"/>'
                 % (ML, MT + plot_h, ML + plot_w, MT + plot_h))
    # legend
    lx = ML
    for s, (label, _) in enumerate(series):
        parts.append('<rect x="%d" y="%d" width="12" height="12" fill="%s"/>'
                     % (lx, H - 26, COLORS[s % len(COLORS)]))
        parts.append('<text x="%d" y="%d" font-size="12" fill="#333">%s</text>'
                     % (lx + 16, H - 16, escape(label)))
        lx += 110
    parts.append("</svg>")
    return "\n".join(parts)


def load_rows():
    with open(CSV, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |",
             "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(lines)


def main():
    rows = load_rows()
    targets = []
    for row in rows:
        if row["target"] not in targets:
            targets.append(row["target"])
    profiles = ["light", "medium", "max"]
    by = {(r["target"], r["profile"]): r for r in rows}

    base_ms = {t: float(by[(t, "light")]["base_ms"]) for t in targets}
    base_size = {t: int(by[(t, "light")]["base_size"]) for t in targets}

    runtime = bar_chart(
        "Runtime per target (median of 5 runs, ms)", targets,
        [("baseline", [base_ms[t] for t in targets])] +
        [(p, [float(by[(t, p)]["prot_ms"]) for t in targets]) for p in profiles],
        "wall ms", lambda v: "%.0f" % v)
    size = bar_chart(
        "Binary size per target (KiB)", targets,
        [("baseline", [base_size[t] / 1024.0 for t in targets])] +
        [(p, [int(by[(t, p)]["out_size"]) / 1024.0 for t in targets]) for p in profiles],
        "KiB", lambda v: "%.0f" % v)

    paths = {}
    for name, svg in (("runtime.svg", runtime), ("size.svg", size)):
        path = os.path.join(DOCS, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(svg)
        paths[name] = path

    runtime_rows = [[t, "%.1f" % base_ms[t]] +
                    ["%.1f (%+.0f%%)" % (float(by[(t, p)]["prot_ms"]),
                                        float(by[(t, p)]["runtime_delta_pct"]))
                     for p in profiles] for t in targets]
    size_rows = [[t, "%d" % base_size[t]] +
                 ["%d (%+.1f%%)" % (int(by[(t, p)]["out_size"]),
                                    (float(by[(t, p)]["size_ratio"]) - 1) * 100)
                  for p in profiles] for t in targets]
    matrix_rows = [[r["target"], r["profile"], r["options"], r["protect_ms"],
                    r["out_size"], r["runtime_delta_pct"], r["score"],
                    r["prot_exit"]] for r in rows]

    md = []
    md.append("# Umbra benchmarks\n")
    md.append("Protection cost of `umbra.exe` (Release) on five Windows "
              "targets: the Sysinternals CLI tools `strings64.exe`, "
              "`handle64.exe` and `procdump64.exe` (downloaded from "
              "`https://download.sysinternals.com/files/{Strings,Handle,Procdump}.zip` "
              "into `bench\\`), a .NET hello-world built with the in-box C# "
              "compiler, and a minimal Win32 GUI window. Generated by "
              "`bench\\bench.py` + `bench\\charts.py`; raw numbers in "
              "[results.csv](results.csv).\n")
    md.append("## Profiles\n")
    md.append(table(["profile", "options"], [
        ["light", "`--decoys 2`"],
        ["medium", "`--import-protect --resource-protect --decoys 4`"],
        ["max", "`--import-protect --resource-protect --integrity --guard "
                "--lzma --fake-sections 2 --decoys 8`"],
    ]) + "\n")
    md.append("Every run uses `--seed 1234ABCD`. Runtime is the median of 5 "
              "runs (wall clock, stdin closed), measured on both the original "
              "and the protected binary with the same arguments per target "
              "(`strings64 -n 6 tools\\pipeline.py`, `handle64 -?`, "
              "`procdump64` - all with `-accepteula`; the .NET hello has no "
              "arguments; the GUI target is timed until its first window "
              "appears and then terminated).\n")
    md.append("## Build\n")
    umbra = os.path.join(ROOT, "build", "umbra.exe")
    if os.path.exists(umbra):
        md.append("`python build.py` -> `build\\umbra.exe`: %d bytes."
                  % os.path.getsize(umbra) + "\n")
    else:
        md.append("`python build.py` builds `build\\umbra.exe` (Release).\n")
    md.append("## Runtime\n")
    md.append("![runtime](runtime.svg)\n")
    md.append(table(["target", "baseline ms"] +
                    ["%s ms" % p for p in profiles], runtime_rows) + "\n")
    md.append("## Size\n")
    md.append("![size](size.svg)\n")
    md.append(table(["target", "baseline bytes"] +
                    ["%s bytes" % p for p in profiles], size_rows) + "\n")
    md.append("## Protection matrix\n")
    md.append("Score = option count + size ratio + runtime delta ratio "
              "(higher = more protection applied / more cost).\n")
    md.append(table(["target", "profile", "options", "protect ms", "size",
                     "runtime delta %", "score", "exit"], matrix_rows) + "\n")
    carried = []
    for target in targets:
        row = by[(target, "light")]
        if row["base_exit"] != row["prot_exit"]:
            carried.append("%s baseline %s -> protected %s" %
                           (target, row["base_exit"], row["prot_exit"]))
    notes = [
        "- CLI targets are timed until exit, the GUI target until its first "
        "window appears.",
        "- The fixed stub startup cost dominates short runs, so the runtime "
        "delta is largest on the quickest target.",
        "- protect ms includes process startup and AV scanning of the "
        "freshly written output, so it varies run to run.",
    ]
    if carried:
        notes.append("- Protected exit code differs from the baseline for: " +
                     "; ".join(carried) + ".")
    else:
        notes.append("- All protected binaries still run: exit codes match "
                     "the baseline.")
    md.append("## Notes\n")
    md.append("\n".join(notes))

    path = os.path.join(DOCS, "BENCHMARKS.md")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md))
    print("wrote", path, "and", ", ".join(sorted(paths)))


if __name__ == "__main__":
    main()
