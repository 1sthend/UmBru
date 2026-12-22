#!/usr/bin/env python3
"""Umbra protection Web API - protection profiles over umbra.exe.

Endpoints:
  GET  /health                 -> {"status": "ok"}
  GET  /files?dir=...           -> directory listing for the file picker
  POST /upload                 -> store an uploaded file, returns {"path": ...}
  POST /protect                -> start a protection job
       body: {"input": "...", "output": "...", "profile": "light|medium|max|custom",
              "seed": "1234ABCD", "options": [...], "korean_gate": false, ...}
       returns {"job": "<id>"}
  GET  /job/<id>               -> {"state": "running|done|error", "returncode": n,
                                  "profile": "...", "options": "...", "region": {...},
                                  "stdout": "...", "stderr": "..."}

Profiles (same as bench\\bench.py):
  light   --decoys 2
  medium  --import-protect --resource-protect --decoys 4
  max     --import-protect --resource-protect --integrity --guard --lzma
          --fake-sections 2 --decoys 8
  custom  pass "options" (list or string) yourself

Korean-region gate (korean_gate):
  adds --korean-gate to umbra.exe (the stub refuses to run outside Korea) and
  records the verdict of tools\\region_check.py --json in the job result.

Run:  python api\\protect_api.py [port]
Default port 8077. The tool driven is build\\umbra.exe.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UMBRA = os.path.join(REPO, "build", "umbra.exe")
REGION_CHECK = os.path.join(REPO, "tools", "region_check.py")
UPLOADS = os.path.join(tempfile.gettempdir(), "umbra_api_uploads")

PROFILES = {
    "light": ["--decoys", "2"],
    "medium": ["--import-protect", "--resource-protect", "--decoys", "4"],
    "max": ["--import-protect", "--resource-protect", "--integrity", "--guard",
            "--lzma", "--fake-sections", "2", "--decoys", "8"],
    "custom": [],
}

JOBS = {}
LOCK = threading.Lock()

MAX_UPLOAD = 256 * 1024 * 1024  # /upload body limit
MAX_JSON = 16 * 1024 * 1024    # /protect JSON body limit
TIMEOUT = 1800                # seconds per protection job


def decode(data):
    """Decode captured console output (UTF-8 or the Korean code page)."""
    for encoding in ("utf-8", "cp949"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Job helpers
# ---------------------------------------------------------------------------

def region_verdict():
    """Run region_check.py and return its JSON summary."""
    try:
        proc = subprocess.run([sys.executable, REGION_CHECK, "--json"],
                              capture_output=True, timeout=120)
        data = json.loads(decode(proc.stdout))
        return {"verdict": data.get("verdict"), "score": data.get("score"),
                "max_score": data.get("max_score"),
                "threshold": data.get("threshold")}
    except Exception as exc:  # noqa: BLE001 - the gate itself lives in umbra.exe
        return {"verdict": "unknown", "error": str(exc)}


def option_list(value):
    """Accept a list of options or a whitespace-separated string."""
    if value in (None, ""):
        return []
    if isinstance(value, str):
        return value.split()
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    raise ValueError("options must be a list of strings or a string")


def build_command(payload):
    profile = payload["profile"]
    options = list(PROFILES[profile])
    if profile == "custom" and not payload.get("options"):
        raise ValueError("custom profile needs options")
    options += option_list(payload.get("options"))
    cmd = [UMBRA, payload["input"], payload["output"]]
    seed = payload.get("seed")
    if seed:
        cmd += ["--seed", str(seed)]
    cmd += options
    if payload.get("korean_gate"):
        cmd.append("--korean-gate")
    cmd += option_list(payload.get("args"))
    return cmd, " ".join(options)


def run_job(job_id, payload):
    profile = payload["profile"]
    korean_gate = bool(payload.get("korean_gate"))
    result = {"state": "running", "returncode": None, "stdout": "", "stderr": "",
              "command": [], "profile": profile, "korean_gate": korean_gate}
    if korean_gate:
        result["region"] = region_verdict()
    with LOCK:
        JOBS[job_id] = result
    try:
        cmd, options = build_command(payload)
        result["options"] = options
        result["command"] = cmd
        out_path = payload["output"]
        out_dir = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(out_dir, exist_ok=True)
        try:
            out_before = os.stat(out_path).st_mtime_ns
        except OSError:
            out_before = None
        proc = subprocess.run(cmd, capture_output=True, timeout=TIMEOUT, cwd=REPO)
        out = decode(proc.stdout)
        err = decode(proc.stderr)
        try:
            out_after = os.stat(out_path).st_mtime_ns
        except OSError:
            out_after = None
        # A stale output from an earlier run must not turn a failed job into
        # success: the file has to be new or rewritten by this run.
        fresh = out_after is not None and out_after != out_before
        state = "done" if proc.returncode == 0 and fresh else "error"
        if proc.returncode == 0 and not fresh:
            err += ("\numbra api: output was not produced or not refreshed by "
                    "this run: %s" % out_path)
        upd = {"state": state, "returncode": proc.returncode,
               "stdout": out[-20000:], "stderr": err[-20000:]}
    except Exception as exc:  # noqa: BLE001 - report any failure to the caller
        upd = {"state": "error", "returncode": None, "stdout": "", "stderr": str(exc)}
    with LOCK:
        result.update(upd)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler naming
        if self.path.startswith("/files"):
            from urllib.parse import parse_qs, urlparse
            query = parse_qs(urlparse(self.path).query)
            directory = query.get("dir", [REPO])[0]
            try:
                names = sorted(os.listdir(directory))
            except OSError as exc:
                return self._send(400, {"error": str(exc), "dir": directory})
            return self._send(200, {"dir": directory, "files": names})
        if self.path == "/health":
            return self._send(200, {"status": "ok", "umbra": UMBRA,
                                    "exists": os.path.exists(UMBRA),
                                    "profiles": list(PROFILES)})
        if self.path.startswith("/job/"):
            job_id = self.path[len("/job/"):]
            with LOCK:
                job = JOBS.get(job_id)
            if job is None:
                return self._send(404, {"error": "unknown job"})
            return self._send(200, job)
        return self._send(404, {"error": "not found"})

    def _body(self, limit):
        """Read the request body bounded by limit, or send 400/413 and return None."""
        raw = self.headers.get("Content-Length")
        try:
            length = int(raw)
        except (TypeError, ValueError):
            self._send(400, {"error": "missing or invalid Content-Length",
                             "content_length": raw})
            return None
        if length < 0:
            self._send(400, {"error": "negative Content-Length", "content_length": raw})
            return None
        if length > limit:
            self._send(413, {"error": "body too large", "limit": limit,
                             "content_length": length})
            return None
        data = self.rfile.read(length)
        if len(data) != length:
            self._send(400, {"error": "truncated body", "expected": length,
                             "received": len(data)})
            return None
        return data

    def do_POST(self):  # noqa: N802
        if self.path == "/upload":
            name = os.path.basename(self.headers.get("X-File-Name") or "input.bin")
            if name in ("", ".", ".."):
                name = "input.bin"
            data = self._body(MAX_UPLOAD)
            if data is None:
                return
            os.makedirs(UPLOADS, exist_ok=True)
            path = os.path.join(UPLOADS, name)
            with open(path, "wb") as fh:
                fh.write(data)
            return self._send(200, {"path": path, "size": len(data)})
        if self.path != "/protect":
            return self._send(404, {"error": "not found"})
        body = self._body(MAX_JSON)
        if body is None:
            return
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError as exc:
            return self._send(400, {"error": "bad json: %s" % exc})
        if not isinstance(payload, dict):
            return self._send(400, {"error": "body must be a JSON object"})
        missing = [k for k in ("input", "output") if not payload.get(k)]
        if missing:
            return self._send(400, {"error": "missing fields", "fields": missing})
        payload.setdefault("profile", "light")
        if payload["profile"] not in PROFILES:
            return self._send(400, {"error": "unknown profile",
                                    "profile": payload["profile"],
                                    "profiles": list(PROFILES)})
        try:
            build_command(dict(payload, output=payload["output"]))
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})
        if not os.path.isfile(payload["input"]):
            return self._send(400, {"error": "input not found", "input": payload["input"]})
        if not os.path.exists(UMBRA):
            return self._send(400, {"error": "umbra.exe not built - run python build.py",
                                    "umbra": UMBRA})
        job_id = uuid.uuid4().hex[:12]
        threading.Thread(target=run_job, args=(job_id, payload), daemon=True).start()
        return self._send(200, {"job": job_id})

    def log_message(self, fmt, *args):
        sys.stderr.write("[api] " + (fmt % args) + "\n")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8077
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("protect_api listening on http://127.0.0.1:%d (umbra: %s)"
          % (port, UMBRA), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
