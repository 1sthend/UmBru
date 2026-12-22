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

Security model:
  * The token is never printed to stdout. At startup it is written to
    %TEMP%\\umbra_api_token.txt (mode 0600; override the path with
    UMBRA_API_TOKEN_FILE) or taken from UMBRA_API_TOKEN. POST /token/rotate
    replaces it and rewrites the file (requires the current token).
  * /files, /job/<id>, /upload, /protect and /token/rotate require the
    X-API-Token header. Only /health is public.
  * GET /files only lists allowlisted roots (the uploads directory and the
    repository bench directory); real paths outside them are rejected.
  * POST /protect only reads inputs below those same roots and only writes
    below allowlisted output roots; directories are created only after that
    check.
  * POST /protect requires Content-Type: application/json.
  * POSTs carrying a cross-site Origin header are rejected.
  * Requests are rate limited per client IP (120 per 60 s by default).
  * At most 4 jobs run concurrently, 64 more may wait, after that 429.

Run:  python api\\protect_api.py [port] [--cert CERT --key KEY]
Default port 8077 over HTTP; --cert/--key serve HTTPS instead. The tool
driven is build\\umbra.exe.
"""

import argparse
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UMBRA = os.path.join(REPO, "build", "umbra.exe")
REGION_CHECK = os.path.join(REPO, "tools", "region_check.py")
TEMP = tempfile.gettempdir()
UPLOADS = os.path.join(TEMP, "umbra_api_uploads")
OUTPUTS = os.path.join(TEMP, "umbra_api_outputs")
TOKEN_FILE = (os.environ.get("UMBRA_API_TOKEN_FILE")
              or os.path.join(TEMP, "umbra_api_token.txt"))

# Only these trees may be listed by /files, and only these may be written by
# /protect. Extra roots can be appended through the environment.
FILE_ROOTS = [UPLOADS, os.path.join(REPO, "bench")]
OUTPUT_ROOTS = [OUTPUTS]
for _root in os.environ.get("UMBRA_API_FILE_ROOTS", "").split(os.pathsep):
    if _root:
        FILE_ROOTS.append(_root)
for _root in os.environ.get("UMBRA_API_OUTPUT_ROOTS", "").split(os.pathsep):
    if _root:
        OUTPUT_ROOTS.append(_root)

TOKEN = os.environ.get("UMBRA_API_TOKEN") or secrets.token_hex(16)
TOKEN_LOCK = threading.Lock()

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

MAX_CONCURRENT = 4            # protection jobs actually running
MAX_QUEUE = 64                # jobs allowed to wait for a slot
JOBS_TTL = 3600               # seconds a finished job stays queryable
JOB_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT)
ACTIVE_JOBS = 0               # queued + running, guarded by LOCK


def decode(data):
    """Decode captured console output (UTF-8 or the Korean code page)."""
    for encoding in ("utf-8", "cp949"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Path confinement
# ---------------------------------------------------------------------------

def _real(path):
    return os.path.realpath(os.path.abspath(path))


def _within(path, roots):
    """True when the real path is inside one of the real roots."""
    target = _real(path)
    for root in roots:
        root_real = _real(root)
        try:
            common = os.path.commonpath([root_real, target])
        except ValueError:  # different drives on Windows
            continue
        if os.path.normcase(common) == os.path.normcase(root_real):
            return True
    return False


def checked_file_dir(path):
    """Resolve a /files directory, rejecting anything outside FILE_ROOTS."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("invalid directory")
    target = _real(path)
    if not _within(target, FILE_ROOTS):
        raise ValueError("directory is outside the allowed roots")
    if not os.path.isdir(target):
        raise ValueError("not a directory")
    return target


def checked_input_path(path):
    """Resolve a /protect input, rejecting anything outside FILE_ROOTS."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("invalid input path")
    target = _real(path)
    if not _within(target, FILE_ROOTS):
        raise ValueError("input is outside the allowed roots")
    if not os.path.isfile(target):
        raise ValueError("input not found or not a file")
    return target


def checked_output_path(path):
    """Resolve an output file, rejecting anything outside OUTPUT_ROOTS."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("output must be a non-empty path")
    if "\x00" in path:
        raise ValueError("invalid output path")
    target = _real(path)
    for root in OUTPUT_ROOTS:
        root_real = _real(root)
        try:
            common = os.path.commonpath([root_real, target])
        except ValueError:
            continue
        if (os.path.normcase(common) == os.path.normcase(root_real)
                and os.path.normcase(target) != os.path.normcase(root_real)):
            return target, root_real
    raise ValueError("output is outside the allowed output roots")


# ---------------------------------------------------------------------------
# Upload names
# ---------------------------------------------------------------------------

RESERVED_NAMES = ({"CON", "PRN", "AUX", "NUL"}
                  | {"COM%d" % i for i in range(1, 10)}
                  | {"LPT%d" % i for i in range(1, 10)})


def safe_upload_name(raw):
    """Sanitize an upload name and reject Windows device names."""
    name = (raw or "input.bin").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch if (ch.isascii() and (ch.isalnum() or ch in "._-"))
                   else "_" for ch in name)
    name = name.strip(" .")
    if not name or name in (".", ".."):
        name = "input.bin"
    if name.split(".")[0].upper() in RESERVED_NAMES:
        raise ValueError("reserved file name: %s" % name)
    stem, ext = os.path.splitext(name)
    if not stem:
        stem = "input"
    return stem[:120] + ext[:16]


def write_upload(directory, name, data):
    """Write data under a fresh name; never overwrite an existing file."""
    os.makedirs(directory, exist_ok=True)
    stem, ext = os.path.splitext(name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for counter in range(10000):
        candidate = os.path.join(
            directory, name if counter == 0 else "%s-%d%s" % (stem, counter, ext))
        try:
            fd = os.open(candidate, flags, 0o644)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return candidate
    raise OSError("could not allocate a unique upload name")


# ---------------------------------------------------------------------------
# Token file and rotation
# ---------------------------------------------------------------------------

def write_token_file(token, path=None):
    """Write the API token to a 0600 file and return the path."""
    path = path or TOKEN_FILE
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def rotate_token():
    """Replace the API token, persist it, and return (token, path)."""
    global TOKEN
    with TOKEN_LOCK:
        TOKEN = secrets.token_hex(16)
        return TOKEN, write_token_file(TOKEN)


# ---------------------------------------------------------------------------
# Per-IP rate limiting
# ---------------------------------------------------------------------------

RATE_LIMIT = int(os.environ.get("UMBRA_API_RATE_LIMIT", "120"))
RATE_WINDOW = float(os.environ.get("UMBRA_API_RATE_WINDOW", "60"))
RATE_STATE = {}  # client IP -> [window start, request count]
RATE_LOCK = threading.Lock()


def rate_allow(ip, now=None):
    """Count one request for ip; False once the window budget is used up."""
    if RATE_LIMIT <= 0:
        return True
    now = time.time() if now is None else now
    with RATE_LOCK:
        entry = RATE_STATE.get(ip)
        if entry is None or now - entry[0] >= RATE_WINDOW:
            RATE_STATE[ip] = [now, 1]
            allowed = True
        elif entry[1] < RATE_LIMIT:
            entry[1] += 1
            allowed = True
        else:
            allowed = False
        if len(RATE_STATE) > 1024:
            for key in [k for k, v in RATE_STATE.items()
                        if now - v[0] >= RATE_WINDOW]:
                del RATE_STATE[key]
        return allowed


# ---------------------------------------------------------------------------
# Job helpers
# ---------------------------------------------------------------------------

def cleanup_jobs_locked(now=None):
    """Drop finished jobs older than JOBS_TTL. Caller holds LOCK."""
    now = time.time() if now is None else now
    stale = [job_id for job_id, job in JOBS.items()
             if job.get("state") in ("done", "error")
             and now - job.get("finished", job.get("created", now)) > JOBS_TTL]
    for job_id in stale:
        del JOBS[job_id]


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


# Every umbra.exe flag the API may forward, and whether it takes a value.
UMBRA_FLAGS = {
    "--import-protect": False, "--resource-protect": False,
    "--resource-tree": False, "--private-iat": False, "--lzma": False,
    "--decoys": True, "--seed": True, "--stub": True, "--stub-entry": True,
    "--stub-tls-entry": True, "--cfg-policy": True, "--allow-tls": False,
    "--integrity": False, "--korean-gate": False, "--fake-sections": True,
    "--guard": False, "--keep-crt": False, "--scrub-delay": False,
    "--analyze": False, "--verbose": False, "--dry-run": False,
}


def _check_flag_value(flag, value):
    if flag in ("--decoys", "--fake-sections"):
        if not value.isdigit() or int(value) > 1000000:
            raise ValueError("invalid value for %s: %s" % (flag, value))
    elif flag in ("--seed", "--stub-entry", "--stub-tls-entry"):
        if not re.fullmatch(r"[0-9a-fA-F]{1,8}", value):
            raise ValueError("invalid value for %s: %s" % (flag, value))
    elif flag == "--cfg-policy":
        if value not in ("remap", "preserve", "strict"):
            raise ValueError("invalid value for %s: %s" % (flag, value))
    elif flag == "--stub":
        if not value or len(value) > 1024 or "\x00" in value:
            raise ValueError("invalid value for %s" % flag)


def validate_options(tokens):
    """Reject flags outside the umbra allowlist (and malformed values)."""
    if len(tokens) > 128:
        raise ValueError("too many options")
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token not in UMBRA_FLAGS:
            raise ValueError("option not allowed: %s" % token)
        if UMBRA_FLAGS[token]:
            if index + 1 >= len(tokens) or tokens[index + 1].startswith("--"):
                raise ValueError("missing value for %s" % token)
            _check_flag_value(token, tokens[index + 1])
            index += 2
        else:
            index += 1
    return list(tokens)


def build_command(payload):
    profile = payload["profile"]
    options = list(PROFILES[profile])
    if profile == "custom" and not payload.get("options"):
        raise ValueError("custom profile needs options")
    options += validate_options(option_list(payload.get("options")))
    cmd = [UMBRA, payload["input"], payload["output"]]
    seed = payload.get("seed")
    if seed not in (None, ""):
        seed_text = str(seed)
        if not re.fullmatch(r"[0-9a-fA-F]{1,8}", seed_text):
            raise ValueError("invalid seed: %s" % seed_text)
        cmd += ["--seed", seed_text]
    cmd += options
    if payload.get("korean_gate"):
        cmd.append("--korean-gate")
    cmd += validate_options(option_list(payload.get("args")))
    return cmd, " ".join(options)


def job_worker(job_id, payload):
    """Wait for a job slot, run the job, then release the slot."""
    global ACTIVE_JOBS
    acquired = False
    try:
        JOB_SEMAPHORE.acquire()
        acquired = True
        run_job(job_id, payload)
    finally:
        if acquired:
            JOB_SEMAPHORE.release()
        with LOCK:
            ACTIVE_JOBS = max(0, ACTIVE_JOBS - 1)


def run_job(job_id, payload):
    profile = payload["profile"]
    korean_gate = bool(payload.get("korean_gate"))
    with LOCK:
        result = JOBS[job_id]
        result.update({"state": "running", "started": time.time()})
    if korean_gate:
        region = region_verdict()
        with LOCK:
            result["region"] = region
    try:
        payload = dict(payload, input=checked_input_path(payload["input"]))
        cmd, options = build_command(payload)
        out_path, _root = checked_output_path(payload["output"])
        out_dir = os.path.dirname(out_path)
        os.makedirs(out_dir, exist_ok=True)
        # Re-check after creation so a swapped symlink cannot escape.
        if not _within(out_dir, OUTPUT_ROOTS):
            raise ValueError("output directory left the allowed root")
        with LOCK:
            result["options"] = options
            result["command"] = cmd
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
        result["finished"] = time.time()


class Handler(BaseHTTPRequestHandler):
    server_version = "UmbraAPI/1.0"
    timeout = 60  # per-connection socket timeout

    def _discard_body(self):
        """Consume a small unread request body so the response is not reset."""
        if getattr(self, "_body_done", False):
            return
        self._body_done = True
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            return
        if not 0 < length <= 65536:
            return
        remaining = length
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass

    def _send(self, code, obj):
        self._discard_body()
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _token_ok(self, required):
        supplied = self.headers.get("X-API-Token")
        if supplied is None:
            if required:
                self._send(401, {"error": "missing X-API-Token"})
                return False
            return True
        if not hmac.compare_digest(supplied, TOKEN):
            self._send(403, {"error": "invalid X-API-Token"})
            return False
        return True

    def _rate_ok(self):
        if rate_allow(self.client_address[0]):
            return True
        self._send(429, {"error": "rate limit exceeded", "limit": RATE_LIMIT,
                         "window": RATE_WINDOW})
        return False

    def _origin_ok(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urlparse(origin)
        port = self.server.server_address[1]
        default_port = 443 if parsed.scheme == "https" else 80
        if (parsed.scheme not in ("http", "https")
                or parsed.hostname not in ("127.0.0.1", "localhost", "::1")
                or (parsed.port or default_port) != port):
            self._send(403, {"error": "cross-site request rejected",
                             "origin": origin})
            return False
        return True

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler naming
        if not self._rate_ok():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/files":
            if not self._token_ok(required=True):
                return
            query = parse_qs(parsed.query)
            directory = query.get("dir", [UPLOADS])[0]
            try:
                target = checked_file_dir(directory)
                names = sorted(os.listdir(target))
            except ValueError as exc:
                return self._send(403, {"error": str(exc), "dir": directory})
            except OSError as exc:
                return self._send(400, {"error": str(exc), "dir": directory})
            return self._send(200, {"dir": target, "files": names})
        if parsed.path == "/health":
            return self._send(200, {"status": "ok", "umbra": UMBRA,
                                    "exists": os.path.exists(UMBRA),
                                    "profiles": list(PROFILES)})
        if parsed.path.startswith("/job/"):
            if not self._token_ok(required=True):
                return
            job_id = unquote(parsed.path[len("/job/"):])
            with LOCK:
                cleanup_jobs_locked()
                job = JOBS.get(job_id)
            if job is None:
                return self._send(404, {"error": "unknown job"})
            return self._send(200, job)
        return self._send(404, {"error": "not found"})

    def _body(self, limit):
        """Read the request body bounded by limit, or send 400/413 and return None."""
        self._body_done = True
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
        global ACTIVE_JOBS
        if not self._rate_ok():
            return
        parsed = urlparse(self.path)
        if not self._origin_ok():
            return
        if parsed.path == "/token/rotate":
            if not self._token_ok(required=True):
                return
            token, path = rotate_token()
            return self._send(200, {"rotated": True, "token": token,
                                    "token_file": path})
        if parsed.path == "/upload":
            if not self._token_ok(required=True):
                return
            try:
                name = safe_upload_name(self.headers.get("X-File-Name") or "input.bin")
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
            data = self._body(MAX_UPLOAD)
            if data is None:
                return
            try:
                path = write_upload(UPLOADS, name, data)
            except OSError as exc:
                return self._send(500, {"error": str(exc)})
            return self._send(200, {"path": path, "name": os.path.basename(path),
                                    "size": len(data)})
        if parsed.path != "/protect":
            return self._send(404, {"error": "not found"})
        if not self._token_ok(required=True):
            return
        if self.headers.get_content_type() != "application/json":
            return self._send(415, {"error": "Content-Type must be application/json",
                                    "content_type": self.headers.get("Content-Type")})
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
            build_command(dict(payload))
            out_path, _root = checked_output_path(payload["output"])
            in_path = checked_input_path(payload["input"])
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})
        payload = dict(payload, input=in_path, output=out_path)
        if not os.path.exists(UMBRA):
            return self._send(400, {"error": "umbra.exe not built - run python build.py",
                                    "umbra": UMBRA})
        with LOCK:
            cleanup_jobs_locked()
            if ACTIVE_JOBS >= MAX_CONCURRENT + MAX_QUEUE:
                return self._send(429, {"error": "too many jobs",
                                        "limit": MAX_CONCURRENT + MAX_QUEUE})
            ACTIVE_JOBS += 1
            job_id = uuid.uuid4().hex[:12]
            JOBS[job_id] = {
                "state": "queued", "returncode": None, "stdout": "", "stderr": "",
                "command": [], "profile": payload["profile"],
                "korean_gate": bool(payload.get("korean_gate")),
                "created": time.time(),
            }
        try:
            threading.Thread(target=job_worker, args=(job_id, payload),
                             daemon=True).start()
        except Exception:
            with LOCK:
                ACTIVE_JOBS = max(0, ACTIVE_JOBS - 1)
                JOBS.pop(job_id, None)
            raise
        return self._send(200, {"job": job_id, "output": out_path})

    def log_message(self, fmt, *args):
        sys.stderr.write("[api] " + (fmt % args) + "\n")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Umbra protection Web API")
    parser.add_argument("port", nargs="?", type=int, default=8077)
    parser.add_argument("--cert", help="TLS certificate chain (PEM); enables HTTPS")
    parser.add_argument("--key", help="TLS private key (PEM)")
    args = parser.parse_args(argv)
    if args.key and not args.cert:
        parser.error("--key requires --cert")
    return args


def make_server(port, cert=None, key=None):
    """Bind the handler on loopback, wrapping the socket for HTTPS if asked."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    scheme = "http"
    if cert:
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    return server, scheme


def main():
    args = parse_args()
    os.makedirs(UPLOADS, exist_ok=True)
    os.makedirs(OUTPUTS, exist_ok=True)
    token_file = write_token_file(TOKEN)
    server, scheme = make_server(args.port, args.cert, args.key)
    print("protect_api listening on %s://127.0.0.1:%d (umbra: %s)"
          % (scheme, args.port, UMBRA), flush=True)
    print("API token written to: %s" % token_file, flush=True)
    print("file roots: %s" % ", ".join(FILE_ROOTS), flush=True)
    print("output roots: %s" % ", ".join(OUTPUT_ROOTS), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
