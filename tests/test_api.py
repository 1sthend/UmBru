"""Security tests for api/protect_api.py.

Starts the handler on an ephemeral loopback port and checks the hardening:
path confinement, Content-Type/Origin checks, upload naming, the job queue
cap, the option allowlist and the JOBS TTL cleanup.
"""

import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from urllib.parse import quote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import api.protect_api as api  # noqa: E402


class ProtectApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="umbra_api_test_")
        cls.uploads = os.path.join(cls.tmp, "uploads")
        cls.outputs = os.path.join(cls.tmp, "outputs")
        cls.outside = os.path.join(cls.tmp, "outside")
        for directory in (cls.uploads, cls.outputs, cls.outside):
            os.makedirs(directory)
        cls.input_file = os.path.join(cls.tmp, "input.exe")
        with open(cls.input_file, "wb") as fh:
            fh.write(b"MZ test input")

        cls.saved = {name: getattr(api, name) for name in
                     ("UPLOADS", "FILE_ROOTS", "OUTPUT_ROOTS", "TOKEN", "UMBRA")}
        api.UPLOADS = cls.uploads
        api.FILE_ROOTS = [cls.uploads, os.path.join(ROOT, "bench")]
        api.OUTPUT_ROOTS = [cls.outputs]
        api.TOKEN = "test-token"
        api.UMBRA = sys.executable
        api.JOBS.clear()
        api.ACTIVE_JOBS = 0

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        for name, value in cls.saved.items():
            setattr(api, name, value)
        api.JOBS.clear()
        api.ACTIVE_JOBS = 0
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        api.JOBS.clear()
        api.ACTIVE_JOBS = 0
        for directory in (self.uploads, self.outputs):
            for name in os.listdir(directory):
                path = os.path.join(directory, name)
                if os.path.isdir(path):
                    shutil.rmtree(path)
                else:
                    os.remove(path)

    # -- helpers ----------------------------------------------------------

    def request(self, method, path, body=None, headers=None, token=True):
        hdrs = dict(headers or {})
        if token:
            hdrs.setdefault("X-API-Token", "test-token")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
        finally:
            conn.close()

    def protect(self, payload=None, headers=None, token=True):
        payload = dict(payload or {})
        payload.setdefault("input", self.input_file)
        payload.setdefault("output", os.path.join(self.outputs, "out.exe"))
        payload.setdefault("profile", "light")
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        return self.request("POST", "/protect", json.dumps(payload).encode(),
                            hdrs, token=token)

    def upload(self, name, data):
        return self.request("POST", "/upload", data,
                            {"X-File-Name": name}, token=True)

    # -- /files -----------------------------------------------------------

    def test_files_traversal_and_outside_rejected(self):
        for directory in ("..", os.path.join(self.uploads, ".."),
                          self.tmp, self.outside):
            status, _ = self.request(
                "GET", "/files?dir=" + quote(directory, safe=""))
            self.assertEqual(status, 403, directory)

    def test_files_allowed_root_listed(self):
        with open(os.path.join(self.uploads, "visible.bin"), "wb") as fh:
            fh.write(b"x")
        status, body = self.request(
            "GET", "/files?dir=" + quote(self.uploads, safe=""))
        self.assertEqual(status, 200)
        self.assertIn("visible.bin", body["files"])

    # -- /protect ---------------------------------------------------------

    def test_output_outside_root_rejected(self):
        for output in (os.path.join(self.outside, "evil.exe"),
                       os.path.join(self.outputs, "..", "outside", "evil.exe")):
            status, _ = self.protect({"output": output})
            self.assertEqual(status, 400, output)
            self.assertFalse(os.path.exists(os.path.join(self.outside, "evil.exe")))

    def test_wrong_content_type_rejected(self):
        status, _ = self.request("POST", "/protect", b"{}",
                                {"Content-Type": "text/plain"})
        self.assertEqual(status, 415)

    def test_cross_site_origin_rejected(self):
        status, _ = self.protect(headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)

    def test_token_required(self):
        status, _ = self.protect(token=False)
        self.assertEqual(status, 401)
        status, _ = self.request(
            "POST", "/protect", b"{}",
            {"Content-Type": "application/json", "X-API-Token": "wrong"})
        self.assertEqual(status, 403)

    def test_unknown_option_rejected(self):
        status, _ = self.protect({"profile": "custom",
                                  "options": ["--not-a-real-flag"]})
        self.assertEqual(status, 400)
        status, _ = self.protect({"args": ["--seed"]})  # missing value
        self.assertEqual(status, 400)
        status, _ = self.protect({"options": ["--decoys", "-5"]})
        self.assertEqual(status, 400)
        status, _ = self.protect({"options": ["--decoys", "2", "--lzma"]})
        self.assertEqual(status, 200)

    # -- /upload ----------------------------------------------------------

    def test_reserved_device_names_rejected(self):
        for name in ("CON", "con.txt", "NUL.bin", "COM1", "LPT9.dat", "AUX"):
            status, _ = self.upload(name, b"x")
            self.assertEqual(status, 400, name)
        self.assertEqual(os.listdir(self.uploads), [])

    def test_duplicate_upload_not_overwritten(self):
        first_status, first = self.upload("dup.bin", b"first")
        second_status, second = self.upload("dup.bin", b"second")
        self.assertEqual(first_status, 200)
        self.assertEqual(second_status, 200)
        self.assertNotEqual(first["path"], second["path"])
        with open(first["path"], "rb") as fh:
            self.assertEqual(fh.read(), b"first")
        with open(second["path"], "rb") as fh:
            self.assertEqual(fh.read(), b"second")

    def test_upload_name_sanitized(self):
        status, body = self.upload('evil<>:"name.bin', b"x")
        self.assertEqual(status, 200)
        name = os.path.basename(body["path"])
        self.assertFalse(set(name) & set('<>:"|?*'))
        self.assertTrue(body["path"].startswith(self.uploads))

    # -- resources --------------------------------------------------------

    def test_queue_cap_returns_429(self):
        release = threading.Event()

        def slow_job(job_id, payload):
            release.wait(20)

        original = api.run_job
        api.run_job = slow_job
        try:
            for index in range(api.MAX_CONCURRENT + api.MAX_QUEUE):
                status, _ = self.protect(
                    {"output": os.path.join(self.outputs, "q-%d.exe" % index)})
                self.assertEqual(status, 200, index)
            status, body = self.protect(
                {"output": os.path.join(self.outputs, "overflow.exe")})
            self.assertEqual(status, 429)
            self.assertIn("limit", body)
        finally:
            release.set()
            api.run_job = original
            deadline = time.time() + 30
            while api.ACTIVE_JOBS and time.time() < deadline:
                time.sleep(0.05)
        self.assertEqual(api.ACTIVE_JOBS, 0)

    def test_jobs_ttl_cleanup(self):
        with api.LOCK:
            api.JOBS["stale"] = {"state": "done",
                                 "finished": time.time() - api.JOBS_TTL - 10}
            api.JOBS["fresh"] = {"state": "done", "finished": time.time()}
        status, _ = self.request("GET", "/job/stale")
        self.assertEqual(status, 404)
        status, _ = self.request("GET", "/job/fresh")
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
