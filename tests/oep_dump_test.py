#!/usr/bin/env python3
"""OEP dump test: no decoy plaintext is left when the OEP is reached.

Protects the hello fixture twice with the same seed - once without the guard
and once with --guard - then runs each under a minimal debugger, breaks at the
original entry point (OEP) and reads the decoy sections out of the live
process.  Without the guard the decoy payloads must be visible; with the guard
every decoy page must be under PAGE_GUARD and none of them may still hold the
decoy plaintext.

The expected decoy plaintext is regenerated from the seed with the same
helper the packer uses (inflate_sections.decoy_payloads), so the test does not
depend on hashes of the output.

Run from the repository root after python build.py.
"""
import ctypes
import os
import shutil
import struct
import subprocess
import sys
import time
from ctypes import wintypes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import build  # noqa: E402
import inflate_sections as pe_tools  # noqa: E402
import slot_codec  # noqa: E402
import umbra_crypto  # noqa: E402

WORK = os.path.join(ROOT, "build", "oepdump")
UMBRA = os.path.join(ROOT, "build", "umbra.exe")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
SEED = "1234ABCD"
DECOYS = 4

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD),
                ("dwThreadId", wintypes.DWORD)]


DEBUG_BUF = ctypes.c_ubyte * 176
DEBUG_ONLY_THIS_PROCESS = 0x00000002
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_DEBUG_EVENT = 1
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_PROCESS_DEBUG_EVENT = 5
EXCEPTION_BREAKPOINT = 0x80000003
PAGE_GUARD = 0x100
PAGE_READONLY = 0x02
PAGE_EXECUTE_READWRITE = 0x40


def wait_event(timeout_ms=30000):
    buf = DEBUG_BUF()
    if not k32.WaitForDebugEvent(ctypes.byref(buf), timeout_ms):
        raise SystemExit("WaitForDebugEvent timed out")
    return bytes(buf)


def continue_event(event, status=DBG_CONTINUE):
    code, pid, tid = struct.unpack_from("<III", event, 0)
    k32.ContinueDebugEvent(pid, tid, status)


def drain_debug_events(pid, deadline=10000):
    buf = DEBUG_BUF()
    start = time.monotonic()
    while (time.monotonic() - start) * 1000 < deadline and \
            k32.WaitForDebugEvent(ctypes.byref(buf), 5000):
        event = bytes(buf)
        code, event_pid, _ = struct.unpack_from("<III", event, 0)
        continue_event(event)
        if code == EXIT_PROCESS_DEBUG_EVENT and event_pid == pid:
            return


def parse_pe(path):
    data = bytearray(open(path, "rb").read())
    return data, pe_tools.parse(data)


def original_entry(path):
    _, pe = parse_pe(path)
    return pe["entry"]


def stub_entry_offset():
    meta = os.path.join(ROOT, "build", "stub", "x64", "stub_meta.txt")
    return int(open(meta).read().split()[0], 16)


def protect(source, output, extra):
    subprocess.run([UMBRA, source, output, "--seed", SEED,
                    "--decoys", str(DECOYS)] + extra,
                   check=True, capture_output=True, text=True)
    return output


def layout(path):
    """Decoy sections and guard range of a protected image."""
    data, pe = parse_pe(path)
    stub_entry = stub_entry_offset()
    stub_rva = pe["entry"] - stub_entry
    stub = None
    for section in pe["sections"]:
        if section["va"] <= stub_rva < section["va"] + max(section["vs"],
                                                          section["rs"]):
            stub = section
    if stub is None:
        raise SystemExit("stub section not found")
    block = stub["rp"] + stub_entry
    marker = struct.pack("<I", slot_codec.get_slot(data, block, 0x424))[:3]
    decoys = [s for s in pe["sections"]
              if s["name"].rstrip(b"\0").startswith(marker)]
    guard = slot_codec.get_slot(data, block, 0x41C)
    guard_size = slot_codec.get_slot(data, block, 0x420)
    return decoys, guard, guard_size


def memory_info(process, address):
    mbi = ctypes.create_string_buffer(48)
    got = k32.VirtualQueryEx(process, ctypes.c_void_p(address), mbi,
                             len(mbi))
    if not got:
        return None
    return {"base": struct.unpack_from("<Q", mbi, 0)[0],
            "size": struct.unpack_from("<Q", mbi, 24)[0],
            "protect": struct.unpack_from("<I", mbi, 36)[0]}


def read_memory(process, address, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t()
    if not k32.ReadProcessMemory(process, ctypes.c_void_p(address), buf,
                                 size, ctypes.byref(got)):
        return None
    return buf.raw[:got.value]


def write_memory(process, address, data):
    buf = ctypes.create_string_buffer(bytes(data), len(data))
    got = ctypes.c_size_t()
    return bool(k32.WriteProcessMemory(process, ctypes.c_void_p(address),
                                       buf, len(data), ctypes.byref(got)))


def set_protect(process, address, size, protect_value):
    old = wintypes.DWORD()
    ok = k32.VirtualProtectEx(process, ctypes.c_void_p(address), size,
                              protect_value, ctypes.byref(old))
    return old.value if ok else None


def inspect_at_oep(process, base, decoys, guard, guard_size, plaintexts):
    """Return (plaintext_pages, guard_ok, guard_pages) at the OEP."""
    plaintext_pages = []
    guard_pages = 0
    guard_checked = 0
    if guard:
        for address in range(base + guard, base + guard + guard_size, 0x1000):
            info = memory_info(process, address)
            if info and info["protect"] & PAGE_GUARD:
                guard_pages += 1
            guard_checked += 1
    guard_ok = guard_checked > 0 and guard_pages == guard_checked
    for index, section in enumerate(decoys):
        expected = plaintexts[index]
        start, end = section["va"], section["va"] + section["vs"]
        for page in range(start & ~0xFFF, end, 0x1000):
            info = memory_info(process, base + page)
            if not info:
                continue
            old = None
            if info["protect"] & PAGE_GUARD:
                old = set_protect(process, base + page, 0x1000, PAGE_READONLY)
            data = read_memory(process, base + page, min(0x1000, end - page))
            if old is not None:
                set_protect(process, base + page, 0x1000, old)
            if data is None:
                continue
            offset = page - start
            for i in range(4, len(data)):
                if offset + i < 4:
                    continue
                want = expected[offset + i - 4] if offset + i - 4 < len(expected) else 0
                if data[i] != want:
                    break
            else:
                plaintext_pages.append((index, page - start))
    return plaintext_pages, guard_ok, (guard_pages, guard_checked)


def run_at_oep(path):
    oep = original_entry(os.path.join(WORK, "hello.exe"))
    decoys, guard, guard_size = layout(path)
    seed = umbra_crypto.parse_key(SEED)
    plaintexts = pe_tools.decoy_payloads(seed, len(decoys))

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()
    if not k32.CreateProcessW(path, None, None, None, False,
                             DEBUG_ONLY_THIS_PROCESS, None, WORK,
                             ctypes.byref(si), ctypes.byref(pi)):
        raise SystemExit("CreateProcess failed: %d" % ctypes.get_last_error())
    process = pi.hProcess
    base = 0
    patched = None
    result = None
    deadline = time.monotonic() + 60
    try:
        while True:
            if time.monotonic() > deadline:
                raise SystemExit("debug loop timed out before the OEP in %s"
                                 % path)
            event = wait_event()
            code, pid, tid = struct.unpack_from("<III", event, 0)
            if code == CREATE_PROCESS_DEBUG_EVENT:
                base = struct.unpack_from("<Q", event, 40)[0]
                site = base + oep
                old = set_protect(process, site, 1, PAGE_EXECUTE_READWRITE)
                original = read_memory(process, site, 1)
                if old is not None and original is not None:
                    patched = (site, original, old)
                    write_memory(process, site, b"\xCC")
                continue_event(event)
            elif code == EXCEPTION_DEBUG_EVENT:
                exc_code = struct.unpack_from("<I", event, 16)[0]
                exc_address = struct.unpack_from("<Q", event, 32)[0]
                if exc_code == EXCEPTION_BREAKPOINT and \
                        exc_address == base + oep:
                    result = inspect_at_oep(process, base, decoys, guard,
                                            guard_size, plaintexts)
                    continue_event(event)
                    break
                elif exc_code == EXCEPTION_BREAKPOINT:
                    # loader/system breakpoint: it belongs to the debugger
                    continue_event(event)
                else:
                    # guard-page faults and everything else must reach the
                    # target's own VEH/SEH, otherwise a faulting instruction
                    # is retried forever and the event loop never ends
                    continue_event(event, DBG_EXCEPTION_NOT_HANDLED)
            elif code == EXIT_PROCESS_DEBUG_EVENT:
                exit_code = struct.unpack_from("<I", event, 16)[0]
                raise SystemExit("%s exited before the OEP (0x%X)" %
                                 (path, exit_code))
            else:
                continue_event(event)
    finally:
        if patched is not None:
            write_memory(process, patched[0], patched[1])
        k32.TerminateProcess(process, 0)
        drain_debug_events(pi.dwProcessId)
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)
    if result is None:
        raise SystemExit("no OEP breakpoint in %s" % path)
    return result


def main():
    os.makedirs(WORK, exist_ok=True)
    hello = os.path.join(WORK, "hello.exe")
    if not os.path.exists(hello):
        env = build.vc_env("x64")
        cl = shutil.which("cl", path=env.get("PATH")) or "cl"
        subprocess.run([cl, "/nologo", os.path.join(FIXTURES, "hello.c"),
                        "/Fe:" + hello], check=True, env=env, cwd=WORK)
    plain = protect(hello, os.path.join(WORK, "hello_plain.exe"), [])
    guarded = protect(hello, os.path.join(WORK, "hello_guard.exe"),
                      ["--guard"])

    failures = 0
    plain_pages, plain_guard, _ = run_at_oep(plain)
    if plain_guard:
        print("FAIL control: unguarded image reported PAGE_GUARD")
        failures += 1
    if not plain_pages:
        print("FAIL control: no decoy plaintext at the OEP - the dumper is blind")
        failures += 1
    else:
        print("PASS control: %d decoy page(s) hold plaintext at the OEP"
              % len(plain_pages))

    guard_pages, guard_ok, counts = run_at_oep(guarded)
    if not guard_ok:
        print("FAIL guard: only %d/%d guard pages are under PAGE_GUARD"
              % counts)
        failures += 1
    else:
        print("PASS guard: all %d guard pages are under PAGE_GUARD" % counts[1])
    if guard_pages:
        print("FAIL guard: %d decoy page(s) still hold plaintext at the OEP"
              % len(guard_pages))
        failures += 1
    else:
        print("PASS guard: no decoy plaintext at the OEP")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
