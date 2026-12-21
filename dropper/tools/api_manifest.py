#!/usr/bin/env python3
# -*- coding: utf-8 -*-


from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable

try:  
    import pefile  
except Exception:  
    pefile = None

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

    HAVE_CAPSTONE = True
except Exception:  
    HAVE_CAPSTONE = False






CATEGORY_TABLE_JSON = r"""
{
  "exact": {
    "CreateFileA": "file", "CreateFileW": "file", "ReadFile": "file", "WriteFile": "file",
    "DeleteFileA": "file", "DeleteFileW": "file", "CopyFileA": "file", "CopyFileW": "file",
    "MoveFileA": "file", "MoveFileW": "file", "FindFirstFileA": "file", "FindFirstFileW": "file",
    "FindNextFileA": "file", "FindNextFileW": "file", "GetFileSize": "file",
    "GetFileAttributesA": "file", "GetFileAttributesW": "file",
    "SetFileAttributesA": "file", "SetFileAttributesW": "file",
    "CreateDirectoryA": "file", "CreateDirectoryW": "file",
    "RemoveDirectoryA": "file", "RemoveDirectoryW": "file",
    "GetTempPathA": "file", "GetTempPathW": "file",
    "GetTempFileNameA": "file", "GetTempFileNameW": "file",
    "CreateFileMappingA": "file", "CreateFileMappingW": "file",
    "MapViewOfFile": "file", "UnmapViewOfFile": "file", "SetFilePointer": "file",
    "GetModuleFileNameA": "file", "GetModuleFileNameW": "file",

    "RegOpenKeyExA": "registry", "RegOpenKeyExW": "registry",
    "RegCreateKeyExA": "registry", "RegCreateKeyExW": "registry",
    "RegSetValueExA": "registry", "RegSetValueExW": "registry",
    "RegQueryValueExA": "registry", "RegQueryValueExW": "registry",
    "RegDeleteKeyA": "registry", "RegDeleteKeyW": "registry",
    "RegDeleteValueA": "registry", "RegDeleteValueW": "registry",
    "RegCloseKey": "registry", "RegEnumKeyExA": "registry", "RegEnumKeyExW": "registry",
    "RegEnumValueA": "registry", "RegEnumValueW": "registry",

    "CreateProcessA": "process", "CreateProcessW": "process",
    "CreateProcessAsUserA": "process", "CreateProcessAsUserW": "process",
    "OpenProcess": "process", "TerminateProcess": "process", "ExitProcess": "process",
    "GetCurrentProcess": "process", "GetCurrentProcessId": "process",
    "GetCurrentThread": "process", "GetCurrentThreadId": "process",
    "CreateThread": "process", "CreateRemoteThread": "process", "OpenThread": "process",
    "TerminateThread": "process", "SuspendThread": "process", "ResumeThread": "process",
    "WriteProcessMemory": "process", "ReadProcessMemory": "process",
    "VirtualAllocEx": "process", "VirtualProtectEx": "process",
    "QueueUserAPC": "process", "SetThreadContext": "process",
    "Wow64SetThreadContext": "process",
    "ShellExecuteA": "process", "ShellExecuteW": "process", "WinExec": "process",
    "CreateToolhelp32Snapshot": "process",
    "Process32First": "process", "Process32Next": "process",
    "Process32FirstW": "process", "Process32NextW": "process",
    "Module32First": "process", "Module32Next": "process",
    "Module32FirstW": "process", "Module32NextW": "process",
    "EnumProcesses": "process", "EnumProcessModules": "process",
    "GetModuleHandleA": "process", "GetModuleHandleW": "process",
    "LoadLibraryA": "process", "LoadLibraryW": "process",
    "LoadLibraryExA": "process", "LoadLibraryExW": "process",
    "GetProcAddress": "process", "FreeLibrary": "process",

    "VirtualAlloc": "memory", "VirtualFree": "memory", "VirtualProtect": "memory",
    "VirtualQuery": "memory", "HeapAlloc": "memory", "HeapFree": "memory",
    "HeapCreate": "memory", "HeapDestroy": "memory", "GetProcessHeap": "memory",
    "malloc": "memory", "calloc": "memory", "realloc": "memory", "free": "memory",
    "memcpy": "memory", "memmove": "memory", "memset": "memory", "memcmp": "memory",
    "RtlMoveMemory": "memory", "RtlZeroMemory": "memory", "RtlCopyMemory": "memory",
    "LocalAlloc": "memory", "LocalFree": "memory", "GlobalAlloc": "memory",
    "GlobalFree": "memory", "NtAllocateVirtualMemory": "memory",
    "NtProtectVirtualMemory": "memory",

    "Sleep": "sync", "WaitForSingleObject": "sync", "WaitForMultipleObjects": "sync",
    "CreateMutexA": "sync", "CreateMutexW": "sync", "OpenMutexA": "sync",
    "OpenMutexW": "sync", "ReleaseMutex": "sync", "CreateEventA": "sync",
    "CreateEventW": "sync", "OpenEventA": "sync", "OpenEventW": "sync",
    "SetEvent": "sync", "ResetEvent": "sync", "CreateSemaphoreA": "sync",
    "CreateSemaphoreW": "sync", "ReleaseSemaphore": "sync",
    "EnterCriticalSection": "sync", "LeaveCriticalSection": "sync",
    "InitializeCriticalSection": "sync", "DeleteCriticalSection": "sync",
    "TryEnterCriticalSection": "sync",

    "WSAStartup": "network", "WSACleanup": "network", "socket": "network",
    "connect": "network", "bind": "network", "listen": "network", "accept": "network",
    "send": "network", "recv": "network", "sendto": "network", "recvfrom": "network",
    "gethostbyname": "network", "getaddrinfo": "network", "inet_addr": "network",
    "inet_ntoa": "network", "InternetOpenA": "network", "InternetOpenW": "network",
    "InternetOpenUrlA": "network", "InternetOpenUrlW": "network",
    "InternetReadFile": "network", "InternetConnectA": "network",
    "InternetConnectW": "network", "HttpOpenRequestA": "network",
    "HttpOpenRequestW": "network", "HttpSendRequestA": "network",
    "HttpSendRequestW": "network", "WinHttpOpen": "network",
    "WinHttpConnect": "network", "WinHttpOpenRequest": "network",
    "WinHttpSendRequest": "network", "WinHttpReceiveResponse": "network",
    "WinHttpReadData": "network", "URLDownloadToFileA": "network",
    "URLDownloadToFileW": "network", "DnsQuery_A": "network", "DnsQuery_W": "network",

    "CryptAcquireContextA": "crypto", "CryptAcquireContextW": "crypto",
    "CryptReleaseContext": "crypto", "CryptCreateHash": "crypto",
    "CryptHashData": "crypto", "CryptDeriveKey": "crypto", "CryptEncrypt": "crypto",
    "CryptDecrypt": "crypto", "CryptGenRandom": "crypto", "CryptImportKey": "crypto",
    "CryptExportKey": "crypto", "CryptGenKey": "crypto",
    "BCryptOpenAlgorithmProvider": "crypto", "BCryptHashData": "crypto",
    "BCryptEncrypt": "crypto", "BCryptDecrypt": "crypto",
    "BCryptGenerateSymmetricKey": "crypto", "BCryptGenRandom": "crypto",
    "NCryptOpenStorageProvider": "crypto",

    "MessageBoxA": "ui", "MessageBoxW": "ui", "MessageBoxExA": "ui",
    "MessageBoxExW": "ui", "CreateWindowExA": "ui", "CreateWindowExW": "ui",
    "ShowWindow": "ui", "UpdateWindow": "ui", "GetMessageA": "ui", "GetMessageW": "ui",
    "TranslateMessage": "ui", "DispatchMessageA": "ui", "DispatchMessageW": "ui",
    "PostQuitMessage": "ui", "DefWindowProcA": "ui", "DefWindowProcW": "ui",
    "RegisterClassExA": "ui", "RegisterClassExW": "ui", "DialogBoxParamA": "ui",
    "DialogBoxParamW": "ui", "EndDialog": "ui", "SetWindowTextA": "ui",
    "SetWindowTextW": "ui", "GetWindowTextA": "ui", "GetWindowTextW": "ui",
    "SendMessageA": "ui", "SendMessageW": "ui", "PostMessageA": "ui",
    "PostMessageW": "ui", "LoadStringA": "ui", "LoadStringW": "ui",
    "printf": "ui", "puts": "ui", "putchar": "ui",

    "IsDebuggerPresent": "anti-debug-relevant",
    "CheckRemoteDebuggerPresent": "anti-debug-relevant",
    "NtQueryInformationProcess": "anti-debug-relevant",
    "NtSetInformationThread": "anti-debug-relevant",
    "OutputDebugStringA": "anti-debug-relevant",
    "OutputDebugStringW": "anti-debug-relevant",
    "QueryPerformanceCounter": "anti-debug-relevant",
    "QueryPerformanceFrequency": "anti-debug-relevant",
    "GetTickCount": "anti-debug-relevant", "GetTickCount64": "anti-debug-relevant",
    "FindWindowA": "anti-debug-relevant", "FindWindowW": "anti-debug-relevant",
    "SetUnhandledExceptionFilter": "anti-debug-relevant",
    "UnhandledExceptionFilter": "anti-debug-relevant",
    "NtQuerySystemInformation": "anti-debug-relevant",
    "DebugActiveProcess": "anti-debug-relevant", "DebugBreak": "anti-debug-relevant",
    "GetThreadContext": "anti-debug-relevant"
  },
  "prefixes": [
    ["VirtualAllocEx", "process"], ["VirtualProtectEx", "process"],
    ["WriteProcessMemory", "process"], ["ReadProcessMemory", "process"],
    ["CreateRemoteThread", "process"], ["CreateProcess", "process"],
    ["OpenProcess", "process"], ["TerminateProcess", "process"],
    ["CreateThread", "process"], ["CreateToolhelp32", "process"],
    ["Process32", "process"], ["Module32", "process"], ["EnumProcess", "process"],
    ["LoadLibrary", "process"], ["GetModuleHandle", "process"],
    ["GetProcAddress", "process"], ["ConnectNamedPipe", "file"],
    ["Reg", "registry"],
    ["Crypt", "crypto"], ["BCrypt", "crypto"], ["NCrypt", "crypto"],
    ["WSA", "network"], ["WinHttp", "network"], ["Internet", "network"],
    ["Http", "network"], ["URLDownload", "network"], ["getaddrinfo", "network"],
    ["gethostby", "network"], ["inet_", "network"], ["socket", "network"],
    ["connect", "network"], ["sendto", "network"], ["send", "network"],
    ["recv", "network"],
    ["CreateFile", "file"], ["ReadFile", "file"], ["WriteFile", "file"],
    ["DeleteFile", "file"], ["FindFirst", "file"], ["FindNext", "file"],
    ["GetFile", "file"], ["SetFile", "file"], ["CopyFile", "file"],
    ["MoveFile", "file"], ["CreateDirectory", "file"], ["RemoveDirectory", "file"],
    ["GetTemp", "file"],
    ["Virtual", "memory"], ["Heap", "memory"],
    ["CreateMutex", "sync"], ["CreateEvent", "sync"], ["CreateSemaphore", "sync"],
    ["OpenMutex", "sync"], ["OpenEvent", "sync"], ["WaitFor", "sync"],
    ["EnterCriticalSection", "sync"], ["LeaveCriticalSection", "sync"],
    ["InitializeCriticalSection", "sync"], ["ReleaseMutex", "sync"],
    ["SetEvent", "sync"], ["ResetEvent", "sync"],
    ["MessageBox", "ui"], ["CreateWindow", "ui"], ["ShowWindow", "ui"],
    ["GetMessage", "ui"], ["DispatchMessage", "ui"], ["RegisterClass", "ui"],
    ["DialogBox", "ui"], ["SetWindowText", "ui"], ["GetWindowText", "ui"],
    ["SendMessage", "ui"], ["PostMessage", "ui"],
    ["QueryPerformance", "anti-debug-relevant"], ["GetTickCount", "anti-debug-relevant"]
  ],
  "dll_defaults": {
    "ws2_32.dll": "network", "wsock32.dll": "network", "wininet.dll": "network",
    "winhttp.dll": "network", "urlmon.dll": "network",
    "crypt32.dll": "crypto", "bcrypt.dll": "crypto", "ncrypt.dll": "crypto",
    "user32.dll": "ui", "gdi32.dll": "ui", "comctl32.dll": "ui",
    "advapi32.dll": "registry",
    "kernel32.dll": "process", "kernelbase.dll": "process", "ntdll.dll": "process",
    "msvcrt.dll": "memory", "ucrtbase.dll": "memory"
  }
}
"""

_TABLE = json.loads(CATEGORY_TABLE_JSON)
_EXACT = {k.lower(): v for k, v in _TABLE["exact"].items()}
_PREFIXES = [(p.lower(), c) for p, c in _TABLE["prefixes"]]
_DLL_DEFAULTS = {k.lower(): v for k, v in _TABLE["dll_defaults"].items()}


def classify_api(dll: str | None, name: str | None) -> tuple[str, float]:
    
    if name:
        n = name.lower()
        if n in _EXACT:
            return _EXACT[n], 0.95
        matches = [(len(p), cat) for p, cat in _PREFIXES if n.startswith(p)]
        if matches:
            matches.sort(reverse=True)
            return matches[0][1], 0.72
    d = normalize_dll(dll)
    if d in _DLL_DEFAULTS:
        return _DLL_DEFAULTS[d], 0.45
    return "unknown", 0.10








API_SET_TABLE: list[tuple[str, str]] = [
    ("api-ms-win-core-synch", "kernelbase.dll"),
    ("api-ms-win-core-file", "kernelbase.dll"),
    ("api-ms-win-core-processenvironment", "kernelbase.dll"),
    ("api-ms-win-core-heap", "kernelbase.dll"),
    ("api-ms-win-core-libraryloader", "kernelbase.dll"),
    ("api-ms-win-core-registry", "kernelbase.dll"),
    ("api-ms-win-core-memory", "kernelbase.dll"),
    ("api-ms-win-core-debug", "kernelbase.dll"),
    ("api-ms-win-core-errorhandling", "kernelbase.dll"),
    ("api-ms-win-core-handle", "kernelbase.dll"),
    ("api-ms-win-core-io", "kernelbase.dll"),
    ("api-ms-win-core-console", "kernelbase.dll"),
    ("api-ms-win-core-localization", "kernelbase.dll"),
    ("api-ms-win-core-string", "kernelbase.dll"),
    ("api-ms-win-core-util", "kernelbase.dll"),
    ("api-ms-win-core-profile", "kernelbase.dll"),
    ("api-ms-win-core-sysinfo", "kernelbase.dll"),
    ("api-ms-win-core-threadpool", "kernelbase.dll"),
    ("api-ms-win-core-interlocked", "kernelbase.dll"),
    ("api-ms-win-core-rtlsupport", "ntdll.dll"),
    ("api-ms-win-core-wow64", "kernelbase.dll"),
    ("api-ms-win-core-namedpipe", "kernelbase.dll"),
    ("api-ms-win-core-psapi", "kernelbase.dll"),
    ("api-ms-win-core-version", "kernelbase.dll"),
    ("api-ms-win-core-delayload", "kernelbase.dll"),
    ("api-ms-win-security-base", "kernelbase.dll"),
    ("api-ms-win-security-cryptoapi", "crypt32.dll"),
    ("api-ms-win-crt-", "ucrtbase.dll"),
    ("api-ms-win-eventing", "advapi32.dll"),
    ("api-ms-win-appmodel", "kernelbase.dll"),
    ("ext-ms-win-", "kernelbase.dll"),
]



KERNEL32_FORWARDERS = {
    "sleep", "createfilea", "createfilew", "readfile", "writefile", "closehandle",
    "getstdhandle", "writeconsolea", "writeconsolew", "exitprocess", "getlasterror",
    "createprocessa", "createprocessw", "getmodulehandlea", "getmodulehandlew",
    "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
    "getprocaddress", "virtualalloc", "virtualfree", "virtualprotect",
    "virtualquery", "heapalloc", "heapfree", "getprocessheap",
    "waitforsingleobject", "waitformultipleobjects", "createmutexa",
    "createmutexw", "createeventa", "createeventw", "isdebuggerpresent",
    "checkremotedebuggerpresent", "getsysteminfo", "getsystemtimeasfiletime",
    "queryperformancecounter", "queryperformancefrequency", "gettickcount",
    "gettickcount64", "outputdebugstringa", "outputdebugstringw",
    "findfirstfilea", "findfirstfilew", "findnextfilea", "findnextfilew",
    "getfileattributesa", "getfileattributesw", "gettemppatha", "gettemppathw",
    "createthread", "getcurrentprocess", "getcurrentprocessid",
    "getcurrentthread", "getcurrentthreadid", "terminateprocess",
    "createfilemappinga", "createfilemappingw", "mapviewoffile",
    "unmapviewoffile", "setfilepointer", "getfilesize", "getmodulefilenamea",
    "getmodulefilenamew",
}


def short_dll(dll: str | None) -> str:
    if not dll:
        return "?"
    d = dll.strip()
    if d.lower().endswith(".dll"):
        d = d[:-4]
    return d.lower()


def normalize_dll(dll: str | None) -> str:
    if not dll:
        return ""
    d = dll.strip().lower()
    if d and not d.endswith(".dll"):
        d += ".dll"
    return d


def resolve_import(dll: str | None, name: str | None) -> str | None:
    
    if not dll or not name:
        return None
    d = normalize_dll(dll)
    if d.startswith(("api-ms-win-", "ext-ms-win-")):
        host = "kernelbase.dll"
        best = -1
        for prefix, target in API_SET_TABLE:
            if d.startswith(prefix) and len(prefix) > best:
                best = len(prefix)
                host = target
        return f"{short_dll(host)}!{name}"
    if d == "kernel32.dll" and name.lower() in KERNEL32_FORWARDERS:
        return f"kernelbase!{name}"
    return None


def resolve_forwarder(forwarder: str | None) -> str | None:
    
    if not forwarder or "." not in forwarder:
        return None
    module, _, func = forwarder.partition(".")
    resolved = resolve_import(module, func)
    return resolved or f"{short_dll(module)}!{func}"






EXECUTABLE_FLAG = 0x20000000


class PEError(Exception):
    pass


@dataclass
class Section:
    name: str
    va: int
    vsize: int
    raw_ptr: int
    raw_size: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & EXECUTABLE_FLAG)

    def span(self) -> int:
        return max(self.vsize, self.raw_size)


@dataclass
class ImportEntry:
    dll: str
    name: str | None
    ordinal: int | None
    slot: int | None
    delay: bool = False


@dataclass
class ExportEntry:
    name: str | None
    ordinal: int
    rva: int
    forwarder: str | None = None


@dataclass
class PEInfo:
    path: str
    data: bytes
    is64: bool
    image_base: int
    entry_rva: int
    size_of_headers: int
    sections: list[Section] = field(default_factory=list)
    imports: list[ImportEntry] = field(default_factory=list)
    exports: list[ExportEntry] = field(default_factory=list)
    tls_callbacks: list[int] = field(default_factory=list)
    dll_name: str | None = None
    backend: str = "native"

    
    def section_for_rva(self, rva: int) -> Section | None:
        for sec in self.sections:
            if sec.va <= rva < sec.va + sec.span():
                return sec
        return None

    def rva_to_off(self, rva: int | None) -> int | None:
        if rva is None:
            return None
        for sec in self.sections:
            if sec.va <= rva < sec.va + sec.span():
                delta = rva - sec.va
                if delta < sec.raw_size:
                    return sec.raw_ptr + delta
                return None
        if 0 <= rva < self.size_of_headers:
            return rva
        return None

    def va_to_rva(self, va: int) -> int:
        return va - self.image_base if va >= self.image_base else va

    def is_executable_rva(self, rva: int) -> bool:
        sec = self.section_for_rva(rva)
        return sec is not None and sec.executable

    def is_executable_va(self, va: int) -> bool:
        return self.is_executable_rva(self.va_to_rva(va))


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def _read_ptr(data: bytes, off: int, is64: bool) -> int:
    return _u64(data, off) if is64 else _u32(data, off)


def _cstr(data: bytes, off: int | None) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\0", off)
    if end < 0:
        end = len(data)
    return data[off:end].decode("utf-8", "replace")


def _decode(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)







def _parse_pe_native(path: str, data: bytes) -> PEInfo:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEError("not a PE file (missing MZ header)")
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise PEError("not a PE file (missing PE signature)")

    coff = e_lfanew + 4
    _machine, nsects, _ts, _symptr, _nsyms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    opt = coff + 20
    if opt + 2 > len(data):
        raise PEError("truncated optional header")
    magic = _u16(data, opt)
    is64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise PEError(f"unsupported optional header magic 0x{magic:X}")

    entry_rva = _u32(data, opt + 16)
    image_base = _u64(data, opt + 24) if is64 else _u32(data, opt + 28)
    size_of_headers = _u32(data, opt + 60)
    dd_off = opt + (112 if is64 else 96)
    num_dirs = _u32(data, dd_off - 4) if dd_off <= len(data) else 0
    dirs: list[tuple[int, int]] = []
    for i in range(min(num_dirs, 16)):
        o = dd_off + 8 * i
        if o + 8 <= len(data):
            dirs.append((_u32(data, o), _u32(data, o + 4)))
        else:
            dirs.append((0, 0))
    while len(dirs) < 16:
        dirs.append((0, 0))

    sections: list[Section] = []
    sec_off = opt + opt_size
    for i in range(min(nsects, 512)):
        o = sec_off + i * 40
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, o + 8)
        chars = _u32(data, o + 36)
        sections.append(Section(name, va, vsize, raw_ptr, raw_size, chars))

    info = PEInfo(
        path=path,
        data=data,
        is64=is64,
        image_base=image_base,
        entry_rva=entry_rva,
        size_of_headers=size_of_headers,
        sections=sections,
        backend="native",
    )
    info.imports = _native_imports(info, dirs[1][0], dirs[1][1], delay=False)
    info.imports += _native_imports(info, dirs[13][0], dirs[13][1], delay=True)
    info.exports = _native_exports(info, dirs[0][0], dirs[0][1])
    _read_tls_callbacks(info, dirs[9][0])
    return info


def _native_imports(info: PEInfo, dir_rva: int, _dir_size: int, delay: bool) -> list[ImportEntry]:
    out: list[ImportEntry] = []
    data = info.data
    if not dir_rva:
        return out
    off = info.rva_to_off(dir_rva)
    if off is None:
        return out

    step = 8 if info.is64 else 4
    desc_size = 32 if delay else 20
    idx = 0
    while idx < 4096:
        base = off + idx * desc_size
        if base + desc_size > len(data):
            break
        if delay:
            attrs, name_rva, _mod, iat, int_rva, _bound, _unload, _ts = struct.unpack_from(
                "<8I", data, base
            )
            if not (attrs or name_rva or iat or int_rva):
                break
            if not (attrs & 1):  
                name_rva = info.va_to_rva(name_rva)
                iat = info.va_to_rva(iat)
                int_rva = info.va_to_rva(int_rva)
        else:
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<5I", data, base)
            if not (oft or name_rva or ft):
                break
            int_rva = oft or ft
            iat = ft
        dll = _cstr(data, info.rva_to_off(name_rva))
        thunk_off = info.rva_to_off(int_rva or iat)
        if thunk_off is None:
            idx += 1
            continue
        j = 0
        while j < 65536 and thunk_off + (j + 1) * step <= len(data):
            raw = _read_ptr(data, thunk_off + j * step, info.is64)
            if raw == 0:
                break
            slot = info.image_base + iat + j * step
            if raw & (1 << (step * 8 - 1)):
                out.append(ImportEntry(dll, None, raw & 0xFFFF, slot, delay))
            else:
                name_off = info.rva_to_off(raw)
                name = _cstr(data, name_off + 2) if name_off is not None else ""
                out.append(ImportEntry(dll, name or None, None, slot, delay))
            j += 1
        idx += 1
    return out


def _native_exports(info: PEInfo, dir_rva: int, dir_size: int) -> list[ExportEntry]:
    out: list[ExportEntry] = []
    data = info.data
    if not dir_rva:
        return out
    off = info.rva_to_off(dir_rva)
    if off is None or off + 40 > len(data):
        return out
    (
        _chars, _ts, _major, _minor, name_rva, base, nfuncs, nnames,
        afuncs, anames, aords,
    ) = struct.unpack_from("<IIHHIIIIIII", data, off)
    info.dll_name = _cstr(data, info.rva_to_off(name_rva)) or info.dll_name

    funcs_off = info.rva_to_off(afuncs)
    names_off = info.rva_to_off(anames)
    ords_off = info.rva_to_off(aords)
    named: set[int] = set()

    if funcs_off is not None and names_off is not None and ords_off is not None:
        for i in range(min(nnames, 65536)):
            if names_off + 4 * i + 4 > len(data) or ords_off + 2 * i + 2 > len(data):
                break
            n_rva = _u32(data, names_off + 4 * i)
            ord_idx = _u16(data, ords_off + 2 * i)
            if funcs_off + 4 * ord_idx + 4 > len(data):
                continue
            func_rva = _u32(data, funcs_off + 4 * ord_idx)
            fwd = None
            if dir_rva <= func_rva < dir_rva + dir_size:
                fwd = _cstr(data, info.rva_to_off(func_rva))
            out.append(ExportEntry(_cstr(data, info.rva_to_off(n_rva)), base + ord_idx, func_rva, fwd))
            named.add(ord_idx)

    if funcs_off is not None:
        for i in range(min(nfuncs, 65536)):
            if i in named or funcs_off + 4 * i + 4 > len(data):
                continue
            func_rva = _u32(data, funcs_off + 4 * i)
            if not func_rva:
                continue
            fwd = None
            if dir_rva <= func_rva < dir_rva + dir_size:
                fwd = _cstr(data, info.rva_to_off(func_rva))
            out.append(ExportEntry(None, base + i, func_rva, fwd))
    return out


def _read_tls_callbacks(info: PEInfo, tls_rva: int) -> None:
    data = info.data
    if not tls_rva:
        return
    off = info.rva_to_off(tls_rva)
    if off is None:
        return
    if info.is64:
        if off + 32 > len(data):
            return
        cb_va = _u64(data, off + 24)
        ptr = 8
    else:
        if off + 16 > len(data):
            return
        cb_va = _u32(data, off + 12)
        ptr = 4
    off = info.rva_to_off(info.va_to_rva(cb_va))
    count = 0
    while off is not None and off + ptr <= len(data) and count < 256:
        va = _read_ptr(data, off, info.is64)
        if not va:
            break
        info.tls_callbacks.append(va)
        off += ptr
        count += 1







def _load_with_pefile(path: str, data: bytes) -> PEInfo:
    if pefile is None:  
        raise PEError("pefile is not installed")
    pe = pefile.PE(data=data, fast_load=True)
    dirs = [
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
    ]
    try:
        pe.parse_data_directories(directories=dirs)
    except Exception:
        pass

    is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    sections = [
        Section(
            sec.Name.rstrip(b"\0").decode("ascii", "replace"),
            sec.VirtualAddress,
            sec.Misc_VirtualSize,
            sec.PointerToRawData,
            sec.SizeOfRawData,
            sec.Characteristics,
        )
        for sec in pe.sections
    ]
    info = PEInfo(
        path=path,
        data=data,
        is64=is64,
        image_base=pe.OPTIONAL_HEADER.ImageBase,
        entry_rva=pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        size_of_headers=pe.OPTIONAL_HEADER.SizeOfHeaders,
        sections=sections,
        backend="pefile",
    )

    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = _decode(entry.dll) or ""
        for imp in entry.imports:
            name = _decode(imp.name)
            info.imports.append(
                ImportEntry(dll, name or None, None if name else imp.ordinal, imp.address, False)
            )
    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or []:
        dll = _decode(entry.dll) or ""
        for imp in entry.imports:
            name = _decode(imp.name)
            info.imports.append(
                ImportEntry(dll, name or None, None if name else imp.ordinal, imp.address, True)
            )

    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp is not None:
        info.dll_name = _decode(getattr(exp, "name", None))
        for sym in exp.symbols:
            info.exports.append(
                ExportEntry(
                    _decode(sym.name),
                    sym.ordinal,
                    sym.address,
                    _decode(sym.forwarder),
                )
            )

    try:
        tls_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress
    except Exception:
        tls_dir = 0
    _read_tls_callbacks(info, tls_dir)
    return info


def load_pe(path: str, use_pefile: bool = True) -> PEInfo:
    with open(path, "rb") as fh:
        data = fh.read()
    if use_pefile and pefile is not None:
        try:
            return _load_with_pefile(path, data)
        except Exception:
            pass  
    return _parse_pe_native(path, data)






SOURCE_PRIORITY = {"call": 0, "tls": 1, "export": 2, "entry": 3}

KIND_CONFIDENCE = {
    "call_iat": 0.99,
    "jmp_iat": 0.99,
    "mov_iat": 0.90,
    "lea_iat": 0.90,
    "call_reg": 0.85,
    "jmp_reg": 0.80,
}


REG64_ALIAS = {
    "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi",
    "edi": "rdi", "ebp": "rbp", "esp": "rsp",
    "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11", "r12d": "r12",
    "r13d": "r13", "r14d": "r14", "r15d": "r15",
    "ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx", "si": "rsi",
    "di": "rdi", "bp": "rbp", "sp": "rsp",
    "al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx", "sil": "rsi",
    "dil": "rdi", "bpl": "rbp", "spl": "rsp",
    "r8w": "r8", "r9w": "r9", "r10w": "r10", "r11w": "r11", "r12w": "r12",
    "r13w": "r13", "r14w": "r14", "r15w": "r15",
    "r8b": "r8", "r9b": "r9", "r10b": "r10", "r11b": "r11", "r12b": "r12",
    "r13b": "r13", "r14b": "r14", "r15b": "r15",
}
REG32_ALIAS = {
    "ax": "eax", "bx": "ebx", "cx": "ecx", "dx": "edx", "si": "esi",
    "di": "edi", "bp": "ebp", "sp": "esp",
    "al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx", "ah": "eax",
    "bh": "ebx", "ch": "ecx", "dh": "edx", "sil": "esi", "dil": "edi",
    "bpl": "ebp", "spl": "esp",
}


@dataclass
class FunctionInfo:
    va: int
    name: str
    source: str
    instructions: int = 0
    processed: bool = False
    callees: set[int] = field(default_factory=set)
    api_sites: int = 0


class Analyzer:
    def __init__(
        self,
        pe: PEInfo,
        imports_by_slot: dict[int, dict[str, Any]],
        max_functions: int = 2000,
        max_instructions: int = 3000,
        max_total_instructions: int = 400000,
    ) -> None:
        self.pe = pe
        self.imports_by_slot = imports_by_slot
        self.max_functions = max_functions
        self.max_instructions = max_instructions
        self.max_total_instructions = max_total_instructions
        self.functions: dict[int, FunctionInfo] = {}
        self.queue: deque[int] = deque()
        self.visited: set[int] = set()
        self.call_sites: list[dict[str, Any]] = []
        self.total_instructions = 0
        self.processed_count = 0
        if not HAVE_CAPSTONE:
            raise PEError("capstone is required for disassembly")
        self.md = Cs(CS_ARCH_X86, CS_MODE_64 if pe.is64 else CS_MODE_32)
        self.md.detail = True

    
    def add_function(self, va: int, name: str | None, source: str, priority: int | None = None) -> None:
        if not self.pe.is_executable_va(va):
            return
        prio = SOURCE_PRIORITY.get(source, 0) if priority is None else priority
        fi = self.functions.get(va)
        if fi is None:
            label = name or f"sub_{va:X}"
            fi = FunctionInfo(va, label, source)
            self.functions[va] = fi
            self.queue.append(va)
            return
        old_prio = SOURCE_PRIORITY.get(fi.source, 0)
        if name and prio > old_prio:
            fi.name = name
            fi.source = source

    
    def canon(self, insn: Any, reg: int) -> str:
        name = insn.reg_name(reg)
        if self.pe.is64:
            return REG64_ALIAS.get(name, name)
        return REG32_ALIAS.get(name, name)

    def mem_target(self, insn: Any, op: Any) -> int | None:
        mem = op.mem
        if mem.segment:
            return None
        if mem.base == X86_REG_RIP:
            return insn.address + insn.size + mem.disp
        if mem.base == 0 and mem.index == 0:
            mask = (1 << (64 if self.pe.is64 else 32)) - 1
            return mem.disp & mask
        return None

    def emit_site(self, fi: FunctionInfo, addr: int, kind: str, rec: dict[str, Any]) -> None:
        conf = KIND_CONFIDENCE.get(kind, 0.5)
        if rec["category"] == "unknown":
            conf *= 0.5
        self.call_sites.append(
            {
                "function": fi.name,
                "site": f"0x{addr:X}",
                "kind": kind,
                "api": rec["display"],
                "category": rec["category"],
                "import_slot": f"0x{rec['slot']:X}" if rec["slot"] is not None else None,
                "confidence": round(conf, 2),
            }
        )
        rec["refs"] += 1
        if kind in ("call_iat", "jmp_iat", "call_reg", "jmp_reg"):
            rec["uses"] += 1
        fi.api_sites += 1

    
    def run(self) -> None:
        while (
            self.queue
            and self.processed_count < self.max_functions
            and self.total_instructions < self.max_total_instructions
        ):
            va = self.queue.popleft()
            fi = self.functions.get(va)
            if fi is None or fi.processed:
                continue
            if fi.va in self.visited and fi.source == "call":
                fi.processed = True
                continue
            fi.processed = True
            self.processed_count += 1
            self.disassemble(fi)

    def disassemble(self, fi: FunctionInfo) -> None:
        
        pe = self.pe
        rva = pe.va_to_rva(fi.va)
        sec = pe.section_for_rva(rva)
        off = pe.rva_to_off(rva)
        if off is None or sec is None or not sec.executable:
            return
        end = min(len(pe.data), sec.raw_ptr + sec.raw_size)
        worklist: list[int] = [fi.va]
        count = 0

        while (
            worklist
            and count < self.max_instructions
            and self.total_instructions < self.max_total_instructions
        ):
            block_start = worklist.pop()
            if block_start in self.visited and block_start != fi.va:
                continue
            block_off = pe.rva_to_off(pe.va_to_rva(block_start))
            if block_off is None:
                continue
            code = pe.data[block_off:end]
            tracked: dict[str, int] = {}

            for insn in self.md.disasm(code, block_start):
                if count >= self.max_instructions:
                    break
                if self.total_instructions >= self.max_total_instructions:
                    break
                if insn.address in self.visited and insn.address != fi.va:
                    break
                self.visited.add(insn.address)
                count += 1
                self.total_instructions += 1

                mnem = insn.mnemonic
                ops = insn.operands
                handled = False

                
                if (
                    mnem in ("mov", "lea")
                    and len(ops) >= 2
                    and ops[0].type == X86_OP_REG
                    and ops[1].type == X86_OP_MEM
                ):
                    slot = self.mem_target(insn, ops[1])
                    rec = self.imports_by_slot.get(slot) if slot is not None else None
                    if rec is not None:
                        self.emit_site(fi, insn.address, f"{mnem}_iat", rec)
                        tracked[self.canon(insn, ops[0].reg)] = slot
                        handled = True

                if not handled:
                    try:
                        _reads, writes = insn.regs_access()
                    except Exception:
                        writes = []
                    for reg in writes:
                        tracked.pop(self.canon(insn, reg), None)
                    
                    if (
                        mnem == "mov"
                        and len(ops) >= 2
                        and ops[0].type == X86_OP_REG
                        and ops[1].type == X86_OP_REG
                    ):
                        src = tracked.get(self.canon(insn, ops[1].reg))
                        if src is not None:
                            tracked[self.canon(insn, ops[0].reg)] = src

                
                if mnem in ("call", "jmp") and ops:
                    op = ops[0]
                    if op.type == X86_OP_IMM:
                        target = op.imm
                        if pe.is_executable_va(target):
                            if mnem == "call":
                                self.add_function(target, None, "call")
                                fi.callees.add(target)
                            elif target in self.functions and target != fi.va:
                                
                                fi.callees.add(target)
                            elif len(worklist) < 4096:
                                
                                worklist.append(target)
                    elif op.type == X86_OP_REG:
                        slot = tracked.get(self.canon(insn, op.reg))
                        rec = self.imports_by_slot.get(slot) if slot is not None else None
                        if rec is not None:
                            kind = "call_reg" if mnem == "call" else "jmp_reg"
                            self.emit_site(fi, insn.address, kind, rec)
                    elif op.type == X86_OP_MEM:
                        slot = self.mem_target(insn, op)
                        rec = self.imports_by_slot.get(slot) if slot is not None else None
                        if rec is not None:
                            kind = "call_iat" if mnem == "call" else "jmp_iat"
                            self.emit_site(fi, insn.address, kind, rec)

                if mnem in ("ret", "retf", "int3", "ud2", "hlt", "jmp"):
                    break

                
                if (
                    mnem.startswith("j")
                    and len(ops) == 1
                    and ops[0].type == X86_OP_IMM
                ):
                    target = ops[0].imm
                    if pe.is_executable_va(target) and len(worklist) < 4096:
                        worklist.append(target)

        fi.instructions = count







def build_manifest(
    path: str,
    use_pefile: bool = True,
    max_functions: int = 2000,
) -> dict[str, Any]:
    pe = load_pe(path, use_pefile=use_pefile)

    imports_by_slot: dict[int, dict[str, Any]] = {}
    import_records: list[dict[str, Any]] = []
    for imp in pe.imports:
        category, cat_conf = classify_api(imp.dll, imp.name)
        resolved = resolve_import(imp.dll, imp.name)
        api_orig = f"{short_dll(imp.dll)}!{imp.name or '#' + str(imp.ordinal)}"
        rec: dict[str, Any] = {
            "dll": imp.dll,
            "name": imp.name,
            "ordinal": imp.ordinal,
            "slot": imp.slot,
            "delay": imp.delay,
            "api": api_orig,
            "resolved": resolved,
            "display": resolved or api_orig,
            "category": category,
            "category_confidence": cat_conf,
            "uses": 0,
            "refs": 0,
        }
        import_records.append(rec)
        if imp.slot is not None:
            imports_by_slot[imp.slot] = rec

    an = Analyzer(pe, imports_by_slot, max_functions=max_functions)

    if pe.entry_rva and pe.is_executable_rva(pe.entry_rva):
        an.add_function(pe.image_base + pe.entry_rva, "entry", "entry")

    for exp in pe.exports:
        if exp.forwarder or not exp.rva:
            continue
        if pe.is_executable_rva(exp.rva):
            an.add_function(
                pe.image_base + exp.rva,
                exp.name or f"ord_{exp.ordinal}",
                "export",
            )

    for i, cb in enumerate(pe.tls_callbacks):
        an.add_function(cb, f"tls_callback_{i}", "tls")

    an.run()

    
    functions_out: list[dict[str, Any]] = []
    call_graph: dict[str, list[str]] = {}
    for va in sorted(an.functions):
        fi = an.functions[va]
        functions_out.append(
            {
                "address": f"0x{va:X}",
                "name": fi.name,
                "source": fi.source,
                "instructions": fi.instructions,
                "processed": fi.processed,
                "callees": sorted(f"0x{c:X}" for c in fi.callees),
                "api_sites": fi.api_sites,
            }
        )
        call_graph[f"0x{va:X}"] = sorted(f"0x{c:X}" for c in fi.callees)

    call_sites = sorted(an.call_sites, key=lambda s: int(s["site"], 16))

    usage: dict[str, dict[str, Any]] = {}
    for rec in import_records:
        key = rec["api"]
        item = usage.setdefault(
            key,
            {
                "uses": 0,
                "refs": 0,
                "category": rec["category"],
                "resolved": rec["resolved"],
                "slots": [],
            },
        )
        item["uses"] += rec["uses"]
        item["refs"] += rec["refs"]
        if rec["slot"] is not None:
            item["slots"].append(f"0x{rec['slot']:X}")

    categories: dict[str, int] = {}
    for site in call_sites:
        cat = site["category"]
        categories[cat] = categories.get(cat, 0) + 1

    top_imports = [
        {"api": key, "uses": val["uses"], "refs": val["refs"]}
        for key, val in sorted(
            usage.items(), key=lambda kv: (-kv[1]["uses"], -kv[1]["refs"], kv[0])
        )[:10]
    ]

    exports_out = []
    for exp in pe.exports:
        exports_out.append(
            {
                "name": exp.name,
                "ordinal": exp.ordinal,
                "rva": f"0x{exp.rva:X}",
                "address": None if exp.forwarder else f"0x{pe.image_base + exp.rva:X}",
                "forwarder": exp.forwarder,
                "resolved": resolve_forwarder(exp.forwarder),
            }
        )

    imports_out = [
        {
            "dll": rec["dll"],
            "name": rec["name"],
            "ordinal": rec["ordinal"],
            "slot": f"0x{rec['slot']:X}" if rec["slot"] is not None else None,
            "delay": rec["delay"],
            "api": rec["api"],
            "resolved": rec["resolved"],
            "category": rec["category"],
            "uses": rec["uses"],
            "refs": rec["refs"],
        }
        for rec in import_records
    ]

    summary = {
        "imports": len(import_records),
        "functions": len(functions_out),
        "call_sites": len(call_sites),
        "categories": categories,
        "top_imports": top_imports,
    }

    return {
        "tool": "api_manifest",
        "version": "0.1.0",
        "file": os.path.abspath(path),
        "sha256": hashlib.sha256(pe.data).hexdigest(),
        "backend": pe.backend,
        "arch": "x64" if pe.is64 else "x86",
        "image_base": f"0x{pe.image_base:X}",
        "entry_point": f"0x{pe.image_base + pe.entry_rva:X}" if pe.entry_rva else None,
        "dll_name": pe.dll_name,
        "sections": [
            {
                "name": sec.name,
                "va": f"0x{sec.va:X}",
                "virtual_size": sec.vsize,
                "raw_size": sec.raw_size,
                "executable": sec.executable,
            }
            for sec in pe.sections
        ],
        "exports": exports_out,
        "tls_callbacks": [f"0x{cb:X}" for cb in pe.tls_callbacks],
        "imports": imports_out,
        "import_usage": usage,
        "functions": functions_out,
        "call_graph": call_graph,
        "call_sites": call_sites,
        "summary": summary,
    }


def summary_text(manifest: dict[str, Any]) -> str:
    s = manifest["summary"]
    name = os.path.basename(manifest["file"])
    first = (
        f"[api_manifest] {name}: {manifest['arch']}, {s['imports']} imports, "
        f"{s['functions']} functions, {s['call_sites']} call sites"
    )
    lines = [first]
    if s["categories"]:
        cats = ", ".join(
            f"{k}={v}" for k, v in sorted(s["categories"].items(), key=lambda kv: (-kv[1], kv[0]))
        )
        lines.append(f"  categories: {cats}")
    if s["top_imports"]:
        top = ", ".join(f"{t['api']}={t['uses']}" for t in s["top_imports"][:5])
        lines.append(f"  top imports: {top}")
    return "\n".join(lines)







def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static PE import/API recognizer prototype (JSON manifest)."
    )
    parser.add_argument("exe", help="PE file to analyze")
    parser.add_argument("--json", dest="json_out", metavar="OUT", help="write manifest to OUT")
    parser.add_argument(
        "--no-pefile",
        action="store_true",
        help="force the built-in struct PE parser",
    )
    parser.add_argument(
        "--max-functions",
        type=int,
        default=2000,
        help="maximum functions to disassemble (default 2000)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        manifest = build_manifest(
            args.exe,
            use_pefile=not args.no_pefile,
            max_functions=args.max_functions,
        )
    except (OSError, PEError) as exc:
        print(f"api_manifest: error: {exc}", file=sys.stderr)
        return 2

    text = json.dumps(manifest, indent=2)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(summary_text(manifest))
    else:
        print(text)
        print(summary_text(manifest), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
