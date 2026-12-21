#!/usr/bin/env python3


from __future__ import annotations

import argparse
import ctypes
import json
import os
import sys
from dataclasses import dataclass
from typing import Callable

try:
    import winreg
except ImportError:  
    winreg = None

IS_WINDOWS = os.name == "nt"


THRESHOLD = 15
MAX_SCORE = 41


HANGUL_RANGES = (
    (0x1100, 0x11FF),
    (0x3130, 0x318F),
    (0xA960, 0xA97F),
    (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7FF),
    (0xFFA0, 0xFFDC),
)

FONT_FILES = (
    "malgun.ttf",
    "malgunbd.ttf",
    "batang.ttc",
    "gulim.ttc",
    "dotum.ttc",
    "gungsuh.ttc",
    "gulimche.ttc",
    "batangche.ttc",
    "dotumche.ttc",
    "gungsuhche.ttc",
)

NLS_LANGUAGE = r"SYSTEM\CurrentControlSet\Control\Nls\Language"
MUI_KOREAN = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\MUI\UILanguages\ko-KR"
TIME_ZONE = r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation"


def has_hangul(text: str) -> bool:
    
    for ch in text:
        code = ord(ch)
        for low, high in HANGUL_RANGES:
            if low <= code <= high:
                return True
    return False


def _lib(name: str):
    if not IS_WINDOWS:
        return None
    try:
        return getattr(ctypes.windll, name)
    except (AttributeError, OSError):
        return None


def _reg(root, path: str, name: str):
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def _reg_key_exists(root, path: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ):
            return True
    except OSError:
        return False


def _reg_signed_dword(root, path: str, name: str):
    
    value = _reg(root, path, name)
    if value is None:
        return None
    try:
        number = int(value) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return None
    return number - 0x100000000 if number >= 0x80000000 else number


def _korean_lang_id(value: int) -> bool:
    return (int(value) & 0x3FF) == 0x12  


def _korean_locale_name(name: str) -> bool:
    return str(name).strip().lower().startswith("ko")


def _korean_geo_name(name: str) -> bool:
    return str(name).strip().upper() in ("KR", "KOR", "KOREA", "SOUTH KOREA")


def _system_ui_korean() -> bool:
    kernel32 = _lib("kernel32")
    return kernel32 is not None and _korean_lang_id(kernel32.GetSystemDefaultUILanguage())







def probe_keyboard() -> tuple[bool, str]:
    user32 = _lib("user32")
    if user32 is None:
        return False, "not Windows"
    user32.GetKeyboardLayoutList.restype = ctypes.c_int
    count = user32.GetKeyboardLayoutList(0, None)
    if count <= 0:
        return False, "no keyboard layouts"
    layouts = (ctypes.c_void_p * count)()
    count = user32.GetKeyboardLayoutList(count, layouts)
    handles = [int(h) for h in layouts[:count] if h]
    korean = [
        h for h in handles
        if _korean_lang_id(h & 0xFFFF) or _korean_lang_id((h >> 16) & 0xFFFF)
    ]
    detail = "layouts=" + ", ".join(f"0x{h:08X}" for h in handles)
    return bool(korean), detail


def probe_ui_language() -> tuple[bool, str]:
    kernel32 = _lib("kernel32")
    if kernel32 is None:
        return False, "not Windows"
    user_ui = kernel32.GetUserDefaultUILanguage()
    return _korean_lang_id(user_ui), f"user=0x{user_ui:04X}"


def probe_user_locale() -> tuple[bool, str]:
    kernel32 = _lib("kernel32")
    name = ""
    if kernel32 is not None and hasattr(kernel32, "GetUserDefaultLocaleName"):
        buffer = ctypes.create_unicode_buffer(85)
        if kernel32.GetUserDefaultLocaleName(buffer, 85) > 0:
            name = buffer.value
    if not name:
        name = str(_reg(winreg.HKEY_CURRENT_USER,
                        r"Control Panel\International", "LocaleName") or "")
    return _korean_locale_name(name), f"user locale={name or 'unavailable'}"


def probe_geo() -> tuple[bool, str]:
    kernel32 = _lib("kernel32")
    name = ""
    if kernel32 is not None and hasattr(kernel32, "GetUserDefaultGeoName"):
        buffer = ctypes.create_unicode_buffer(32)
        if kernel32.GetUserDefaultGeoName(buffer, 32) > 0:
            name = buffer.value
    parts = [f"GeoName={name}"] if name else []
    hit = _korean_geo_name(name)
    if winreg is not None:
        nation = _reg(winreg.HKEY_CURRENT_USER,
                      r"Control Panel\International\Geo", "Nation")
        reg_name = _reg(winreg.HKEY_CURRENT_USER,
                        r"Control Panel\International\Geo", "Name")
        if nation is not None:
            parts.append(f"Nation={nation}")
            try:
                if int(nation) in (410, 134):
                    hit = True
            except (TypeError, ValueError):
                pass
        if reg_name is not None:
            parts.append(f"Name={reg_name}")
            if _korean_geo_name(reg_name):
                hit = True
    return hit, ", ".join(parts) if parts else "no geo data"


def probe_ime() -> tuple[bool, str]:
    if winreg is None:
        return False, "not Windows"
    found: list[str] = []
    for index in range(1, 17):
        preload = _reg(winreg.HKEY_CURRENT_USER,
                       r"Keyboard Layout\Preload", str(index))
        if preload is None:
            continue
        text = str(preload)
        if "0412" in text.lower():
            found.append(f"Preload[{index}]={text}")
        substitute = _reg(winreg.HKEY_CURRENT_USER,
                          r"Keyboard Layout\Substitutes", text)
        if substitute is not None and "0412" in str(substitute).lower():
            found.append(f"Substitutes[{text}]={substitute}")
    return bool(found), "; ".join(found) if found else "no Korean IME entries"


def probe_ime_active() -> tuple[bool, str]:
    user32 = _lib("user32")
    if user32 is None:
        return False, "not Windows"
    user32.GetKeyboardLayout.argtypes = [ctypes.c_uint32]
    user32.GetKeyboardLayout.restype = ctypes.c_void_p
    handle = int(user32.GetKeyboardLayout(0) or 0)
    hit = (_korean_lang_id(handle & 0xFFFF)
           or _korean_lang_id((handle >> 16) & 0xFFFF))
    return hit, f"active layout=0x{handle:08X}"


def probe_profile_paths() -> tuple[bool, str]:
    values = {
        key: os.environ.get(key, "")
        for key in ("USERPROFILE", "USERNAME", "HOMEPATH", "TEMP", "COMPUTERNAME")
    }
    hits = [f"{key}={value}" for key, value in values.items() if has_hangul(value)]
    return bool(hits), "; ".join(hits) if hits else "no Hangul in profile env"


def probe_korean_files() -> tuple[bool, str]:
    profile = os.environ.get("USERPROFILE")
    dirs = [profile] if profile else []
    if profile:
        dirs += [
            os.path.join(profile, sub)
            for sub in ("Desktop", "Documents", "Downloads", "OneDrive")
        ]
    seen: set[str] = set()
    names: list[str] = []
    for directory in dirs:
        if not directory or not os.path.isdir(directory):
            continue
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if entry.name not in seen and has_hangul(entry.name):
                        seen.add(entry.name)
                        names.append(entry.name)
        except OSError:
            continue
    shown = ", ".join(names[:5]) + ("..." if len(names) > 5 else "")
    detail = f"{len(names)} Korean-named entries" + (f": {shown}" if names else "")
    return len(names) >= 5, detail


def probe_timezone() -> tuple[bool, str]:
    
    
    tz_name = _reg(winreg.HKEY_LOCAL_MACHINE, TIME_ZONE, "TimeZoneKeyName") \
        if winreg else None
    if tz_name is None:
        return False, "TimeZoneKeyName unavailable"
    text = str(tz_name)
    return "korea" in text.lower() or has_hangul(text), f"TimeZoneKeyName={text}"


def probe_utc_offset() -> tuple[bool, str]:
    if winreg is None:
        return False, "not Windows"
    bias = _reg_signed_dword(winreg.HKEY_LOCAL_MACHINE, TIME_ZONE, "Bias")
    standard = _reg_signed_dword(winreg.HKEY_LOCAL_MACHINE, TIME_ZONE, "StandardBias")
    detail = f"Bias={bias}, StandardBias={standard}"
    return bias == -540 and standard == 0, detail


def probe_tz_mismatch() -> tuple[bool, str]:
    
    if winreg is None:
        return False, "not Windows"
    name = _reg(winreg.HKEY_LOCAL_MACHINE, TIME_ZONE, "TimeZoneKeyName")
    bias = _reg_signed_dword(winreg.HKEY_LOCAL_MACHINE, TIME_ZONE, "Bias")
    if name is None and bias is None:
        return False, "no timezone data"
    kst_name = name is not None and (
        "korea" in str(name).lower() or has_hangul(str(name)))
    utc9 = bias == -540
    return kst_name != utc9, f"KST name={kst_name}, UTC+9={utc9}"


def probe_system_locale() -> tuple[bool, str]:
    kernel32 = _lib("kernel32")
    if kernel32 is None:
        return False, "not Windows"
    system_lcid = kernel32.GetSystemDefaultLCID()
    return _korean_lang_id(system_lcid), f"system=0x{system_lcid:04X}"


def probe_acp() -> tuple[bool, str]:
    kernel32 = _lib("kernel32")
    acp = kernel32.GetACP() if kernel32 else None
    reg_acp = _reg(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Nls\CodePage",
        "ACP",
    ) if winreg else None
    hit = acp == 949 or str(reg_acp) == "949"
    return hit, f"GetACP={acp}, registry={reg_acp}"


def probe_system_ui() -> tuple[bool, str]:
    kernel32 = _lib("kernel32")
    if kernel32 is None:
        return False, "not Windows"
    system_ui = kernel32.GetSystemDefaultUILanguage()
    return _korean_lang_id(system_ui), f"system=0x{system_ui:04X}"


def probe_nls_language() -> tuple[bool, str]:
    default = _reg(winreg.HKEY_LOCAL_MACHINE, NLS_LANGUAGE, "Default") \
        if winreg else None
    return str(default).upper() == "0412", f"NLS.Default={default}"


def probe_install_language() -> tuple[bool, str]:
    install = _reg(winreg.HKEY_LOCAL_MACHINE, NLS_LANGUAGE, "InstallLanguage") \
        if winreg else None
    return str(install) == "0412", f"InstallLanguage={install}"


def probe_language_pack() -> tuple[bool, str]:
    mui = _reg_key_exists(winreg.HKEY_LOCAL_MACHINE, MUI_KOREAN) if winreg else False
    return mui, f"MUI ko-KR={'yes' if mui else 'no'}"


def probe_korean_overlay() -> tuple[bool, str]:
    
    if winreg is None:
        return False, "not Windows"
    install = _reg(winreg.HKEY_LOCAL_MACHINE, NLS_LANGUAGE, "InstallLanguage")
    mui = _reg_key_exists(winreg.HKEY_LOCAL_MACHINE, MUI_KOREAN)
    korean_ui = mui or _system_ui_korean()
    return korean_ui and str(install) != "0412", \
        f"Korean display={korean_ui}, InstallLanguage={install}"


def probe_korean_mui() -> tuple[bool, str]:
    ko_dir = os.path.join(
        os.environ.get("WINDIR", r"C:\Windows"), "System32", "ko-KR")
    count = 0
    try:
        count = sum(1 for name in os.listdir(ko_dir) if name.lower().endswith(".mui"))
    except OSError:
        pass
    mui_key = _reg_key_exists(winreg.HKEY_LOCAL_MACHINE, MUI_KOREAN) \
        if winreg else False
    return count >= 100 or mui_key, \
        f"ko-KR dir mui={count}, MUI key={'yes' if mui_key else 'no'}"


def probe_fonts() -> tuple[bool, str]:
    font_dir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
    found = [name for name in FONT_FILES if os.path.exists(os.path.join(font_dir, name))]
    detail = f"{len(found)}/{len(FONT_FILES)}" + (": " + ", ".join(found) if found else "")
    return len(found) >= 2, detail


def probe_os_sku() -> tuple[bool, str]:
    if winreg is None:
        return False, "not Windows"
    edition = str(_reg(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "EditionID",
    ) or "")
    product = str(_reg(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    ) or "")
    hit = "korea" in (edition + product).lower() or edition.upper().endswith("K")
    return hit, f"EditionID={edition}, ProductName={product}"


@dataclass(frozen=True)
class Signal:
    key: str
    label: str
    weight: int
    scope: str  
    probe: Callable[[], tuple[bool, str]]


SIGNALS = (
    Signal("keyboard", "Korean keyboard layout (0x412)", 4, "user", probe_keyboard),
    Signal("ui_language", "user UI language ko-KR", 3, "user", probe_ui_language),
    Signal("user_locale", "user locale name ko-*", 3, "user", probe_user_locale),
    Signal("geo", "user geo country Korea", 2, "user", probe_geo),
    Signal("ime", "Korean IME installed (Preload/Substitutes)", 2, "user", probe_ime),
    Signal("ime_active", "active input layout is Korean", 2, "user", probe_ime_active),
    Signal("profile_paths", "Hangul in profile paths", 1, "user", probe_profile_paths),
    Signal("korean_files", "5+ Korean-named files in user folders", 1, "user", probe_korean_files),
    Signal("timezone", "Korea Standard Time", 4, "machine", probe_timezone),
    Signal("utc_offset", "UTC+9 offset (bias -540)", 1, "machine", probe_utc_offset),
    Signal("system_locale", "system locale ko", 2, "machine", probe_system_locale),
    Signal("acp", "ANSI code page 949", 3, "machine", probe_acp),
    Signal("system_ui", "system UI language ko-KR", 4, "machine", probe_system_ui),
    Signal("nls_language", "HKLM NLS Language Default 0412", 1, "machine", probe_nls_language),
    Signal("install_language", "HKLM NLS InstallLanguage 0412", 3, "machine", probe_install_language),
    Signal("language_pack", "Korean MUI display language", 1, "machine", probe_language_pack),
    Signal("korean_mui", "System32\\ko-KR MUI files (>= 100)", 2, "machine", probe_korean_mui),
    Signal("fonts", "Korean font files (>= 2)", 1, "machine", probe_fonts),
    Signal("os_sku", "Korean OS SKU", 1, "machine", probe_os_sku),
    Signal("korean_overlay", "Korean display on non-Korean OS", -6, "machine", probe_korean_overlay),
    Signal("tz_mismatch", "KST name vs UTC+9 offset disagree", -2, "machine", probe_tz_mismatch),
)


def evaluate(hits, threshold: int = THRESHOLD) -> dict:
    
    total = sum(signal.weight for signal in SIGNALS if signal.key in hits)
    raw = max(0, total)
    user_hits = sum(
        1 for signal in SIGNALS if signal.scope == "user" and signal.key in hits
    )
    korean_os = "install_language" in hits
    effective = raw if (user_hits or korean_os) else min(raw, threshold - 1)
    return {
        "raw": raw,
        "effective": effective,
        "user_signals": user_hits,
        "verdict": "KOREA" if effective >= threshold else "NOT KOREA",
    }


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        
        sys.stdout.reconfigure(errors="backslashreplace")

    parser = argparse.ArgumentParser(description="Weighted Korea machine check")
    parser.add_argument("--threshold", type=int, default=THRESHOLD,
                        help=f"score needed for the KOREA verdict (default {THRESHOLD})")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--simulate", metavar="PROFILES.json",
                        help="evaluate profiles of hit keys instead of probing")
    args = parser.parse_args(argv)

    if args.simulate:
        with open(args.simulate, encoding="utf-8") as handle:
            profiles = json.load(handle)
        results = []
        for profile in profiles:
            verdict = evaluate(set(profile["hits"]), args.threshold)
            results.append({"name": profile["name"], **verdict})
        print(json.dumps(results, ensure_ascii=True, indent=2))
        return 0

    results = [(signal, *signal.probe()) for signal in SIGNALS]
    hits = {signal.key for signal, hit, _ in results if hit}
    verdict = evaluate(hits, args.threshold)
    score = verdict["raw"]

    if args.json:
        print(json.dumps({
            "score": score,
            "max_score": MAX_SCORE,
            "threshold": args.threshold,
            "user_signals": verdict["user_signals"],
            "effective": verdict["effective"],
            "verdict": verdict["verdict"],
            "signals": [
                {
                    "key": signal.key,
                    "label": signal.label,
                    "weight": signal.weight,
                    "scope": signal.scope,
                    "hit": hit,
                    "detail": detail,
                }
                for signal, hit, detail in results
            ],
        }, ensure_ascii=True, indent=2))
        return 0

    print("== region_check: weighted Korea check ==")
    print(f"{'#':>2}  {'signal':<46} {'weight':>6}  {'scope':<7} {'result':<6} detail")
    for index, (signal, hit, detail) in enumerate(results, 1):
        print(
            f"{index:>2}  {signal.label:<46} {signal.weight:>6}  "
            f"{signal.scope:<7} {'HIT' if hit else 'MISS':<6} {detail}"
        )
    print("-" * 100)
    print(f"{'TOTAL':<52} {score:>6} / {MAX_SCORE}  (user signals: {verdict['user_signals']})")
    print(f"{'EFFECTIVE (capped without user/Korean OS evidence)':<52} {verdict['effective']:>6}")
    print(f"{'THRESHOLD':<52} {args.threshold:>6}")
    print(f"VERDICT: {verdict['verdict']}  (raw {score}/{MAX_SCORE}, effective "
          f"{verdict['effective']}, threshold {args.threshold})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
