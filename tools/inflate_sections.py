

import argparse
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import import_protect
import pe_common
import resource_protect
import slot_codec
import umbra_crypto
import fingerprint
from pe_common import align

SECTION_ALIGN = 0x1000
SCN_RX = 0x60000020
SCN_RW = 0xC0000040
STUB_SECTION_SIZE = 0x600

STUB_MAGIC_SLOT = 0x3F4   
STUB_ENTRY_SLOT = 0x3F8   
STUB_TABLE_SLOT = 0x3FC   
STUB_RES_SLOT = 0x400     
STUB_NXIC_SLOT = 0x404    
STUB_DECISION_SLOT = 0x408  
STUB_CONFIG_SLOT = 0x40C  
STUB_TLS_INDEX_SLOT = 0x410  
STUB_TLS_ORIG_SLOT = 0x414   
STUB_REGION_SLOT = 0x418
STUB_MARKER_SLOT = 0x424


GUARD_CF_INSTRUMENTED = 0x00000100
GUARD_PROTECT_DELAYLOAD_IAT = 0x00001000
GUARD_CF_FUNCTION_TABLE_PRESENT = 0x00000400
GUARD_LONGJUMP_TABLE_PRESENT = 0x00010000
GUARD_EHCONT_TABLE_PRESENT = 0x00400000
GUARD_XFG_ENABLED = 0x00800000
GUARD_CASTGUARD_PRESENT = 0x01000000


class PeError(Exception):
    pass


def need(d, off, size, what):
    if off < 0 or size < 0 or off > len(d) - size:
        raise PeError("%s at 0x%X (+0x%X) is outside the %d-byte file"
                      % (what, off, size, len(d)))


def parse(d):
    if len(d) < 0x40:
        raise PeError("file too small for a DOS header (%d bytes)" % len(d))
    e = struct.unpack_from("<I", d, 0x3C)[0]
    need(d, e, 24, "PE header")
    if d[e:e + 4] != b"PE\0\0":
        raise PeError("bad PE signature at 0x%X" % e)
    machine = struct.unpack_from("<H", d, e + 4)[0]
    nsec = struct.unpack_from("<H", d, e + 6)[0]
    soh = struct.unpack_from("<H", d, e + 20)[0]
    opt = e + 24
    need(d, opt, 64, "optional header")
    magic = struct.unpack_from("<H", d, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise PeError("unknown optional-header magic 0x%X" % magic)
    pe32p = magic == 0x20B
    sa, fa = struct.unpack_from("<II", d, opt + 32)
    soi = struct.unpack_from("<I", d, opt + 56)[0]
    sohdr = struct.unpack_from("<I", d, opt + 60)[0]
    entry = struct.unpack_from("<I", d, opt + 16)[0]
    sec = opt + soh
    need(d, sec, 40 * nsec, "section table (%d entries)" % nsec)
    sections = []
    for i in range(nsec):
        o = sec + 40 * i
        name = d[o:o + 8]
        vs, va, rs, rp = struct.unpack_from("<IIII", d, o + 8)
        chars = struct.unpack_from("<I", d, o + 36)[0]
        sections.append(dict(off=o, name=name, vs=vs, va=va, rs=rs, rp=rp,
                             chars=chars))
    ib_off = opt + (24 if pe32p else 28)
    need(d, ib_off, 8 if pe32p else 4, "image base")
    image_base = struct.unpack_from("<Q" if pe32p else "<I", d, ib_off)[0]
    ndirs = 0
    ndirs_off = opt + (108 if pe32p else 92)
    if ndirs_off + 4 <= len(d):
        ndirs = struct.unpack_from("<I", d, ndirs_off)[0]
    dd = opt + (112 if pe32p else 96)
    tls_rva, tls_size = 0, 0
    if ndirs > 9 and dd + 10 * 8 <= len(d):
        tls_rva, tls_size = struct.unpack_from("<II", d, dd + 9 * 8)
    pe = dict(e=e, machine=machine, nsec=nsec, soh=soh, opt=opt,
              pe32p=pe32p, sa=sa, fa=fa, size_of_image=soi,
              size_of_headers=sohdr, entry=entry, sec=sec,
              sections=sections, image_base=image_base, tls=None)
    if tls_rva:
        ptr = 8 if pe32p else 4
        # bytes actually read: AddressOfIndex at +16/+8 and
        # AddressOfCallBacks at +24/+12
        tls_len = 32 if pe32p else 16
        fmt = "<Q" if ptr == 8 else "<I"
        toff = rva_to_off(pe, tls_rva, tls_len)

        def read_ptr(o):
            if o is None or o < 0 or o > len(d) - ptr:
                return None
            return struct.unpack_from(fmt, d, o)[0]

        if toff is not None and toff + tls_len <= len(d):
            if pe32p:
                index_va = struct.unpack_from("<Q", d, toff + 16)[0]
                cb_va = struct.unpack_from("<Q", d, toff + 24)[0]
            else:
                index_va = struct.unpack_from("<I", d, toff + 8)[0]
                cb_va = struct.unpack_from("<I", d, toff + 12)[0]
            cb_rva = cb_va - image_base if cb_va >= image_base else cb_va
            index_rva = index_va - image_base if index_va >= image_base else index_va
            # the stub dereferences AddressOfIndex in the image; reject values
            # outside SizeOfImage instead of handing it an unmapped RVA
            if index_rva >= soi or soi - index_rva < 4:
                index_rva = 0
            first = 0
            callbacks = []
            if cb_rva:
                coff = rva_to_off(pe, cb_rva, ptr)
                if coff is not None:
                    off = coff
                    while len(callbacks) < 64:
                        # each entry must still be mapped file data: a
                        # truncated array must not walk past the section/file
                        entry_off = rva_to_off(pe, cb_rva + (off - coff), ptr)
                        value = read_ptr(entry_off)
                        if value is None or not value:
                            break
                        callbacks.append(value - image_base if value >= image_base else value)
                        off = entry_off + ptr
                    first = read_ptr(coff) or 0
            first_rva = first - image_base if first >= image_base else first
            pe["tls"] = dict(directory_rva=tls_rva, index_va=index_va,
                             index_rva=index_rva, callbacks_va=cb_va,
                             callbacks_rva=cb_rva, first_callback=first,
                             first_callback_rva=first_rva, callbacks=callbacks,
                             ptr=ptr)
    return pe


def rva_to_off(pe, rva, size=1):
    for s in pe["sections"]:
        if s["rp"] and s["va"] <= rva and rva + size <= s["va"] + max(s["vs"], s["rs"]):
            return s["rp"] + (rva - s["va"])
    return None


def nxit_iat_slots(d, pe, table_rva):
    
    if not table_rva:
        return set()
    off = rva_to_off(pe, table_rva, 44)
    if off is None:
        return set()
    magic, ver, flags, count = struct.unpack_from("<4sHHI", d, off)
    key = bytes(d[off + 12:off + 44])
    if magic != import_protect.nxit_magic(key) or ver != 1 or count > 4096:
        return set()
    slots = set()
    for i in range(count):
        rkey = import_protect.record_key(key, i)
        slots.add(struct.unpack_from("<I", d, off + 44 + 12 * i + 8)[0] ^ rkey)
    return slots


def plan_iat_split(sections, slots, names):
    
    by_sec = {}
    for rva in slots:
        for i, s in enumerate(sections):
            if s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]):
                by_sec.setdefault(i, []).append(rva)
                break
    pieces = []
    extra = 0
    iat_no = 0
    for i, s in enumerate(sections):
        rvas = by_sec.get(i)
        if not rvas or (s["chars"] & 0x80000000):
            pieces.append(dict(name=s["name"], va=s["va"], vs=s["vs"],
                               rs=s["rs"], rp=s["rp"], chars=s["chars"]))
            continue
        lo = max(min(rvas) & ~(SECTION_ALIGN - 1), s["va"])
        sec_end = s["va"] + max(s["vs"], s["rs"])
        hi = min((max(rvas) + 8 + SECTION_ALIGN - 1) & ~(SECTION_ALIGN - 1),
                 sec_end)
        iat_no += 1
        
        
        # deliberately not a decoy-marker name: first_stage must not treat the
        # split IAT pages as decoy payloads, and the name itself should not
        # be a recognizable marker.
        name = names.iat(iat_no)
        if lo == s["va"] and hi >= sec_end:
            
            pieces.append(dict(name=name, va=s["va"], vs=s["vs"],
                               rs=s["rs"], rp=s["rp"], chars=SCN_RW))
            continue
        if lo > s["va"]:
            hsz = lo - s["va"]
            pieces.append(dict(name=s["name"], va=s["va"], vs=hsz,
                               rs=hsz, rp=s["rp"], chars=s["chars"]))
            extra += 1
        msz = hi - lo
        pieces.append(dict(name=name, va=lo, vs=msz, rs=msz,
                           rp=s["rp"] + (lo - s["va"]), chars=SCN_RW))
        if hi < sec_end:
            tsz = sec_end - hi
            vsz = max(0, s["vs"] - (hi - s["va"]))
            base = s["name"].rstrip(b"\0")
            tname = s["name"] if base == b".rdata" else (base + b"2")[:8]
            pieces.append(dict(name=tname, va=hi, vs=vsz, rs=tsz,
                               rp=s["rp"] + (hi - s["va"]), chars=s["chars"]))
            extra += 1
    return pieces, extra


def load_config_dir(pe, d):
    dd = pe["opt"] + (112 if pe["pe32p"] else 96)
    return struct.unpack_from("<II", d, dd + 10 * 8)


def load_config_off(pe, d):
    rva, size = load_config_dir(pe, d)
    if not rva:
        return None, 0
    off = rva_to_off(pe, rva, size)
    if off is None:
        return None, 0
    return off, size


def keep_delay_iat_writable(pe, d):
    
    dd = pe["opt"] + (112 if pe["pe32p"] else 96)
    rva, size = struct.unpack_from("<II", d, dd + 13 * 8)
    if not rva:
        return
    off, lc_size = load_config_off(pe, d)
    if off is None:
        return
    flags = lc_get(d, pe, off, lc_size, "GuardFlags")
    if not flags & GUARD_PROTECT_DELAYLOAD_IAT:
        return
    new_flags = flags & ~GUARD_PROTECT_DELAYLOAD_IAT
    if lc_set(d, pe, off, lc_size, "GuardFlags", new_flags):
        print("delay: GuardFlags 0x%X -> 0x%X (delay IAT protection off, "
              ".didat stays writable for the outer packer)"
              % (flags, new_flags))


def fix_load_config(pe, d):
    
    rva, size = load_config_dir(pe, d)
    if not rva:
        return None
    if pe["pe32p"]:  
        min_size, dvrt_off, pair_off = 0xE8, 0xC0, 0xE0
        image_base = struct.unpack_from("<Q", d, pe["opt"] + 24)[0]
        fmt = "<Q"
    else:            
        min_size, dvrt_off, pair_off = 0x8E, 0x78, 0x88
        image_base = struct.unpack_from("<I", d, pe["opt"] + 28)[0]
        fmt = "<I"
    pair_end = pair_off + 6
    off = rva_to_off(pe, rva, size) if size else None
    if off is None:
        
        pair = rva_to_off(pe, rva, pair_end) if size >= pair_end else None
        if pair is None or pair + pair_end > len(d):
            print("loadcfg: warning: directory RVA 0x%X (size 0x%X) is not "
                  "file-mapped; dynamic value reloc pair left unchanged"
                  % (rva, size))
            return None
        old_off, old_sec = struct.unpack_from("<IH", d, pair + pair_off)
        struct.pack_into("<IH", d, pair + pair_off, 0, 0)
        print("loadcfg: warning: directory RVA 0x%X is only partly mapped; "
              "cleared dynamic value reloc %d/0x%X"
              % (rva, old_sec, old_off))
        return (old_sec, old_off, 0, 0)
    if size < min_size:
        
        
        if size >= pair_end:
            old_off, old_sec = struct.unpack_from("<IH", d, off + pair_off)
            struct.pack_into("<IH", d, off + pair_off, 0, 0)
            return (old_sec, old_off, 0, 0)
        return None
    dvrt = struct.unpack_from(fmt, d, off + dvrt_off)[0]
    old_off, old_sec = struct.unpack_from("<IH", d, off + pair_off)
    if dvrt:
        rel = dvrt - image_base
        for i, s in enumerate(pe["sections"]):
            if s["va"] <= rel < s["va"] + max(s["vs"], s["rs"]):
                struct.pack_into("<IH", d, off + pair_off, rel - s["va"], i)
                return (old_sec, old_off, i, rel - s["va"])
        print("loadcfg: warning: dynamic value reloc VA 0x%X is outside the "
              "image; cleared section/offset pair" % dvrt)
    struct.pack_into("<IH", d, off + pair_off, 0, 0)
    return (old_sec, old_off, 0, 0)





LC_FIELDS32 = {
    "SecurityCookie": (0x3C, 4),
    "SEHandlerTable": (0x40, 4), "SEHandlerCount": (0x44, 4),
    "GuardCFCheckFunctionPointer": (0x48, 4),
    "GuardCFDispatchFunctionPointer": (0x4C, 4),
    "GuardCFFunctionTable": (0x50, 4), "GuardCFFunctionCount": (0x54, 4),
    "GuardFlags": (0x58, 4),
    "GuardAddressTakenIatEntryTable": (0x68, 4),
    "GuardAddressTakenIatEntryCount": (0x6C, 4),
    "GuardLongJumpTargetTable": (0x70, 4),
    "GuardLongJumpTargetCount": (0x74, 4),
    "DynamicValueRelocTable": (0x78, 4),
    "GuardEHContinuationTable": (0xA4, 4),
    "GuardEHContinuationCount": (0xA8, 4),
    "GuardXFGCheckFunctionPointer": (0xAC, 4),
    "GuardXFGDispatchFunctionPointer": (0xB0, 4),
    "GuardXFGTableDispatchFunctionPointer": (0xB4, 4),
    "CastGuardOsDeterminedFailureMode": (0xB8, 4),
}
LC_FIELDS64 = {
    "SecurityCookie": (0x58, 8),
    "SEHandlerTable": (0x60, 8), "SEHandlerCount": (0x68, 8),
    "GuardCFCheckFunctionPointer": (0x70, 8),
    "GuardCFDispatchFunctionPointer": (0x78, 8),
    "GuardCFFunctionTable": (0x80, 8), "GuardCFFunctionCount": (0x88, 8),
    "GuardFlags": (0x90, 4),
    "GuardAddressTakenIatEntryTable": (0xA0, 8),
    "GuardAddressTakenIatEntryCount": (0xA8, 8),
    "GuardLongJumpTargetTable": (0xB0, 8),
    "GuardLongJumpTargetCount": (0xB8, 8),
    "DynamicValueRelocTable": (0xC0, 8),
    "GuardEHContinuationTable": (0x108, 8),
    "GuardEHContinuationCount": (0x110, 8),
    "GuardXFGCheckFunctionPointer": (0x118, 8),
    "GuardXFGDispatchFunctionPointer": (0x120, 8),
    "GuardXFGTableDispatchFunctionPointer": (0x128, 8),
    "CastGuardOsDeterminedFailureMode": (0x130, 8),
}
LC_FMT = {2: "<H", 4: "<I", 8: "<Q"}




CFG_SLOT_FIELDS = (
    "GuardCFCheckFunctionPointer",
    "GuardCFDispatchFunctionPointer",
    "GuardXFGCheckFunctionPointer",
    "GuardXFGDispatchFunctionPointer",
    "GuardXFGTableDispatchFunctionPointer",
)
CFG_CORE_SLOT_FIELDS = ("GuardCFCheckFunctionPointer",
                       "GuardCFDispatchFunctionPointer")
CFG_XFG_SLOT_FIELDS = ("GuardXFGCheckFunctionPointer",
                      "GuardXFGDispatchFunctionPointer",
                      "GuardXFGTableDispatchFunctionPointer")


def lc_fields(pe):
    return LC_FIELDS64 if pe["pe32p"] else LC_FIELDS32


def lc_get(d, pe, off, size, name):
    foff, fsize = lc_fields(pe).get(name, (None, None))
    if foff is None or foff + fsize > size:
        return 0
    return struct.unpack_from(LC_FMT[fsize], d, off + foff)[0]


def lc_set(d, pe, off, size, name, value):
    
    foff, fsize = lc_fields(pe).get(name, (None, None))
    if foff is None or foff + fsize > size:
        return False
    struct.pack_into(LC_FMT[fsize], d, off + foff, value)
    return True


def pe_ptr(pe):
    return (8, "<Q") if pe["pe32p"] else (4, "<I")


def va_to_rva(pe, va):
    rva = va - pe["image_base"]
    if 0 <= rva < pe["size_of_image"]:
        return rva
    return None


def table_rva(pe, va):
    
    if not va:
        return None
    rva = va_to_rva(pe, va)
    if rva is not None:
        return rva
    if va < pe["size_of_image"]:
        return va
    return None


def section_for_rva(pe, rva):
    for s in pe["sections"]:
        if s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]):
            return s
    return None


def read_gfids(d, pe, off, size):
    
    flags = lc_get(d, pe, off, size, "GuardFlags")
    stride = 4 + ((flags >> 28) & 0xF)
    table = lc_get(d, pe, off, size, "GuardCFFunctionTable")
    count = lc_get(d, pe, off, size, "GuardCFFunctionCount")
    entries = []
    if table and count:
        rva = table_rva(pe, table)
        toff = rva_to_off(pe, rva, count * stride) if rva is not None else None
        if toff is None:
            print("cfg: warning: GFIDS table VA 0x%X (%d entries) is not fully "
                  "file-mapped; the original table is left in place"
                  % (table, count))
            return None, stride, flags
        for i in range(count):
            o = toff + stride * i
            entries.append((struct.unpack_from("<I", d, o)[0],
                            bytes(d[o + 4:o + stride])))
    return entries, stride, flags


def plan_cfg_remap(pe, d):
    
    off, size = load_config_off(pe, d)
    if off is None:
        return None
    entries, stride, flags = read_gfids(d, pe, off, size)
    if entries is None:
        return None
    ptr, _ = pe_ptr(pe)
    slots = []
    for field in CFG_SLOT_FIELDS:
        va = lc_get(d, pe, off, size, field)
        if not va:
            continue
        rva = va_to_rva(pe, va)
        soff = rva_to_off(pe, rva, ptr) if rva is not None else None
        if soff is None:
            print("cfg: warning: %s slot VA 0x%X is not mapped; field kept"
                  % (field, va))
            continue
        slots.append(dict(field=field, old_va=va,
                          raw=bytes(d[soff:soff + ptr])))
    if not (flags or entries or slots or
            lc_get(d, pe, off, size, "GuardCFFunctionTable")):
        return None
    return dict(off=off, size=size, entries=entries, stride=stride,
                flags=flags, slots=slots, ptr=ptr)


def merge_gfids(entries, targets, stride):
    
    merged = {}
    for rva, meta in entries:
        merged.setdefault(rva, meta)
    added = 0
    for rva in targets:
        if rva in merged:
            continue
        merged[rva] = b"\0" * stride
        added += 1
    return sorted(merged.items(), key=lambda kv: kv[0]), added


def build_cfg_content(plan):
    
    content = bytearray()
    ptr = plan["ptr"]
    slot_offsets = []
    for slot in plan["slots"]:
        while len(content) % ptr:
            content.append(0)
        slot_offsets.append((slot["field"], slot["old_va"], len(content)))
        content += slot["raw"]
    while len(content) % 16:
        content.append(0)
    table_offset = len(content)
    for rva, meta in plan["entries"]:
        content += struct.pack("<I", rva) + meta
    return bytes(content), table_offset, slot_offsets


def table_rvas_ok(pe, d, va, count, need_exec):
    
    if not va or not count:
        return True
    rva = table_rva(pe, va)
    off = rva_to_off(pe, rva, count * 4) if rva is not None else None
    if off is None:
        return False
    for i in range(count):
        entry = struct.unpack_from("<I", d, off + 4 * i)[0]
        if entry == 0:
            continue
        sec = section_for_rva(pe, entry)
        if sec is None:
            return False
        if need_exec and not (sec["chars"] & 0x20000000):
            return False
    return True


def apply_cfg_policy(pe, d, plan, sec_va, table_offset, slot_offsets, policy):
    
    off, size = plan["off"], plan["size"]
    ib = pe["image_base"]
    flags = plan["flags"]
    notes = []

    if plan["entries"] and table_offset is not None:
        tab_rva = sec_va + table_offset
        lc_set(d, pe, off, size, "GuardCFFunctionTable", ib + tab_rva)
        lc_set(d, pe, off, size, "GuardCFFunctionCount", len(plan["entries"]))
        flags |= GUARD_CF_FUNCTION_TABLE_PRESENT
        notes.append("GFIDS %d entries at RVA 0x%X"
                     % (len(plan["entries"]), tab_rva))
    for field, _old, o in slot_offsets:
        lc_set(d, pe, off, size, field, ib + sec_va + o)
        notes.append("%s -> RVA 0x%X" % (field, sec_va + o))

    if policy == "strict":
        for name, flag in (
                ("GuardEHContinuationTable", GUARD_EHCONT_TABLE_PRESENT),
                ("GuardEHContinuationCount", 0),
                ("GuardAddressTakenIatEntryTable", 0),
                ("GuardAddressTakenIatEntryCount", 0),
                ("GuardLongJumpTargetTable", GUARD_LONGJUMP_TABLE_PRESENT),
                ("GuardLongJumpTargetCount", 0),
                ("GuardXFGCheckFunctionPointer", 0),
                ("GuardXFGDispatchFunctionPointer", 0),
                ("GuardXFGTableDispatchFunctionPointer", 0),
                ("CastGuardOsDeterminedFailureMode",
                 GUARD_CASTGUARD_PRESENT)):
            if lc_set(d, pe, off, size, name, 0):
                flags &= ~flag
                notes.append("cleared %s" % name)
    elif policy == "remap":
        
        
        eh_va = lc_get(d, pe, off, size, "GuardEHContinuationTable")
        eh_cnt = lc_get(d, pe, off, size, "GuardEHContinuationCount")
        if (eh_va or eh_cnt) and not table_rvas_ok(pe, d, eh_va, eh_cnt, True):
            lc_set(d, pe, off, size, "GuardEHContinuationTable", 0)
            lc_set(d, pe, off, size, "GuardEHContinuationCount", 0)
            flags &= ~GUARD_EHCONT_TABLE_PRESENT
            notes.append("EH continuation table invalid: cleared + flag")
        iat_va = lc_get(d, pe, off, size, "GuardAddressTakenIatEntryTable")
        iat_cnt = lc_get(d, pe, off, size, "GuardAddressTakenIatEntryCount")
        if (iat_va or iat_cnt) and not table_rvas_ok(pe, d, iat_va, iat_cnt, False):
            lc_set(d, pe, off, size, "GuardAddressTakenIatEntryTable", 0)
            lc_set(d, pe, off, size, "GuardAddressTakenIatEntryCount", 0)
            notes.append("AddressTakenIat table invalid: cleared")
        lj_va = lc_get(d, pe, off, size, "GuardLongJumpTargetTable")
        lj_cnt = lc_get(d, pe, off, size, "GuardLongJumpTargetCount")
        if (lj_va or lj_cnt) and not table_rvas_ok(pe, d, lj_va, lj_cnt, True):
            lc_set(d, pe, off, size, "GuardLongJumpTargetTable", 0)
            lc_set(d, pe, off, size, "GuardLongJumpTargetCount", 0)
            flags &= ~GUARD_LONGJUMP_TABLE_PRESENT
            notes.append("LongJump table invalid: cleared + flag")

    
    
    cg_va = lc_get(d, pe, off, size, "CastGuardOsDeterminedFailureMode")
    if cg_va and va_to_rva(pe, cg_va) is None:
        lc_set(d, pe, off, size, "CastGuardOsDeterminedFailureMode", 0)
        flags &= ~GUARD_CASTGUARD_PRESENT
        notes.append("CastGuard failure mode outside image: cleared + flag")

    
    if not any(lc_get(d, pe, off, size, f) for f in CFG_XFG_SLOT_FIELDS):
        flags &= ~GUARD_XFG_ENABLED
    if not lc_get(d, pe, off, size, "CastGuardOsDeterminedFailureMode"):
        flags &= ~GUARD_CASTGUARD_PRESENT

    
    
    cookie = lc_get(d, pe, off, size, "SecurityCookie")
    if cookie:
        crva = va_to_rva(pe, cookie)
        if crva is None or rva_to_off(pe, crva, 8) is None:
            print("cfg: warning: SecurityCookie VA 0x%X is not file-mapped; "
                  "left unchanged (zeroing it makes the loader fail with "
                  "0xC000007B)" % cookie)

    lc_set(d, pe, off, size, "GuardFlags", flags)
    print("cfg: policy %s: %s" % (policy, "; ".join(notes) if notes else
                                  "fields preserved"))


def reloc_targets(pe, d):
    
    dd = pe["opt"] + (112 if pe["pe32p"] else 96)
    rva, size = struct.unpack_from("<II", d, dd + 5 * 8)
    out = set()
    if not rva or not size:
        return out
    off = rva_to_off(pe, rva, size)
    if off is None:
        return out
    pos = 0
    while pos + 8 <= size:
        page, bsize = struct.unpack_from("<II", d, off + pos)
        if bsize < 8 or pos + bsize > size:
            break
        for j in range((bsize - 8) // 2):
            ent = struct.unpack_from("<H", d, off + pos + 8 + 2 * j)[0]
            typ, delta = ent >> 12, ent & 0xFFF
            if typ in (3, 10):
                out.add(page + delta)
        pos += bsize
    return out


def decoy_stream_key(key, rva, size):
    return umbra_crypto.sha256(b"UMBRA-DECOY-v2" +
                              struct.pack("<III", key & 0xFFFFFFFF,
                                          rva & 0xFFFFFFFF,
                                          size & 0xFFFFFFFF))


def decoy_payloads(master, count):
    """Deterministic plaintext of the decoy sections, in section order.

    The payload stream has its own RNG domain so it does not depend on how
    many random draws the naming or the rest of the pipeline made first.
    """
    rng = random.Random(bytes(master) + b"UMBRA-DECOY-PAYLOAD")
    return [bytes(rng.getrandbits(8) for _ in range(0x1000))
            for _ in range(count)]


def encrypt(payload, key, rva, size):
    stream = umbra_crypto.chacha20_xor(payload, decoy_stream_key(key, rva, size))
    return bytes(struct.pack("<I", key) + stream)


def parse_args(argv):
    ap = argparse.ArgumentParser(
        prog="inflate_sections.py",
        description="Inject the stub, decoy sections and NXIT/NXRS tables")
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("want", nargs="?", type=int, default=32,
                    help="number of decoy sections (default 32)")
    ap.add_argument("seed_pos", nargs="?", metavar="seed",
                    help="master seed (overrides --seed)")
    ap.add_argument("--stub")
    ap.add_argument("--stub32")
    ap.add_argument("--stub-entry", type=lambda t: int(t, 16))
    ap.add_argument("--stub-tls-entry", type=lambda t: int(t, 16), default=0)
    ap.add_argument("--stub-config", type=lambda t: int(t, 16), default=0)
    ap.add_argument("--cfg-policy", choices=("remap", "preserve", "strict"),
                    default="remap")
    ap.add_argument("--cfg-target", action="append", default=[])
    ap.add_argument("--thread-start", action="append", default=[])
    ap.add_argument("--callback", action="append", default=[])
    ap.add_argument("--import-protect", action="store_true")
    ap.add_argument("--resource-protect", action="store_true")
    ap.add_argument("--seed")
    ap.add_argument("--fp")
    ap.add_argument("--allow-tls", action="store_true")
    ap.add_argument("--keep-crt", action="store_true")
    ap.add_argument("--scrub-delay", action="store_true")
    return ap.parse_args(argv)


def main():
    args = parse_args(sys.argv[1:])
    src, dst, want = args.src, args.dst, args.want
    stub_path = args.stub
    stub32_path = args.stub32
    stub_entry = args.stub_entry
    stub_tls_entry = args.stub_tls_entry
    do_imports = args.import_protect
    do_resources = args.resource_protect
    stub_config = args.stub_config & 0xFFFFFFFF
    cfg_policy = args.cfg_policy
    cfg_targets = args.cfg_target
    thread_starts = args.thread_start
    callbacks = args.callback
    fp_path = args.fp
    allow_tls_flag = args.allow_tls
    keep_crt = args.keep_crt
    scrub_delay = args.scrub_delay
    nxit_seed = umbra_crypto.parse_key(args.seed) if args.seed else None
    if args.seed_pos:
        nxit_seed = umbra_crypto.parse_key(args.seed_pos)
    if nxit_seed is None:
        nxit_seed = os.urandom(32)
    master = nxit_seed
    base_key = int.from_bytes(nxit_seed, "little")
    random.seed(master)
    # per-build names for the import/resource side tables; they must not look
    # like the ".nx*" decoy sections or first_stage would try to decrypt them.
    name_tag = "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                       for _ in range(5))
    nxit_name = (".t" + name_tag)[:8].encode()
    nxrs_name = (".r" + name_tag)[:8].encode()
    if (do_imports or do_resources) and not (stub_path or stub32_path):
        print("--import-protect/--resource-protect require --stub/--stub32 "
              "(nothing would resolve the IAT or decrypt the resources)")
        return 1
    d = bytearray(open(src, "rb").read())
    pre = parse(d)
    # per-target section names; reserved sections and the stub never share
    # the decoy marker so first_stage only decrypts actual decoys.
    names = fingerprint.Names(base_key, [s["name"] for s in pre["sections"]])
    fp = fingerprint.load(fp_path)
    if pre["pe32p"]:
        chosen_stub = stub_path or stub32_path
    else:
        chosen_stub = stub32_path or stub_path
    tls_info = pre["tls"]
    use_tls = bool(chosen_stub and stub_tls_entry and tls_info)
    if stub_tls_entry and not tls_info:
        print("--stub-tls-entry given but the image has no TLS directory")
        return 1
    table_rva = 0
    res_rva = 0
    if do_imports:
        d, info = import_protect.protect_bytes(bytes(d), nxit_seed,
                                              allow_tls=use_tls or allow_tls_flag,
                                              keep_delay_helper=not scrub_delay,
                                              keep_crt=keep_crt,
                                              table_name=names.nxit)
        d = bytearray(d)
        table_rva = info["table_rva"]
        print("imports: %d records, %d DLLs, key %s, .nxit RVA 0x%X%s" % (
            info["imports"], info["dlls"], umbra_crypto.key_hex(nxit_seed),
            table_rva, " (TLS allowed)" if use_tls else ""))
    if do_resources:
        
        
        import_protect.expand_headers(import_protect.PE(d), 40)
        d, info = resource_protect.protect_bytes(bytes(d), nxit_seed,
                                                 table_name=names.nxres)
        d = bytearray(d)
        res_rva = info["table_rva"]
        print("resources: %d leaves, %d encrypted, %d manifest skipped, "
              "key %s, .nxres RVA 0x%X" % (
                  info["leaves"], info["protected"], info["skipped_manifest"],
                  umbra_crypto.key_hex(nxit_seed), res_rva))

    pe = parse(d)
    
    
    keep_delay_iat_writable(pe, d)

    
    
    
    
    cfg_state = {}
    for _attempt in range(4):
        first_raw = min([s["rp"] for s in pe["sections"] if s["rp"]] or [pe["size_of_headers"]])
        headers_end = pe["sec"] + 40 * pe["nsec"]
        room = max(0, first_raw - headers_end)

        
        
        
        
        
        split = None
        split_extra = 0
        if do_imports:
            split, split_extra = plan_iat_split(
                pe["sections"], nxit_iat_slots(d, pe, table_rva), names)

        
        
        cfg_plan = plan_cfg_remap(pe, d) if chosen_stub else None
        if cfg_plan is not None:
            if cfg_policy == "preserve":
                cfg_plan["slots"] = []
            elif cfg_policy == "strict":
                cfg_plan["slots"] = [s for s in cfg_plan["slots"]
                                     if s["field"] in CFG_CORE_SLOT_FIELDS]

        
        required = 1 + split_extra
        if chosen_stub:
            required += 1
        if cfg_plan is not None:
            required += 1
        try:
            grew = import_protect.expand_headers(import_protect.PE(d), 40 * required)
        except import_protect.ProtectError as exc:
            print("no header room for new sections: %s" % exc)
            return 1
        if not grew:
            break
        pe = parse(d)

    slots = room // 40
    if chosen_stub:
        slots -= 1
    if cfg_plan is not None:
        slots -= 1
    slots -= split_extra
    count = max(0, min(want, slots))
    if slots <= 0:
        print("no header room for new sections")
        return 1

    last = pe["sections"][-1]
    va = align(last["va"] + max(last["vs"], last["rs"]), pe["sa"])
    raw = align(len(d), pe["fa"])
    d.extend(b"\0" * (raw - len(d)))

    new_sections = []
    if chosen_stub:
        sd = bytearray(open(chosen_stub, "rb").read())
        if stub_entry is None:
            print("--stub/--stub32 require --stub-entry <hex offset> "
                  "(the entry point inside the stub blob)")
            return 1
        if stub_entry < 0 or stub_entry >= len(sd):
            print("--stub-entry 0x%X is outside %s (0x%X bytes)" %
                  (stub_entry, chosen_stub, len(sd)))
            return 1
        if stub_entry + STUB_MAGIC_SLOT < len(sd):
            print("--stub-entry 0x%X puts the slot area (0x%X..) inside %s "
                  "code (0x%X bytes); refusing to clobber the stub" %
                  (stub_entry, stub_entry + STUB_MAGIC_SLOT, chosen_stub,
                   len(sd)))
            return 1
        need = max(stub_entry + STUB_REGION_SLOT + 4,
                   stub_entry + STUB_TLS_ORIG_SLOT + 4,
                   stub_entry + slot_codec.SLOT_BLOCK_END)
        if len(sd) < need:
            sd.extend(b"\0" * (need - len(sd)))
        if len(sd) < STUB_SECTION_SIZE:
            sd.extend(b"\0" * (STUB_SECTION_SIZE - len(sd)))
        
        
        
        
        
        struct.pack_into("<I", sd, stub_entry + STUB_MAGIC_SLOT,
                         fp["stub_magic"] ^ fp["stub_magic_key"])
        struct.pack_into("<I", sd, stub_entry + STUB_TABLE_SLOT, table_rva)
        struct.pack_into("<I", sd, stub_entry + STUB_RES_SLOT, res_rva)
        struct.pack_into("<I", sd, stub_entry + STUB_CONFIG_SLOT, stub_config)
        struct.pack_into("<I", sd, stub_entry + STUB_MARKER_SLOT,
                         names.marker_word())
        if use_tls and tls_info["first_callback_rva"]:
            struct.pack_into("<I", sd, stub_entry + STUB_TLS_INDEX_SLOT,
                             tls_info["index_rva"])
            struct.pack_into("<I", sd, stub_entry + STUB_TLS_ORIG_SLOT,
                             tls_info["first_callback_rva"])
        # everything from 0x3F8 on is stored obfuscated and MACed; the stub
        # decodes it into a stack copy at entry and the packer tools patch it
        # through slot_codec as well.
        slot_codec.encode(sd, stub_entry)
        # The NXIT/NXRS header keys are wrapped under a master derived from
        # the slot key so no plaintext table key remains in the image.
        master = umbra_crypto.master_key(slot_codec.slot_key(sd, stub_entry))
        for rva, label in ((table_rva, b"NXIT-KEY"),
                           (res_rva, b"NXRS-KEY")):
            if not rva:
                continue
            off = rva_to_off(pe, rva, 44)
            if off is not None:
                d[off + 12:off + 44] = umbra_crypto.wrap_key(
                    bytes(d[off + 12:off + 44]), master, label)
        new_sections.append(dict(name=names.stub, data=bytes(sd), stub=True,
                                 chars=SCN_RX))

    if cfg_plan is not None:
        def resolve_target(spec):
            s = spec.strip()
            if s.startswith(("stub+", "stub:", "stub-")):
                # keep the sign: "stub-0x4C0" is an offset below the stub
                offset = int(s[4:], 0) if s[4] in "+-" else int(s[5:], 0)
                return cfg_state["stub_rva"] + offset
            kind = None
            if ":" in s:
                prefix, rest = s.split(":", 1)
                if prefix.lower() in ("rva", "va"):
                    kind, s = prefix.lower(), rest
            value = int(s, 0)
            if kind == "va" or (kind is None and
                               pe["image_base"] <= value):
                return value - pe["image_base"]
            return value

        def build_cfgrm(section_va):
            targets = [cfg_state["stub_rva"]]
            if use_tls and stub_tls_entry:
                targets.append(cfg_state["tls_rva"])
            if tls_info:
                targets.extend(c for c in tls_info["callbacks"] if c)
            for specs, kind in ((thread_starts, "thread"),
                                (callbacks, "callback"),
                                (cfg_targets, "target")):
                for spec in specs:
                    rva = resolve_target(spec)
                    if rva < 0:
                        raise SystemExit("cfg target %s is negative" % spec)
                    targets.append(rva)
                    print("cfg: %s target %s -> RVA 0x%X"
                          % (kind, spec, rva))
            targets = [r for r in dict.fromkeys(targets) if r]
            entries, added = merge_gfids(cfg_plan["entries"], targets,
                                         cfg_plan["stride"] - 4)
            cfg_plan["entries"] = entries
            content, table_off, slot_offs = build_cfg_content(cfg_plan)
            cfg_state.update(sec_va=section_va, table_offset=table_off,
                             slot_offsets=slot_offs, targets=targets)
            print("cfg: GFIDS %d -> %d entries (+%d), entry stride %d, %d "
                  "slots re-homed" % (len(read_gfids(d, pe, cfg_plan["off"],
                                                     cfg_plan["size"])[0]),
                                      len(entries), added,
                                      cfg_plan["stride"], len(slot_offs)))
            return content

        new_sections.append(dict(name=names.cfg, build=build_cfgrm,
                                 stub=False, chars=SCN_RW))

    payloads = decoy_payloads(master, count)
    for i in range(count):
        key = umbra_crypto.prf32(master, b"UMBRA-DECOY-KEY" +
                                struct.pack("<I", i)) or 1
        payload = payloads[i]
        name = names.decoy(i)
        
        
        
        
        
        new_sections.append(dict(name=name, data=bytearray(payload), stub=False,
                                 chars=SCN_RW, decoy_key=key))

    
    
    
    
    
    
    
    final = [dict(name=s["name"], va=s["va"], vs=s["vs"], rs=s["rs"],
                  rp=s["rp"], chars=s["chars"])
             for s in (split if split is not None else pe["sections"])]
    stub_va = None
    for s in new_sections:
        raw = align(raw, pe["fa"])
        if "build" in s:
            s["data"] = s["build"](va)
        if "decoy_key" in s:
            # encrypt the padded payload and store only the obfuscated section
            # key; the stub derives everything else from the section RVA/size.
            size = align(4 + len(s["data"]), pe["fa"])
            plain = bytes(s["data"]) + b"\0" * (size - 4 - len(s["data"]))
            stream = umbra_crypto.chacha20_xor(
                plain, decoy_stream_key(s["decoy_key"], va, size))
            s["data"] = bytearray(b"\0" * 4 + stream)
            struct.pack_into("<I", s["data"], 0,
                             s["decoy_key"] ^ import_protect.mix32(va, size))
        raw_size = align(len(s["data"]), pe["fa"])
        s.update(va=va, rs=raw_size, rp=raw)
        final.append(s)
        if s["stub"]:
            struct.pack_into("<I", d, pe["opt"] + 16, va + stub_entry)
            stub_va = va
            # The OEP is stored as a masked delta from the stub's own RVA
            # plus an HMAC tag; the stub derives the real address at run time.
            slot_codec.set_entry(sd, stub_entry, va + stub_entry, pe["entry"])
            s["data"] = bytes(sd)
            cfg_state["stub_rva"] = va + stub_entry
            cfg_state["tls_rva"] = va + stub_tls_entry
            if use_tls and tls_info["first_callback_rva"]:
                slot_rva = tls_info["callbacks_rva"]
                rel = reloc_targets(pe, d)
                if rel and slot_rva not in rel:
                    raise SystemExit(
                        "TLS callback slot RVA 0x%X has no base relocation; "
                        "refusing to break ASLR" % slot_rva)
                coff = rva_to_off(pe, slot_rva, tls_info["ptr"])
                if coff is None:
                    raise SystemExit("TLS callback array is not mapped")
                stub_va_entry = pe["image_base"] + va + stub_tls_entry
                fmt = "<Q" if tls_info["ptr"] == 8 else "<I"
                d[coff:coff + tls_info["ptr"]] = struct.pack(fmt, stub_va_entry)
                print("tls: callback[0] 0x%X -> stub 0x%X (orig 0x%X, index RVA "
                      "0x%X, %d more callbacks kept)" % (
                          tls_info["first_callback"], stub_va_entry,
                          pe["image_base"] + tls_info["first_callback_rva"],
                          tls_info["index_rva"],
                          len(tls_info["callbacks"]) - 1))
        raw += raw_size
        va = align(va + raw_size, pe["sa"])

    header_off = pe["sec"]  
    body = bytearray()
    for i, s in enumerate(final):
        vsize = len(s["data"]) if "data" in s else s["vs"]
        d[header_off + 40 * i:header_off + 40 * i + 40] = struct.pack(
            "<8sIIIIIIHHI", s["name"], vsize, s["va"], s["rs"], s["rp"],
            0, 0, 0, 0, s["chars"])
        if "data" in s:
            body.extend(s["data"])
            body.extend(b"\0" * (s["rs"] - len(s["data"])))

    d.extend(body)

    if cfg_plan is not None and "sec_va" in cfg_state:
        apply_cfg_policy(pe, d, cfg_plan, cfg_state["sec_va"],
                         cfg_state["table_offset"],
                         cfg_state["slot_offsets"], cfg_policy)
    struct.pack_into("<H", d, pe["e"] + 6, len(final))
    
    
    fixed = fix_load_config(parse(d), d)
    if fixed:
        print("loadcfg: dynamic value reloc section/offset %d/0x%X -> %d/0x%X"
              % (fixed[0], fixed[1], fixed[2], fixed[3]))
    struct.pack_into("<I", d, pe["opt"] + 56, va)
    open(dst, "wb").write(d)
    print("added %d sections%s%s%s%s%s%s (%d bytes) -> %s" % (
        len(new_sections), " incl. stub" if chosen_stub else "",
        " + CFG remap" if "sec_va" in cfg_state else "",
        " + import protection" if do_imports else "",
        " + IAT split" if split_extra else "",
        " + resource protection" if do_resources else "",
        " + TLS chain" if use_tls else "", len(body), dst))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PeError as exc:
        print("error: %s" % exc, file=sys.stderr)
        sys.exit(1)
