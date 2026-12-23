#pragma once

#include <intrin.h>
#include <stddef.h>

// Shared freestanding helpers: FNV-1a string hashing plus PEB/LDR based
// module and export resolution.  stub.cpp, anti_vm.cpp, region_check.cpp and
// anti_hook.cpp include this header so the hash constants, loader offsets and
// resolver semantics cannot drift apart between translation units.
//
// Everything is `static inline` (like umbra_crypto.h): the stub is assembled
// by concatenating COFF sections, not by a linker, so each translation unit
// gets its own copy and no external symbol is required.

namespace fs {

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

typedef void *(__stdcall *LoadLibraryA)(const char *);

static const u32 FNV_OFFSET = 0x811C9DC5u;
static const u32 FNV_PRIME = 0x01000193u;

#if defined(_M_X64) || defined(_M_AMD64)
#define FS_IS64 1
#else
#define FS_IS64 0
#endif

#if FS_IS64
#define FS_EXPORT_DIR_OFF 0x88
#else
#define FS_EXPORT_DIR_OFF 0x78
#endif

static inline u32 fnv_step(u32 h, u8 c)
{
	if (c >= 'A' && c <= 'Z')
		c = (u8)(c + 32);
	return (h ^ c) * FNV_PRIME;
}

static inline u32 hash_name(const char *s)
{
	u32 h = FNV_OFFSET;
	while (*s)
		h = fnv_step(h, (u8)*s++);
	return h;
}

static inline u32 hash_ascii(const char *s)
{
	return hash_name(s);
}

static inline u32 hash_wide_n(const wchar_t *w, u32 n)
{
	u32 h = FNV_OFFSET;
	for (u32 i = 0; i < n; i++) {
		wchar_t c = w[i];
		if (c > 0xFF)
			c = '?';
		h = fnv_step(h, (u8)c);
	}
	return h;
}

static inline u32 hash_wide(const wchar_t *w)
{
	u32 h = FNV_OFFSET;
	for (u32 i = 0; w[i]; i++) {
		u32 c = (u16)w[i];
		if (c >= 'A' && c <= 'Z')
			c += 32;
		h = (h ^ c) * FNV_PRIME;
	}
	return h;
}

static inline u8 *peb_ldr_head()
{
#if FS_IS64
	u8 *peb = (u8 *)__readgsqword(0x60);
	return *(u8 **)(peb + 0x18) + 0x10;
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	return *(u8 **)(peb + 0x0C) + 0x0C;
#endif
}

static inline u8 *peb_ldr_head_checked()
{
#if FS_IS64
	u8 *peb = (u8 *)__readgsqword(0x60);
	if (!peb)
		return 0;
	u8 *ldr = *(u8 **)(peb + 0x18);
	return ldr ? ldr + 0x10 : 0;
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	if (!peb)
		return 0;
	u8 *ldr = *(u8 **)(peb + 0x0C);
	return ldr ? ldr + 0x0C : 0;
#endif
}

static inline u8 *ldr_entry_next(u8 *cur)
{
	return *(u8 **)cur;
}

static inline u8 *ldr_entry_base(u8 *cur)
{
#if FS_IS64
	return *(u8 **)(cur + 0x30);
#else
	return *(u8 **)(cur + 0x18);
#endif
}

static inline u32 ldr_entry_image_size(u8 *cur)
{
#if FS_IS64
	return *(u32 *)(cur + 0x40);
#else
	return *(u32 *)(cur + 0x20);
#endif
}

static inline u16 ldr_entry_full_name_len(u8 *cur)
{
#if FS_IS64
	return *(u16 *)(cur + 0x48);
#else
	return *(u16 *)(cur + 0x24);
#endif
}

static inline wchar_t *ldr_entry_full_name_buf(u8 *cur)
{
#if FS_IS64
	return *(wchar_t **)(cur + 0x50);
#else
	return *(wchar_t **)(cur + 0x28);
#endif
}

static inline u16 ldr_entry_name_len(u8 *cur)
{
#if FS_IS64
	return *(u16 *)(cur + 0x58);
#else
	return *(u16 *)(cur + 0x2C);
#endif
}

static inline wchar_t *ldr_entry_name_buf(u8 *cur)
{
#if FS_IS64
	return *(wchar_t **)(cur + 0x60);
#else
	return *(wchar_t **)(cur + 0x30);
#endif
}

static inline void *find_loaded_module_hash(u32 want)
{
	u8 *head = peb_ldr_head();
	u8 *cur = ldr_entry_next(head);
	while (cur && cur != head) {
		u8 *base = ldr_entry_base(cur);
		u16 len = ldr_entry_name_len(cur);
		wchar_t *buf = ldr_entry_name_buf(cur);
		if (base && len >= 2 && buf && hash_wide_n(buf, len / 2) == want)
			return base;
		cur = ldr_entry_next(cur);
	}
	return 0;
}

static inline void *find_export_hash(void *module, u32 want,
                                     LoadLibraryA load, int depth);
static inline void *find_export_ordinal(void *module, u32 ord,
                                       LoadLibraryA load, int depth);

static inline void *resolve_forwarder(const char *fwd, LoadLibraryA load,
                                      int depth)
{
	if (!fwd || depth >= 8)
		return 0;
	char dll[64];
	u32 n = 0;
	while (fwd[n] && fwd[n] != '.' && n < 63) {
		dll[n] = fwd[n];
		n++;
	}
	dll[n] = 0;
	const char *fn = fwd + n;
	if (*fn == '.')
		fn++;
	void *mod = find_loaded_module_hash(hash_name(dll));
	if (!mod && load)
		mod = load(dll);
	if (!mod)
		return 0;
	if (*fn == '#') {
		u32 ord = 0;
		fn++;
		while (*fn >= '0' && *fn <= '9')
			ord = ord * 10 + (u32)(*fn++ - '0');
		return find_export_ordinal(mod, ord, load, depth + 1);
	}
	return find_export_hash(mod, hash_name(fn), load, depth + 1);
}

static inline void *find_export_hash(void *module, u32 want,
                                     LoadLibraryA load, int depth)
{
	if (!module || depth > 8)
		return 0;
	u8 *m = (u8 *)module;
	u32 nt = *(u32 *)(m + 0x3c);
	u32 exp_rva = *(u32 *)(m + nt + FS_EXPORT_DIR_OFF);
	if (!exp_rva)
		return 0;
	u32 exp_size = *(u32 *)(m + nt + FS_EXPORT_DIR_OFF + 4);
	u8 *exp = m + exp_rva;
	u32 nnames = *(u32 *)(exp + 0x18);
	u32 names = *(u32 *)(exp + 0x20);
	u32 funcs = *(u32 *)(exp + 0x1c);
	u32 ords = *(u32 *)(exp + 0x24);
	for (u32 i = 0; i < nnames; i++) {
		const char *nm = (const char *)(m + *(u32 *)(m + names + 4 * i));
		if ((hash_name(nm) & 0x7FFFFFFFu) != (want & 0x7FFFFFFFu))
			continue;
		u32 rva = *(u32 *)(m + funcs + 4 * (u32)*(u16 *)(m + ords + 2 * i));
		if (rva >= exp_rva && rva < exp_rva + exp_size)
			return resolve_forwarder((const char *)(m + rva), load, depth);
		return m + rva;
	}
	return 0;
}

static inline void *find_export_ordinal(void *module, u32 ord,
                                        LoadLibraryA load, int depth)
{
	if (!module || depth > 8)
		return 0;
	u8 *m = (u8 *)module;
	u32 nt = *(u32 *)(m + 0x3c);
	u32 exp_rva = *(u32 *)(m + nt + FS_EXPORT_DIR_OFF);
	if (!exp_rva)
		return 0;
	u32 exp_size = *(u32 *)(m + nt + FS_EXPORT_DIR_OFF + 4);
	u8 *exp = m + exp_rva;
	u32 nfuncs = *(u32 *)(exp + 0x14);
	u32 base = *(u32 *)(exp + 0x10);
	u32 funcs = *(u32 *)(exp + 0x1c);
	if (ord < base || ord - base >= nfuncs)
		return 0;
	u32 rva = *(u32 *)(m + funcs + 4 * (ord - base));
	if (!rva)
		return 0;
	if (rva >= exp_rva && rva < exp_rva + exp_size)
		return resolve_forwarder((const char *)(m + rva), load, depth);
	return m + rva;
}

static inline void *find_module(const char *name)
{
	return find_loaded_module_hash(hash_name(name));
}

static inline void *find_export(void *module, const char *name,
                                LoadLibraryA load, int depth)
{
	return find_export_hash(module, hash_name(name), load, depth);
}

}  // namespace fs
