 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#include <intrin.h>
#include <stddef.h>
#include "anti_hook.h"
#include "freestanding.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long i32;
typedef size_t uptr;  

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

using fs::FNV_OFFSET;
using fs::fnv_step;
using fs::hash_ascii;
using fs::hash_wide_n;
 
#define H_NTQIP 0xDDEAABCAu  
#define H_NTQSI 0xE054604Au  
#define H_NTSIT 0x97085561u  
#define H_NTGCT 0x1A946DF0u  
#define H_NTQO 0x4ECB007Au  
#define H_NTCLOSE 0xE049C205u  
#define H_NTCTE 0xDE10F3DAu  
#define H_NTOF 0xE6762C9Du  
#define H_NTCS 0xDC4604C2u  
#define H_NTMVOS 0x6A12920Eu  
#define H_NTDLL 0xA62A3B3Bu  
#define H_NTUVOS 0x6447EE25u
#define H_KERNEL32 0xA3E6F6C3u
#define H_VIRTUALQUERY 0xEE64F538u

/* Known endpoint-security user-mode modules.  A match is only trusted
 * when the module also carries a plausible Authenticode certificate
 * directory, so an unsigned module cannot borrow the name. */
#define H_EDR_MPCLIENT 0x7E521F8Du
#define H_EDR_MPOAV 0xDB051174u
#define H_EDR_MPENGINE 0x0EF50EC0u
#define H_EDR_MPSVC 0x6C15DEA8u
#define H_EDR_SYSFER 0xE98F7CDDu
#define H_EDR_CYVERA 0x1A9655BFu
#define H_EDR_HMPALERT 0xDF421AF2u
#define H_EDR_CSFALCON 0xCCDE98B4u
#define H_EDR_SENTINEL 0x881EF464u
#define H_EDR_ATCUF 0x5779C1BEu
#define H_EDR_MFEHIDK 0x120B27F1u

#define AH_CERT_MIN 0x40
#define AH_CERT_MAX 0x400000u

#define AH_MAX_MODULES 256
#define AH_MAX_NT 1024

 
 
 

static void zero_mem(void *p, u64 n)
{
	u8 *b = (u8 *)p;
	for (u64 i = 0; i < n; i++)
		b[i] = 0;
}




 
 
 

static bool pe_ok(const void *module)
{
	const u8 *m = (const u8 *)module;
	if (!m)
		return false;
	if (m[0] != 'M' || m[1] != 'Z')
		return false;
	u32 nt = *(const u32 *)(m + 0x3C);
	if (nt < 4 || nt > 0x1000)
		return false;
	return m[nt] == 'P' && m[nt + 1] == 'E' && m[nt + 2] == 0 && m[nt + 3] == 0;
}

static u32 pe_nt(const u8 *m)
{
	return *(const u32 *)(m + 0x3C);
}

 
 
static bool pe64(const void *module)
{
	const u8 *m = (const u8 *)module;
	if (!pe_ok(m))
		return false;
	u16 magic = *(const u16 *)(m + pe_nt(m) + 24);
	return magic == 0x20B || magic == 0x10B;
}

 
static u32 pe_dir_off(const void *module)
{
	const u8 *m = (const u8 *)module;
	return *(const u16 *)(m + pe_nt(m) + 24) == 0x20B ? 112 : 96;
}

static u32 pe_size_of_image(const void *module)
{
	const u8 *m = (const u8 *)module;
	if (!pe64(m))
		return 0;
	return *(const u32 *)(m + pe_nt(m) + 24 + 56);
}

static u32 pe_dir_rva(const void *module, u32 idx)
{
	const u8 *m = (const u8 *)module;
	if (!pe64(m) || idx >= 16)
		return 0;
	return *(const u32 *)(m + pe_nt(m) + 24 + pe_dir_off(m) + idx * 8);
}

static u32 pe_dir_size(const void *module, u32 idx)
{
	const u8 *m = (const u8 *)module;
	if (!pe64(m) || idx >= 16)
		return 0;
	return *(const u32 *)(m + pe_nt(m) + 24 + pe_dir_off(m) + 4 + idx * 8);
}

 
static bool in_image(const void *module, const void *p, u64 len)
{
	const u8 *m = (const u8 *)module;
	if (!m || !pe64(m))
		return false;
	u32 size = pe_size_of_image(m);
	if (size < 0x1000)
		return false;
	u64 base = (u64)m;
	u64 q = (u64)p;
	if (q < base)
		return false;
	u64 off = q - base;
	if (off > size)
		return false;
	return len <= size - off;
}

 
static const char *image_cstr(const void *module, u32 rva, u32 max)
{
	const u8 *m = (const u8 *)module;
	if (!m || !pe64(m) || !max)
		return 0;
	u32 soi = pe_size_of_image(m);
	if (rva >= soi)
		return 0;
	const char *s = (const char *)(m + rva);
	u64 avail = soi - rva;
	if (avail > max)
		avail = max;
	for (u64 i = 0; i < avail; i++) {
		if (s[i] == 0)
			return s;
	}
	return 0;
}

 
 
 

typedef struct {
	u8 *base;
	u32 size;
	u16 full_len;
	wchar_t *full_buf;
	u16 base_len;
	wchar_t *base_buf;
} AH_MODULE;

typedef struct {
	AH_MODULE *mods;
	int nmods;
} AH_CTX;

static bool edr_module_name(u32 h)
{
	return h == H_EDR_MPCLIENT || h == H_EDR_MPOAV ||
	       h == H_EDR_MPENGINE || h == H_EDR_MPSVC ||
	       h == H_EDR_SYSFER || h == H_EDR_CYVERA ||
	       h == H_EDR_HMPALERT || h == H_EDR_CSFALCON ||
	       h == H_EDR_SENTINEL || h == H_EDR_ATCUF ||
	       h == H_EDR_MFEHIDK;
}

/* The security directory is a file offset/size pair.  Only the range is
 * checked here (the certificate itself is not mapped); a signed EDR
 * module has a size in the Authenticode range. */
static bool signed_range(u32 off, u32 size)
{
	if (!off || size < AH_CERT_MIN || size > AH_CERT_MAX)
		return false;
	if (off > 0xFFFFFFFFu - size)
		return false;
	return true;
}

static bool module_is_trusted_edr(const AH_MODULE *mo)
{
	if (!mo || !mo->base || !mo->base_buf || mo->base_len < 2)
		return false;
	if (!edr_module_name(hash_wide_n(mo->base_buf, mo->base_len / 2)))
		return false;
	return signed_range(pe_dir_rva(mo->base, 4), pe_dir_size(mo->base, 4));
}

static int ldr_modules(AH_MODULE *out, int max)
{
	u8 *head = fs::peb_ldr_head_checked();
	if (!head)
		return 0;
	u8 *cur = fs::ldr_entry_next(head);
	int n = 0;
	for (int guard = 0; cur && cur != head && guard < 4096; guard++) {
		if (n < max) {
			AH_MODULE *mo = &out[n];
			mo->base = fs::ldr_entry_base(cur);
			mo->size = fs::ldr_entry_image_size(cur);
			mo->full_len = fs::ldr_entry_full_name_len(cur);
			mo->full_buf = fs::ldr_entry_full_name_buf(cur);
			mo->base_len = fs::ldr_entry_name_len(cur);
			mo->base_buf = fs::ldr_entry_name_buf(cur);
			n++;
		}
		cur = fs::ldr_entry_next(cur);
	}
	return n;
}

static int find_module(AH_MODULE *mods, int n, u32 want)
{
	for (int i = 0; i < n; i++) {
		AH_MODULE *mo = &mods[i];
		if (!mo->base || !mo->base_buf || mo->base_len < 2)
			continue;
		if (hash_wide_n(mo->base_buf, mo->base_len / 2) == want)
			return i;
	}
	return -1;
}

static bool in_any_image(AH_CTX *ctx, const void *p)
{
	u64 q = (u64)p;
	for (int i = 0; i < ctx->nmods; i++) {
		AH_MODULE *mo = &ctx->mods[i];
		if (!mo->base || mo->size < 0x1000)
			continue;
		u64 b = (u64)mo->base;
		if (q >= b && q - b < mo->size)
			return true;
	}
	return false;
}

static bool module_has_base(AH_CTX *ctx, const void *base)
{
	for (int i = 0; i < ctx->nmods; i++) {
		if ((const void *)ctx->mods[i].base == base)
			return true;
	}
	return false;
}

 
 
 

typedef struct {
	u8 *m;
	u32 soi;
	u32 exp_rva;
	u32 exp_size;
	u32 nnames;
	u32 nfuncs;
	u32 ord_base;
	u32 names;
	u32 funcs;
	u32 ords;
} AH_EXPORTS;

 
static int exports_init(void *module, AH_EXPORTS *e)
{
	zero_mem(e, sizeof(*e));
	u8 *m = (u8 *)module;
	if (!pe64(m))
		return 2;
	e->m = m;
	e->soi = pe_size_of_image(m);
	u32 rva = pe_dir_rva(m, 0);
	u32 size = pe_dir_size(m, 0);
	if (!rva)
		return 0;
	if (size < 40 || rva >= e->soi || size > e->soi - rva)
		return 2;
	u8 *exp = m + rva;
	e->exp_rva = rva;
	e->exp_size = size;
	e->nfuncs = *(u32 *)(exp + 0x14);
	e->nnames = *(u32 *)(exp + 0x18);
	e->ord_base = *(u32 *)(exp + 0x10);
	e->funcs = *(u32 *)(exp + 0x1C);
	e->names = *(u32 *)(exp + 0x20);
	e->ords = *(u32 *)(exp + 0x24);
	if (e->nnames > 0x10000 || e->nfuncs > 0x10000)
		return 2;
	if ((e->nnames && (!e->names || !e->ords)) ||
	    (e->nfuncs && !e->funcs))
		return 2;
	if (e->names >= e->soi || e->funcs >= e->soi || e->ords >= e->soi)
		return 2;
	if (!in_image(m, m + e->names, (u64)e->nnames * 4))
		return 2;
	if (!in_image(m, m + e->funcs, (u64)e->nfuncs * 4))
		return 2;
	if (!in_image(m, m + e->ords, (u64)e->nnames * 2))
		return 2;
	return 1;
}

static void *resolve_export_hash(AH_CTX *ctx, AH_EXPORTS *e, u32 want,
                                 int depth, u8 **owner);
static void *resolve_export_ord(AH_CTX *ctx, AH_EXPORTS *e, u32 ord,
                                int depth, u8 **owner);
static void *follow_forwarder(AH_CTX *ctx, AH_EXPORTS *e, u32 rva,
                              int depth, u8 **owner);

static void *follow_forwarder(AH_CTX *ctx, AH_EXPORTS *e, u32 rva,
                              int depth, u8 **owner)
{
	if (!ctx || !e || depth >= 8)
		return 0;
	if (rva < e->exp_rva || rva >= e->exp_rva + e->exp_size)
		return 0;
	const char *fwd =
	    image_cstr(e->m, rva, e->exp_rva + e->exp_size - rva);
	if (!fwd)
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
	int mi = find_module(ctx->mods, ctx->nmods, hash_ascii(dll));
	if (mi < 0)
		return 0;  
	AH_EXPORTS sub;
	if (exports_init(ctx->mods[mi].base, &sub) != 1)
		return 0;
	if (fn[0] == '#') {
		u32 ord = 0;
		fn++;
		while (*fn >= '0' && *fn <= '9')
			ord = ord * 10 + (u32)(*fn++ - '0');
		return resolve_export_ord(ctx, &sub, ord, depth + 1, owner);
	}
	return resolve_export_hash(ctx, &sub, hash_ascii(fn), depth + 1, owner);
}

static void *resolve_export_hash(AH_CTX *ctx, AH_EXPORTS *e, u32 want,
                                 int depth, u8 **owner)
{
	if (!ctx || !e || !e->m || depth > 8)
		return 0;
	for (u32 i = 0; i < e->nnames; i++) {
		u32 nrva = *(const u32 *)(e->m + e->names + 4 * i);
		const char *nm = image_cstr(e->m, nrva, 512);
		if (!nm)
			continue;
		if ((hash_ascii(nm) & 0x7FFFFFFFu) != (want & 0x7FFFFFFFu))
			continue;
		u32 oi = *(const u16 *)(e->m + e->ords + 2 * i);
		if (oi >= e->nfuncs)
			return 0;
		u32 rva = *(const u32 *)(e->m + e->funcs + 4 * oi);
		if (!rva)
			return 0;
		if (rva >= e->exp_rva && rva < e->exp_rva + e->exp_size)
			return follow_forwarder(ctx, e, rva, depth, owner);
		if (owner)
			*owner = e->m;
		return e->m + rva;
	}
	return 0;
}

static void *resolve_export_ord(AH_CTX *ctx, AH_EXPORTS *e, u32 ord,
                                int depth, u8 **owner)
{
	if (!ctx || !e || !e->m || depth > 8)
		return 0;
	if (ord < e->ord_base || ord - e->ord_base >= e->nfuncs)
		return 0;
	u32 rva = *(const u32 *)(e->m + e->funcs + 4 * (ord - e->ord_base));
	if (!rva)
		return 0;
	if (rva >= e->exp_rva && rva < e->exp_rva + e->exp_size)
		return follow_forwarder(ctx, e, rva, depth, owner);
	if (owner)
		*owner = e->m;
	return e->m + rva;
}

 
 
 

static void check_eat(AH_CTX *ctx, int mi, AH_SIGNALS *s)
{
	AH_EXPORTS e;
	int r = exports_init(ctx->mods[mi].base, &e);
	if (r == 0)
		return;
	if (r == 2) {
		s->iat_mismatch++;
		return;
	}
	u8 *m = e.m;
	for (u32 f = 0; f < e.nfuncs; f++) {
		u32 rva = *(const u32 *)(m + e.funcs + 4 * f);
		if (!rva)
			continue;
		if (rva >= e.exp_rva && rva < e.exp_rva + e.exp_size) {
			 
			u32 max = e.exp_rva + e.exp_size - rva;
			if (!image_cstr(m, rva, max))
				s->iat_mismatch++;
		} else if (rva >= e.soi) {
			s->iat_mismatch++;
		}
	}
	for (u32 i = 0; i < e.nnames; i++) {
		u32 nrva = *(const u32 *)(m + e.names + 4 * i);
		if (!image_cstr(m, nrva, 512))
			s->iat_mismatch++;
		u32 oi = *(const u16 *)(m + e.ords + 2 * i);
		if (oi >= e.nfuncs)
			s->iat_mismatch++;
	}
}

/* Full export walk over every loaded image - the expensive half of the
 * IAT/EAT family, kept out of the startup path. */
static void check_eat_all(AH_CTX *ctx, AH_SIGNALS *s)
{
	for (int mi = 0; mi < ctx->nmods; mi++) {
		AH_MODULE *mo = &ctx->mods[mi];
		if (!mo->base || !pe64(mo->base))
			continue;
		if (module_is_trusted_edr(mo)) {
			s->trusted_edr++;
			continue;
		}
		check_eat(ctx, mi, s);
	}
}

static void check_iat(AH_CTX *ctx, AH_SIGNALS *s, bool deep)
{
	for (int mi = 0; mi < ctx->nmods; mi++) {
		AH_MODULE *mo = &ctx->mods[mi];
		u8 *m = mo->base;
		if (!m || !pe64(m))
			continue;
		if (module_is_trusted_edr(mo)) {
			s->trusted_edr++;
			continue;
		}
		u32 soi = pe_size_of_image(m);
		u32 imp_rva = pe_dir_rva(m, 1);
		u32 imp_size = pe_dir_size(m, 1);
		if (!imp_rva)
			continue;
		if (imp_rva >= soi || imp_size < 20 || imp_size > soi - imp_rva) {
			s->iat_mismatch++;
			continue;
		}
		u32 ndesc = imp_size / 20;
		if (ndesc > 4096)
			ndesc = 4096;
		for (u32 d = 0; d < ndesc; d++) {
			const u8 *desc = m + imp_rva + d * 20;
			u32 oft = *(const u32 *)(desc);
			u32 namerva = *(const u32 *)(desc + 12);
			u32 ft = *(const u32 *)(desc + 16);
			if (!oft && !namerva && !ft)
				break;
			if (!namerva || ft > soi - sizeof(void *))
				continue;
			const char *dllname = image_cstr(m, namerva, 260);
			if (!dllname) {
				s->iat_mismatch++;
				continue;
			}
			int oi = find_module(ctx->mods, ctx->nmods,
			                     hash_ascii(dllname));
			u32 thunk = oft ? oft : ft;
			if (thunk > soi - sizeof(void *))
				continue;
			for (u32 ti = 0; ti < 65536; ti++) {
				u64 toff = (u64)thunk + (u64)ti * sizeof(void *);
				u64 ioff = (u64)ft + (u64)ti * sizeof(void *);
				if (toff + sizeof(void *) > soi ||
				    ioff + sizeof(void *) > soi)
					break;
				u64 tv;
				u64 slot;
#if IS64
				tv = *(const u64 *)(m + toff);
				slot = *(const u64 *)(m + ioff);
#else
				tv = *(const u32 *)(m + toff);
				slot = *(const u32 *)(m + ioff);
#endif
				if (!tv)
					break;
				s->iat_checked++;
				if (!slot)
					continue;
				bool ok;
				if (!oft) {
					 
					ok = oi >= 0
					         ? in_image(ctx->mods[oi].base,
					                    (const void *)slot, 1)
					         : in_any_image(ctx, (const void *)slot);
				} else {
					u32 fh = 0;
					u32 ord = 0;
					bool by_ord = false;
#if IS64
					if (tv & 0x8000000000000000ull) {
#else
					if (tv & 0x80000000u) {
#endif
						by_ord = true;
						ord = (u32)(tv & 0xFFFF);
					} else {
						u32 hint = (u32)(tv & 0x7FFFFFFF);
						if (hint >= soi - 2) {
							s->iat_mismatch++;
							continue;
						}
						const char *fn =
						    image_cstr(m, hint + 2, 512);
						if (!fn) {
							s->iat_mismatch++;
							continue;
						}
						fh = hash_ascii(fn);
					}
					u8 *owner = 0;
					void *expected = 0;
					/* Resolving the owning export for every
					 * thunk is the costly half; the shallow
					 * pass only checks that the slot points
					 * into some loaded image. */
					if (deep && oi >= 0) {
						AH_EXPORTS e;
						if (exports_init(ctx->mods[oi].base,
						                 &e) == 1) {
							if (by_ord)
								expected = resolve_export_ord(
								    ctx, &e, ord, 0, &owner);
							else
								expected = resolve_export_hash(
								    ctx, &e, fh, 0, &owner);
						}
					}
					if (expected && owner)
						ok = in_image(owner,
						              (const void *)slot, 1);
					else
						ok = in_any_image(
						    ctx, (const void *)slot);
				}
				if (!ok)
					s->iat_mismatch++;
			}
		}
	}
}

 
 
 

typedef struct {
	u32 ssn;
	u32 len;
} AH_STUB;

 
 
static bool parse_syscall_stub(const u8 *p, u32 avail, AH_STUB *out)
{
	if (!p || avail < 14)
		return false;
	u32 i = 0;
	for (int guard = 0; guard < 6; guard++) {
		if (i + 4 <= avail && p[i] == 0xF3 && p[i + 1] == 0x0F &&
		    p[i + 2] == 0x1E && p[i + 3] == 0xFA) {
			i += 4;
			continue;
		}
		if (i + 2 <= avail && p[i] == 0x8B && p[i + 1] == 0xFF) {
			i += 2;
			continue;
		}
		if (i + 1 <= avail && p[i] == 0x90) {
			i++;
			continue;
		}
		break;
	}
	if (i + 3 > avail || p[i] != 0x4C || p[i + 1] != 0x8B ||
	    p[i + 2] != 0xD1)
		return false;
	i += 3;
	if (i + 5 > avail || p[i] != 0xB8)
		return false;
	u32 ssn = (u32)p[i + 1] | ((u32)p[i + 2] << 8) |
	          ((u32)p[i + 3] << 16) | ((u32)p[i + 4] << 24);
	i += 5;
	u32 limit = i + 20;
	if (limit > avail)
		limit = avail;
	while (i + 2 <= limit) {
		if (p[i] == 0x0F && p[i + 1] == 0x05) {
			out->ssn = ssn;
			out->len = i + 2;
			return true;
		}
		i++;
	}
	return false;
}

static bool is_watch(u32 h)
{
	return h == H_NTQIP ||
	       h == H_NTQSI ||
	       h == H_NTSIT ||
	       h == H_NTGCT ||
	       h == H_NTQO ||
	       h == H_NTCLOSE ||
	       h == H_NTCTE;
}

 
 
 

typedef struct {
	u16 Length;
	u16 MaximumLength;
	wchar_t *Buffer;
} AH_US;

typedef struct {
	u32 Length;
#if IS64
	u32 pad0;
#endif
	void *RootDirectory;
	void *ObjectName;
	u32 Attributes;
#if IS64
	u32 pad1;
#endif
	void *SecurityDescriptor;
	void *SecurityQualityOfService;
} AH_OA;

typedef struct {
#if IS64
	u64 Status;
	u64 Information;
#else
	i32 Status;
	u32 Information;
#endif
} AH_IOSB;

typedef struct {
	u8 *view;
	u64 size;
} AH_FRESH;

typedef i32(__stdcall *tNtOpenFile)(void **, u32, AH_OA *, AH_IOSB *, u32,
                                   u32);
typedef i32(__stdcall *tNtCreateSection)(void **, u32, AH_OA *, void *, uptr,
                                        u32, void *);
typedef i32(__stdcall *tNtMapViewOfSection)(void *, void *, void **, uptr,
                                           uptr, uptr *, uptr *, u32, u32,
                                           u32);
typedef i32(__stdcall *tNtUnmapViewOfSection)(void *, void *);
typedef i32(__stdcall *tNtClose)(void *);

 
static u8 *file_rva(u8 *f, u64 fsize, u32 rva, u32 need)
{
	if (!f || fsize < 0x40 || !need)
		return 0;
	if (f[0] != 'M' || f[1] != 'Z')
		return 0;
	u32 nt = *(u32 *)(f + 0x3C);
	if ((u64)nt + 24 > fsize)
		return 0;
	u16 nsec = *(u16 *)(f + nt + 6);
	u16 opt = *(u16 *)(f + nt + 20);
	if (opt < 64 || (u64)nt + 24 + opt > fsize)
		return 0;
	u32 hdr_size = *(u32 *)(f + nt + 24 + 60);
	if (rva < hdr_size) {
		if ((u64)rva + need > fsize)
			return 0;
		return f + rva;
	}
	u64 sec = (u64)nt + 24 + opt;
	if (sec + (u64)nsec * 40 > fsize)
		return 0;
	for (u16 i = 0; i < nsec; i++, sec += 40) {
		u32 vs = *(u32 *)(f + sec + 8);
		u32 va = *(u32 *)(f + sec + 12);
		u32 rs = *(u32 *)(f + sec + 16);
		u32 rp = *(u32 *)(f + sec + 20);
		u32 sz = vs < rs ? vs : rs;
		if (rva < va || rva - va >= sz)
			continue;
		u32 off = rva - va;
		if ((u64)off + need > rs)
			return 0;
		if ((u64)rp + off + need > fsize)
			return 0;
		return f + rp + off;
	}
	return 0;
}

static bool fresh_export(u8 *f, u64 fsize, u32 want, u32 *out)
{
	if (!f || fsize < 0x100 || f[0] != 'M' || f[1] != 'Z')
		return false;
	u32 nt = *(u32 *)(f + 0x3C);
	if ((u64)nt + 24 > fsize)
		return false;
	u16 opt = *(u16 *)(f + nt + 20);
	u64 optoff = (u64)nt + 24;
	u16 magic = *(u16 *)(f + optoff);
	if (opt < 96 || optoff + opt > fsize)
		return false;
	if (magic != 0x20B && magic != 0x10B)
		return false;
	u32 dd = magic == 0x20B ? 112 : 96;
	u32 exp_rva = *(u32 *)(f + optoff + dd);
	u32 exp_size = *(u32 *)(f + optoff + dd + 4);
	if (!exp_rva)
		return false;
	u8 *exp = file_rva(f, fsize, exp_rva, 40);
	if (!exp)
		return false;
	u32 nnames = *(u32 *)(exp + 0x18);
	u32 funcs = *(u32 *)(exp + 0x1C);
	u32 names = *(u32 *)(exp + 0x20);
	u32 ords = *(u32 *)(exp + 0x24);
	if (nnames > 0x10000)
		return false;
	for (u32 i = 0; i < nnames; i++) {
		u64 noff = (u64)names + 4ull * i;
		u64 ooff = (u64)ords + 2ull * i;
		if (noff > 0xFFFFFFFFull || ooff > 0xFFFFFFFFull)
			return false;
		u8 *np = file_rva(f, fsize, (u32)noff, 4);
		if (!np)
			return false;
		u32 nrva = *(u32 *)np;
		u8 *nm = file_rva(f, fsize, nrva, 1);
		if (!nm)
			continue;
		u64 rem = fsize - (u64)(nm - f);
		if (rem > 512)
			rem = 512;
		u32 h = FNV_OFFSET;
		u64 k = 0;
		for (; k < rem && nm[k]; k++)
			h = fnv_step(h, nm[k]);
		if (k >= rem || h != want)
			continue;
		u8 *op = file_rva(f, fsize, (u32)ooff, 2);
		if (!op)
			return false;
		u32 oi = *(u16 *)op;
		u64 foff = (u64)funcs + 4ull * oi;
		if (foff > 0xFFFFFFFFull)
			return false;
		u8 *fp = file_rva(f, fsize, (u32)foff, 4);
		if (!fp)
			return false;
		u32 frva = *(u32 *)fp;
		if (!frva)
			return false;
		if (frva >= exp_rva && frva < exp_rva + exp_size)
			return false;  
		*out = frva;
		return true;
	}
	return false;
}

static bool map_ntdll_fresh(AH_CTX *ctx, int nt_idx, AH_FRESH *out)
{
	zero_mem(out, sizeof(*out));
	if (!ctx || nt_idx < 0 || nt_idx >= ctx->nmods)
		return false;
	AH_MODULE *nt = &ctx->mods[nt_idx];
	if (!nt->full_buf || nt->full_len < 8)
		return false;
	AH_EXPORTS e;
	if (exports_init(nt->base, &e) != 1)
		return false;
	tNtOpenFile open_file = (tNtOpenFile)resolve_export_hash(
	    ctx, &e, H_NTOF, 0, 0);
	tNtCreateSection create_section = (tNtCreateSection)resolve_export_hash(
	    ctx, &e, H_NTCS, 0, 0);
	tNtMapViewOfSection map_view = (tNtMapViewOfSection)resolve_export_hash(
	    ctx, &e, H_NTMVOS, 0, 0);
	tNtClose close = (tNtClose)resolve_export_hash(ctx, &e,
	                                              H_NTCLOSE, 0, 0);
	if (!open_file || !create_section || !map_view || !close)
		return false;

	u32 n = nt->full_len / 2;
	if (n > 300)
		return false;
	wchar_t path[320];
	u32 prefix = 0;
	if (!(n >= 4 && nt->full_buf[0] == '\\' && nt->full_buf[1] == '?' &&
	      nt->full_buf[2] == '?' && nt->full_buf[3] == '\\')) {
		path[0] = '\\';
		path[1] = '?';
		path[2] = '?';
		path[3] = '\\';
		prefix = 4;
	}
	for (u32 i = 0; i < n; i++)
		path[prefix + i] = nt->full_buf[i];
	path[prefix + n] = 0;
	u32 bytes = (prefix + n) * 2;

	AH_US us;
	us.Length = (u16)bytes;
	us.MaximumLength = (u16)(bytes + 2);
	us.Buffer = path;

	AH_OA oa;
	zero_mem(&oa, sizeof(oa));
	oa.Length = (u32)sizeof(AH_OA);
	oa.ObjectName = &us;
	oa.Attributes = 0x40;  

	AH_IOSB iosb;
	zero_mem(&iosb, sizeof(iosb));

	void *file = 0;
	i32 st = open_file(&file, 0x120089, &oa, &iosb, 7, 0x20 | 0x40);
	if (st < 0 || !file)
		return false;
	void *section = 0;
	st = create_section(&section, 4, 0, 0, 2, 0x8000000, file);
	if (st < 0 || !section) {
		close(file);
		return false;
	}
	void *view = 0;
	uptr view_size = 0;
	st = map_view(section, (void *)-1, &view, 0, 0, 0, &view_size, 1, 0, 2);
	close(section);
	close(file);
	if (st < 0 || !view || !view_size)
		return false;
	out->view = (u8 *)view;
	out->size = view_size;
	return true;
}

static int ntdll_index(AH_CTX *ctx, AH_SIGNALS *s)
{
	int nt_idx = -1;
	int nt_count = 0;
	for (int i = 0; i < ctx->nmods; i++) {
		AH_MODULE *mo = &ctx->mods[i];
		if (mo->base && mo->base_buf && mo->base_len >= 2 &&
		    hash_wide_n(mo->base_buf, mo->base_len / 2) == H_NTDLL) {
			if (nt_idx < 0)
				nt_idx = i;
			nt_count++;
		}
	}
	if (nt_idx >= 0 && nt_count > 1) {
		 
		s->notes |= AH_NOTE_MULTI_NTDLL;
		return -1;
	}
	return nt_idx;
}

/* Cheap half: syscall-stub/SSN sanity on the live ntdll only. */
static void check_ntdll(AH_CTX *ctx, AH_SIGNALS *s)
{
	int nt_idx = ntdll_index(ctx, s);
	if (nt_idx < 0)
		return;
	AH_EXPORTS e;
	if (exports_init(ctx->mods[nt_idx].base, &e) != 1)
		return;
	for (u32 i = 0; i < e.nnames; i++) {
		u32 nrva = *(const u32 *)(e.m + e.names + 4 * i);
		const char *nm = image_cstr(e.m, nrva, 512);
		if (!nm || nm[0] != 'N' || nm[1] != 't')
			continue;
		u32 oi = *(const u16 *)(e.m + e.ords + 2 * i);
		if (oi >= e.nfuncs)
			continue;
		u32 rva = *(const u32 *)(e.m + e.funcs + 4 * oi);
		if (!rva || rva >= e.soi)
			continue;
		if (rva >= e.exp_rva && rva < e.exp_rva + e.exp_size)
			continue;  
		u32 avail = e.soi - rva;
		if (avail > 48)
			avail = 48;
		AH_STUB live;
		live.ssn = 0;
		live.len = 0;
		bool lv = parse_syscall_stub(e.m + rva, avail, &live);
		if (lv && live.ssn > 0x2000)
			s->ssn_mismatch++;
		if (is_watch(hash_ascii(nm)) && !lv) {
			u8 b0 = e.m[rva];
			if (b0 == 0xE9 || b0 == 0xEB || b0 == 0x68 ||
			    (b0 == 0xFF && avail > 1 && e.m[rva + 1] == 0x25))
				s->ssn_mismatch++;
		}
	}
}

static u32 prologue_diff(const u8 *live, const u8 *fresh, u32 n)
{
	for (u32 k = 0; k < n; k++) {
		if (live[k] != fresh[k])
			return 1;
	}
	return 0;
}

/* Expensive half: map a fresh ntdll from disk and compare every Nt stub
 * (SSN) plus the watched prologues against the live image. */
static void check_ntdll_fresh(AH_CTX *ctx, AH_SIGNALS *s)
{
	int nt_idx = ntdll_index(ctx, s);
	if (nt_idx < 0)
		return;
	AH_EXPORTS e;
	if (exports_init(ctx->mods[nt_idx].base, &e) != 1)
		return;
	AH_FRESH fresh;
#ifdef UMBRA_PROFILE
	u64 t_map = __rdtsc();
#endif
	bool have_fresh = map_ntdll_fresh(ctx, nt_idx, &fresh);
#ifdef UMBRA_PROFILE
	s->prof_fresh += __rdtsc() - t_map;
#endif
	if (have_fresh)
		s->notes |= AH_NOTE_FRESH_NTDLL;

	u32 nt_rva[AH_MAX_NT];
	u32 nt_ssn[AH_MAX_NT];
	u32 nt_n = 0;

	for (u32 i = 0; i < e.nnames; i++) {
		u32 nrva = *(const u32 *)(e.m + e.names + 4 * i);
		const char *nm = image_cstr(e.m, nrva, 512);
		if (!nm || nm[0] != 'N' || nm[1] != 't')
			continue;
		u32 oi = *(const u16 *)(e.m + e.ords + 2 * i);
		if (oi >= e.nfuncs)
			continue;
		u32 rva = *(const u32 *)(e.m + e.funcs + 4 * oi);
		if (!rva || rva >= e.soi)
			continue;
		if (rva >= e.exp_rva && rva < e.exp_rva + e.exp_size)
			continue;  
		u32 avail = e.soi - rva;
		if (avail > 48)
			avail = 48;
		AH_STUB live;
		live.ssn = 0;
		live.len = 0;
		bool lv = parse_syscall_stub(e.m + rva, avail, &live);
		if (lv && live.ssn <= 0x2000 && nt_n < AH_MAX_NT) {
			nt_rva[nt_n] = rva;
			nt_ssn[nt_n] = live.ssn;
			nt_n++;
		}
		u32 h = hash_ascii(nm);
		u32 frva = 0;
		bool have_export =
		    have_fresh && fresh_export(fresh.view, fresh.size, h, &frva);
		if (have_export) {
			u8 *fp = file_rva(fresh.view, fresh.size, frva, 32);
			AH_STUB fr;
			fr.ssn = 0;
			fr.len = 0;
			bool fv = fp && parse_syscall_stub(fp, 32, &fr);
			if (fv) {
				s->ssn_checked++;
				if (!lv || live.ssn != fr.ssn)
					s->ssn_mismatch++;
			}
			if (is_watch(h) && fp) {
				s->prologue_checked++;
				u32 n = 32;
				if (n > avail)
					n = avail;
#ifdef UMBRA_PROFILE
				u64 t_pr = __rdtsc();
#endif
				if (prologue_diff(e.m + rva, fp, n))
					s->prologue_diff++;
#ifdef UMBRA_PROFILE
				s->prof_fresh += __rdtsc() - t_pr;
#endif
			}
		} else if (!have_fresh) {
			if (lv && live.ssn > 0x2000)
				s->ssn_mismatch++;
			if (is_watch(h) && !lv) {
				u8 b0 = e.m[rva];
				if (b0 == 0xE9 || b0 == 0xEB || b0 == 0x68 ||
				    (b0 == 0xFF && avail > 1 &&
				     e.m[rva + 1] == 0x25))
					s->ssn_mismatch++;
			}
		}
	}

	if (!have_fresh && nt_n > 1) {
		s->notes |= AH_NOTE_EXPORT_ORDER;
		 
		u32 dups = 0;
		for (u32 a = 0; a < nt_n; a++)
			for (u32 b = a + 1; b < nt_n; b++)
				if (nt_ssn[a] == nt_ssn[b])
					dups++;
		if (dups > 4)
			s->ssn_mismatch += dups - 4;
		 
		for (u32 a = 1; a < nt_n; a++) {
			u32 r = nt_rva[a];
			u32 v = nt_ssn[a];
			u32 b = a;
			while (b > 0 && nt_rva[b - 1] > r) {
				nt_rva[b] = nt_rva[b - 1];
				nt_ssn[b] = nt_ssn[b - 1];
				b--;
			}
			nt_rva[b] = r;
			nt_ssn[b] = v;
		}
		u32 bad = 0;
		for (u32 a = 0; a < nt_n; a++) {
			i32 d = (i32)nt_ssn[a] - (i32)a;
			if (d > 2 || d < -2)
				bad++;
		}
		if (bad > 4)
			s->ssn_mismatch++;
	}

	if (have_fresh) {
		tNtUnmapViewOfSection unmap =
		    (tNtUnmapViewOfSection)resolve_export_hash(
		        ctx, &e, H_NTUVOS, 0, 0);
		if (unmap)
			unmap((void *)-1, fresh.view);
	}
}

 
 
 

typedef struct {
	void *BaseAddress;
	void *AllocationBase;
	u32 AllocationProtect;
#if IS64
	u16 PartitionId;
	u16 pad0;
	u64 RegionSize;
	u32 State;
	u32 Protect;
	u32 Type;
	u32 pad1;
#else
	u32 RegionSize;
	u32 State;
	u32 Protect;
	u32 Type;
#endif
} AH_MBI;

typedef uptr(__stdcall *tVirtualQuery)(const void *, AH_MBI *, uptr);

#define MEM_IMAGE 0x1000000u

static tVirtualQuery resolve_vq(AH_CTX *ctx, AH_SIGNALS *s)
{
	tVirtualQuery vq = 0;
	int ki = find_module(ctx->mods, ctx->nmods, H_KERNEL32);
	if (ki >= 0) {
		AH_EXPORTS e;
		if (exports_init(ctx->mods[ki].base, &e) == 1)
			vq = (tVirtualQuery)resolve_export_hash(
			    ctx, &e, H_VIRTUALQUERY, 0, 0);
	}
	if (!vq)
		s->notes |= AH_NOTE_NO_VIRTUALQUERY;
	return vq;
}

/* Cheap half: bounds and image identity of the modules the loader lists. */
static void check_module_bounds(AH_CTX *ctx, AH_SIGNALS *s)
{
	tVirtualQuery vq = resolve_vq(ctx, s);
	for (int i = 0; i < ctx->nmods; i++) {
		AH_MODULE *mo = &ctx->mods[i];
		s->modules_checked++;
		u8 *b = mo->base;
		u32 sz = mo->size;
		bool bad = false;
		if (!b || sz < 0x1000)
			bad = true;
#if IS64
		else if ((u64)b + sz > 0x7FFFFFFF0000ull)
			bad = true;
#else
		else if ((u32)b + sz < (u32)b || (u32)b + sz > 0x80000000u)
			bad = true;
#endif
		else if (!pe64(b))
			bad = true;
		else if (pe_size_of_image(b) != sz)
			bad = true;
		if (!bad && vq) {
			AH_MBI mbi;
			zero_mem(&mbi, sizeof(mbi));
			if (!vq(b, &mbi, sizeof(mbi)) ||
			    mbi.Type != MEM_IMAGE || mbi.AllocationBase != b) {
				bad = true;
			} else {
				AH_MBI last;
				zero_mem(&last, sizeof(last));
				if (!vq(b + sz - 1, &last, sizeof(last)) ||
				    last.AllocationBase != b ||
				    last.Type != MEM_IMAGE)
					bad = true;
			}
		}
		if (bad) {
			if (module_is_trusted_edr(mo))
				s->trusted_edr++;
			else
				s->private_module++;
		}
	}
}

/* Expensive half: walk the whole user address space looking for image
 * mappings that the loader does not know about. */
static void check_module_space(AH_CTX *ctx, AH_SIGNALS *s)
{
	tVirtualQuery vq = resolve_vq(ctx, s);
	if (!vq)
		return;
	 
	 
	u64 addr = 0x10000;
	u64 end = 0x7FFFFFFF0000ull;
	for (u32 guard = 0; addr < end && guard < 0x100000; guard++) {
		AH_MBI mbi;
		zero_mem(&mbi, sizeof(mbi));
		if (!vq((const void *)addr, &mbi, sizeof(mbi)) ||
		    !mbi.RegionSize) {
			addr += 0x10000;
			continue;
		}
		u64 next = (u64)mbi.BaseAddress + mbi.RegionSize;
		if (mbi.Type == MEM_IMAGE && mbi.AllocationBase &&
		    (u64)mbi.BaseAddress == (u64)mbi.AllocationBase) {
			if (!module_has_base(ctx, mbi.AllocationBase))
				s->private_module++;
		}
		if (next <= addr)
			next = addr + 0x10000;
		addr = next;
	}
}

 
 
 

static u32 cap_signal(u32 v)
{
	return v > AH_SIGNAL_CAP ? AH_SIGNAL_CAP : v;
}

static u32 compute_score(const AH_SIGNALS *s)
{
	return AH_WEIGHT_IAT * cap_signal(s->iat_mismatch) +
	       AH_WEIGHT_SSN * cap_signal(s->ssn_mismatch) +
	       AH_WEIGHT_PROLOGUE * cap_signal(s->prologue_diff) +
	       AH_WEIGHT_PRIVATE_MODULE * cap_signal(s->private_module);
}

static u32 scan_impl(AH_SIGNALS *s, u32 mask)
{
	if (!s)
		return 0;
	zero_mem(s, sizeof(*s));
	AH_MODULE mods[AH_MAX_MODULES];
	int n = ldr_modules(mods, AH_MAX_MODULES);
	if (n <= 0)
		return 0;
	AH_CTX ctx;
	ctx.mods = mods;
	ctx.nmods = n;
#ifdef UMBRA_PROFILE
	u64 t0;
#endif
	if (mask & AH_MASK_IAT) {
#ifdef UMBRA_PROFILE
		t0 = __rdtsc();
#endif
		check_iat(&ctx, s, false);
#ifdef UMBRA_PROFILE
		s->prof_iat += __rdtsc() - t0;
#endif
	}
	if (mask & AH_MASK_IAT_DEEP) {
#ifdef UMBRA_PROFILE
		t0 = __rdtsc();
#endif
		check_iat(&ctx, s, true);
#ifdef UMBRA_PROFILE
		s->prof_iat_deep += __rdtsc() - t0;
#endif
	}
	if (mask & AH_MASK_EAT) {
#ifdef UMBRA_PROFILE
		t0 = __rdtsc();
#endif
		check_eat_all(&ctx, s);
#ifdef UMBRA_PROFILE
		s->prof_eat += __rdtsc() - t0;
#endif
	}
	if (mask & AH_MASK_SSN) {
#ifdef UMBRA_PROFILE
		t0 = __rdtsc();
#endif
		check_ntdll(&ctx, s);
#ifdef UMBRA_PROFILE
		s->prof_ssn += __rdtsc() - t0;
#endif
	}
	if (mask & AH_MASK_FRESH) {
#ifdef UMBRA_PROFILE
		t0 = __rdtsc();
#endif
		check_ntdll_fresh(&ctx, s);
#ifdef UMBRA_PROFILE
		s->prof_fresh += __rdtsc() - t0;
#endif
	}
	if (mask & AH_MASK_MODULES) {
#ifdef UMBRA_PROFILE
		t0 = __rdtsc();
#endif
		check_module_bounds(&ctx, s);
#ifdef UMBRA_PROFILE
		s->prof_modules += __rdtsc() - t0;
#endif
	}
	if (mask & AH_MASK_SPACE) {
#ifdef UMBRA_PROFILE
		t0 = __rdtsc();
#endif
		check_module_space(&ctx, s);
#ifdef UMBRA_PROFILE
		s->prof_space += __rdtsc() - t0;
#endif
	}
	s->score = compute_score(s);
	return s->score;
}

extern "C" ah_u32 ah_check_iat(AH_SIGNALS *signals)
{
	return scan_impl(signals, AH_MASK_IAT_DEEP | AH_MASK_EAT);
}

extern "C" ah_u32 ah_check_ntdll(AH_SIGNALS *signals)
{
	return scan_impl(signals, AH_MASK_SSN | AH_MASK_FRESH);
}

extern "C" ah_u32 ah_check_modules(AH_SIGNALS *signals)
{
	return scan_impl(signals, AH_MASK_MODULES | AH_MASK_SPACE);
}

extern "C" ah_u32 anti_hook_scan(AH_SIGNALS *signals)
{
	return scan_impl(signals, AH_MASK_ALL);
}

extern "C" ah_u32 anti_hook_scan_mask(AH_SIGNALS *signals, ah_u32 mask)
{
	return scan_impl(signals, mask);
}
