/*
 * Private-IAT bootstrap stub for tools/private_iat.py.
 *
 * The tool removes the image's import descriptors, appends a .piat section
 * and points the entry point (or the first TLS callback) at this stub.  The
 * stub resolves every import again, writes the real addresses into the
 * original IAT slots and transfers control to the saved entry point.
 *
 * It is compiled freestanding: no CRT, no string literals and no writable
 * static data.  Every buffer lives on the stack, so the object only carries
 * .text$mn code and the blob stays position independent.
 *
 * .piat layout (see build_payload() in private_iat.py):
 *
 *   +0x00  header  "PIAT", u16 version, u16 flags, u32 count, u32 seed,
 *                  u32 names_rva, u32 slots_rva, u32 stub_entry_rva,
 *                  u32 stub_tls_entry_rva (0 when unused)
 *   +0x20  count * { u32 slot_rva, u32 private_slot_rva, u32 key }
 *         u32 name_rva[count]
 *         pointer private_slots[count]
 *         name blobs: u16 dll_len, u16 fn_len, u16 ordinal, u16 flags,
 *                     dll bytes, function bytes
 *
 * Slot block at stub_entry_rva (and stub_tls_entry_rva):
 *   +0x3F8 u32 original entry RVA      +0x3FC u32 table RVA
 *   +0x400 u32 original TLS callback RVA
 */

#include <intrin.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#if defined(_M_X64) || defined(_M_AMD64)
#define PIAT_64 1
typedef unsigned long long uptr;
#else
#define PIAT_64 0
typedef unsigned int uptr;
#endif

typedef void *(__stdcall *tLoadLibraryA)(const char *);
typedef void *(__stdcall *tGetProcAddress)(void *, const char *);
typedef int(__stdcall *tVirtualProtect)(void *, uptr, u32, u32 *);

/* ------------------------------------------------------------ PEB access */

static u8 *piat_image_base(void)
{
#if PIAT_64
	u8 *peb = (u8 *)__readgsqword(0x60);
	return peb ? *(u8 **)(peb + 0x10) : 0;
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	return peb ? *(u8 **)(peb + 0x08) : 0;
#endif
}

static u8 *piat_ldr(void)
{
#if PIAT_64
	u8 *peb = (u8 *)__readgsqword(0x60);
	return peb ? *(u8 **)(peb + 0x18) : 0;
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	return peb ? *(u8 **)(peb + 0x0C) : 0;
#endif
}

/* ------------------------------------------------------- export walking */

static int piat_streq(const char *a, const char *b, u32 max)
{
	for (u32 i = 0; i < max && i < 64; i++) {
		if (a[i] != b[i])
			return 0;
		if (!a[i])
			return 1;
	}
	return 0;
}

static void *piat_export(void *module, const char *want)
{
	u8 *m = (u8 *)module;
	if (!m || m[0] != 'M' || m[1] != 'Z')
		return 0;
	u32 nt = *(u32 *)(m + 0x3C);
	if (nt < 4 || nt > 0x1000)
		return 0;
	if (m[nt] != 'P' || m[nt + 1] != 'E' || m[nt + 2] || m[nt + 3])
		return 0;
	u16 magic = *(u16 *)(m + nt + 24);
	u32 dd;
	if (magic == 0x20B)
		dd = 112;
	else if (magic == 0x10B)
		dd = 96;
	else
		return 0;
	u32 soi = *(u32 *)(m + nt + 24 + 56);
	u32 exp_rva = *(u32 *)(m + nt + 24 + dd);
	u32 exp_size = *(u32 *)(m + nt + 24 + dd + 4);
	if (!exp_rva || exp_rva >= soi || exp_size < 40 ||
	    exp_size > soi - exp_rva)
		return 0;
	u8 *exp = m + exp_rva;
	u32 nfuncs = *(u32 *)(exp + 0x14);
	u32 nnames = *(u32 *)(exp + 0x18);
	u32 funcs = *(u32 *)(exp + 0x1C);
	u32 names = *(u32 *)(exp + 0x20);
	u32 ords = *(u32 *)(exp + 0x24);
	if (nnames > 0x10000 || nfuncs > 0x10000 || !funcs || !names || !ords)
		return 0;
	if (names >= soi || ords >= soi || funcs >= soi)
		return 0;
	if (nnames > (soi - names) / 4 || nnames > (soi - ords) / 2 ||
	    nfuncs > (soi - funcs) / 4)
		return 0;
	for (u32 i = 0; i < nnames; i++) {
		u32 nrva = *(u32 *)(m + names + 4 * i);
		if (nrva >= soi)
			continue;
		if (!piat_streq((const char *)(m + nrva), want, soi - nrva))
			continue;
		u32 oi = *(u16 *)(m + ords + 2 * i);
		if (oi >= nfuncs)
			return 0;
		u32 frva = *(u32 *)(m + funcs + 4 * oi);
		if (!frva || frva >= soi)
			return 0;
		if (frva >= exp_rva && frva < exp_rva + exp_size)
			return 0; /* forwarder: keep looking in the other modules */
		return m + frva;
	}
	return 0;
}

static void *piat_find_export(const char *want)
{
	u8 *ldr = piat_ldr();
	if (!ldr)
		return 0;
#if PIAT_64
	u8 *head = ldr + 0x10;
#else
	u8 *head = ldr + 0x0C;
#endif
	u8 *cur = *(u8 **)head;
	for (u32 guard = 0; cur && cur != head && guard < 512; guard++) {
#if PIAT_64
		u8 *base = *(u8 **)(cur + 0x30);
#else
		u8 *base = *(u8 **)(cur + 0x18);
#endif
		void *hit = piat_export(base, want);
		if (hit)
			return hit;
		cur = *(u8 **)cur;
	}
	return 0;
}

/* -------------------------------------------------------- PIAT parsing */

static u8 *piat_section(u8 *image, u32 *size_out)
{
	if (!image || image[0] != 'M' || image[1] != 'Z')
		return 0;
	u32 nt = *(u32 *)(image + 0x3C);
	if (nt < 4 || nt > 0x1000)
		return 0;
	u16 count = *(u16 *)(image + nt + 6);
	u16 opt = *(u16 *)(image + nt + 20);
	u8 *sec = image + nt + 24 + opt;
	for (u16 i = 0; i < count; i++, sec += 40) {
		if (sec[0] != '.' || sec[1] != 'p' || sec[2] != 'i' ||
		    sec[3] != 'a' || sec[4] != 't' || sec[5])
			continue;
		u32 size = *(u32 *)(sec + 8);
		if (!size)
			size = *(u32 *)(sec + 16);
		*size_out = size;
		return image + *(u32 *)(sec + 12);
	}
	return 0;
}

/* The header sits after the stub blob inside .piat, so locate it by its
 * magic and cross-check that its pointers stay inside the same section. */
static u8 *piat_table(u8 *image, u32 size_of_image)
{
	u32 sec_size = 0;
	u8 *sec = piat_section(image, &sec_size);
	if (!sec || sec_size < 32)
		return 0;
	u32 sec_rva = (u32)(sec - image);
	if (sec_rva >= size_of_image)
		return 0;
	if (sec_size > size_of_image - sec_rva)
		sec_size = size_of_image - sec_rva;
	for (u32 off = 0; off + 32 <= sec_size; off += 4) {
		u8 *t = sec + off;
		if (*(u32 *)t != 0x54414950u /* "PIAT" */)
			continue;
		if (*(u16 *)(t + 4) != 1 || *(u16 *)(t + 6) != 0)
			continue;
		u32 count = *(u32 *)(t + 8);
		u32 names_rva = *(u32 *)(t + 16);
		u32 slots_rva = *(u32 *)(t + 20);
		u32 stub_entry_rva = *(u32 *)(t + 24);
		u32 tls_entry_rva = *(u32 *)(t + 28);
		if (!count || count > 0x10000)
			continue;
		if (names_rva < sec_rva || names_rva >= sec_rva + sec_size)
			continue;
		if (slots_rva < sec_rva || slots_rva >= sec_rva + sec_size)
			continue;
		if (!stub_entry_rva || stub_entry_rva > size_of_image - 0x404)
			continue;
		if (tls_entry_rva && tls_entry_rva > size_of_image - 0x404)
			continue;
		return t;
	}
	return 0;
}

static int piat_resolve(u8 *image, u8 *table, u32 size_of_image)
{
	if (!image || !table)
		return 0;
	if (*(u32 *)table != 0x54414950u /* "PIAT" */ ||
	    *(u16 *)(table + 4) != 1)
		return 0;
	u32 count = *(u32 *)(table + 8);
	u32 names_rva = *(u32 *)(table + 16);
	if (!count || count > 0x10000 || names_rva >= size_of_image)
		return 0;
	if (count > (size_of_image - names_rva) / 4)
		return 0;

	char load_name[13];
	load_name[0] = 'L'; load_name[1] = 'o'; load_name[2] = 'a';
	load_name[3] = 'd'; load_name[4] = 'L'; load_name[5] = 'i';
	load_name[6] = 'b'; load_name[7] = 'r'; load_name[8] = 'a';
	load_name[9] = 'r'; load_name[10] = 'y'; load_name[11] = 'A';
	load_name[12] = 0;
	char gpa_name[15];
	gpa_name[0] = 'G'; gpa_name[1] = 'e'; gpa_name[2] = 't';
	gpa_name[3] = 'P'; gpa_name[4] = 'r'; gpa_name[5] = 'o';
	gpa_name[6] = 'c'; gpa_name[7] = 'A'; gpa_name[8] = 'd';
	gpa_name[9] = 'd'; gpa_name[10] = 'r'; gpa_name[11] = 'e';
	gpa_name[12] = 's'; gpa_name[13] = 's'; gpa_name[14] = 0;
	char vp_name[15];
	vp_name[0] = 'V'; vp_name[1] = 'i'; vp_name[2] = 'r';
	vp_name[3] = 't'; vp_name[4] = 'u'; vp_name[5] = 'a';
	vp_name[6] = 'l'; vp_name[7] = 'P'; vp_name[8] = 'r';
	vp_name[9] = 'o'; vp_name[10] = 't'; vp_name[11] = 'e';
	vp_name[12] = 'c'; vp_name[13] = 't'; vp_name[14] = 0;
	tLoadLibraryA load = (tLoadLibraryA)piat_find_export(load_name);
	tGetProcAddress gpa = (tGetProcAddress)piat_find_export(gpa_name);
	tVirtualProtect vp = (tVirtualProtect)piat_find_export(vp_name);
	if (!load || !gpa)
		return 0;

	u8 *names = image + names_rva;
	u8 *rec = table + 32;
	for (u32 i = 0; i < count; i++, rec += 12) {
		u32 slot_rva = *(u32 *)rec;
		u32 name_rva = *(u32 *)(names + 4 * i);
		if (!slot_rva || slot_rva > size_of_image - sizeof(void *))
			continue;
		if (name_rva >= size_of_image)
			continue;
		u8 *blob = image + name_rva;
		if (name_rva + 8 > size_of_image)
			continue;
		u16 dll_len = *(u16 *)blob;
		u16 fn_len = *(u16 *)(blob + 2);
		u16 ordinal = *(u16 *)(blob + 4);
		if (!dll_len || dll_len > 255 || fn_len > 255)
			continue;
		if (name_rva + 8 + dll_len + fn_len > size_of_image)
			continue;
		char dll[256];
		char fn[256];
		/* volatile: keep the compiler from turning these copies into a
		 * memcpy call - the stub has no CRT to provide one. */
		for (u32 k = 0; k < dll_len; k++)
			((volatile char *)dll)[k] = (char)blob[8 + k];
		dll[dll_len] = 0;
		for (u32 k = 0; k < fn_len; k++)
			((volatile char *)fn)[k] = (char)blob[8 + dll_len + k];
		fn[fn_len] = 0;
		void *module = load(dll);
		if (!module)
			continue;
		void *proc = 0;
		if (ordinal)
			proc = gpa(module, (const char *)(uptr)ordinal);
		else if (fn_len)
			proc = gpa(module, fn);
		if (!proc || !vp)
			continue;
		/* The IAT normally sits in read-only pages. */
		u8 *addr = image + slot_rva;
		uptr page = (uptr)addr & ~(uptr)0xFFF;
		uptr last = ((uptr)addr + sizeof(void *) - 1) & ~(uptr)0xFFF;
		u32 span = (u32)(last - page) + 0x1000;
		u32 old = 0;
		if (!vp((void *)page, span, 0x04 /* PAGE_READWRITE */, &old))
			continue;
		*(uptr *)addr = (uptr)proc;
		u32 tmp = 0;
		vp((void *)page, span, old, &tmp);
	}
	return 1;
}

static u32 piat_size_of_image(u8 *image)
{
	u32 nt = *(u32 *)(image + 0x3C);
	return *(u32 *)(image + nt + 24 + 56);
}

/* --------------------------------------------------------------- entries */

#if PIAT_64
/* First TLS callback when the image needs imports before its entry point. */
extern "C" void __stdcall piat_tls_entry(void *hinst, u32 reason, void *reserved)
{
	u8 *image = piat_image_base();
	if (!image)
		return;
	u32 size_of_image = piat_size_of_image(image);
	u8 *table = piat_table(image, size_of_image);
	if (!table)
		return;
	piat_resolve(image, table, size_of_image);
	u32 tls_entry_rva = *(u32 *)(table + 28);
	if (!tls_entry_rva)
		return;
	u32 orig = *(u32 *)(image + tls_entry_rva + 0x400);
	if (!orig || orig >= size_of_image)
		return;
	void (__stdcall *cb)(void *, u32, void *) =
	    (void (__stdcall *)(void *, u32, void *))(image + orig);
	cb(hinst, reason, reserved);
}
#endif

extern "C" void piat_entry()
{
	u8 *image = piat_image_base();
	if (!image)
		return;
	u32 size_of_image = piat_size_of_image(image);
	u8 *table = piat_table(image, size_of_image);
	if (!table)
		return;
	u32 stub_entry_rva = *(u32 *)(table + 24);
	u32 orig_entry = *(u32 *)(image + stub_entry_rva + 0x3F8);
	piat_resolve(image, table, size_of_image);
	if (!orig_entry || orig_entry >= size_of_image)
		return;
	void (*entry)() = (void (*)())(image + orig_entry);
	entry();
}
