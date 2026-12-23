 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#include <intrin.h>

#include "region_check.h"

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef wchar_t wchar;

#define FNV_OFFSET 0x811C9DC5u
#define FNV_PRIME 0x01000193u

#define HKEY_CURRENT_USER ((void *)(u64)0x80000001ULL)
#define HKEY_LOCAL_MACHINE ((void *)(u64)0x80000002ULL)
#define KEY_READ 0x20019u
#define REG_SZ 1u
#define REG_EXPAND_SZ 2u
#define REG_MULTI_SZ 7u
#define REG_DWORD 4u
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu
#define INVALID_HANDLE ((void *)(u64)0xFFFFFFFFFFFFFFFFULL)

typedef void *(__stdcall *tLoadLibraryA)(const char *);

 
 
 

static u32 fnv_step(u32 h, u8 c)
{
	if (c >= 'A' && c <= 'Z')
		c = (u8)(c + 32);
	return (h ^ c) * FNV_PRIME;
}

static u32 hash_name(const char *s)
{
	u32 h = FNV_OFFSET;
	while (*s)
		h = fnv_step(h, (u8)*s++);
	return h;
}

static u32 hash_wide_n(const wchar *w, u32 n)
{
	u32 h = FNV_OFFSET;
	for (u32 i = 0; i < n; i++) {
		wchar c = w[i];
		if (c > 0xFF)
			c = '?';
		h = fnv_step(h, (u8)c);
	}
	return h;
}

 
 
static u32 hash_wide(const wchar *w)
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

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

#if IS64
#define PEB_PTR() ((u8 *)__readgsqword(0x60))
#else
#define PEB_PTR() ((u8 *)__readfsdword(0x30))
#endif

static void *find_loaded_module_hash(u32 want)
{
	u8 *peb = PEB_PTR();
#if IS64
	u8 *ldr = *(u8 **)(peb + 0x18);
	u8 *head = ldr + 0x10;
#else
	u8 *ldr = *(u8 **)(peb + 0x0C);
	u8 *head = ldr + 0x0C;
#endif
	u8 *cur = *(u8 **)head;
	while (cur && cur != head) {
#if IS64
		u8 *base = *(u8 **)(cur + 0x30);
		u16 len = *(u16 *)(cur + 0x58);
		wchar *buf = *(wchar **)(cur + 0x60);
#else
		u8 *base = *(u8 **)(cur + 0x18);
		u16 len = *(u16 *)(cur + 0x2C);
		wchar *buf = *(wchar **)(cur + 0x30);
#endif
		if (base && len >= 2 && buf && hash_wide_n(buf, len / 2) == want)
			return base;
		cur = *(u8 **)cur;
	}
	return 0;
}

#if IS64
#define EXPORT_DIR_OFF 0x88
#else
#define EXPORT_DIR_OFF 0x78
#endif

static void *find_export_hash(void *module, u32 want, tLoadLibraryA load, int depth);
static void *find_export_ordinal(void *module, u32 ord, tLoadLibraryA load, int depth);

static void *resolve_forwarder(const char *fwd, tLoadLibraryA load, int depth)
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

static void *find_export_hash(void *module, u32 want, tLoadLibraryA load, int depth)
{
	if (!module || depth > 8)
		return 0;
	u8 *m = (u8 *)module;
	u32 nt = *(u32 *)(m + 0x3c);
	u32 exp_rva = *(u32 *)(m + nt + EXPORT_DIR_OFF);
	if (!exp_rva)
		return 0;
	u32 exp_size = *(u32 *)(m + nt + EXPORT_DIR_OFF + 4);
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

static void *find_export_ordinal(void *module, u32 ord, tLoadLibraryA load, int depth)
{
	if (!module || depth > 8)
		return 0;
	u8 *m = (u8 *)module;
	u32 nt = *(u32 *)(m + 0x3c);
	u32 exp_rva = *(u32 *)(m + nt + EXPORT_DIR_OFF);
	if (!exp_rva)
		return 0;
	u32 exp_size = *(u32 *)(m + nt + EXPORT_DIR_OFF + 4);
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

static void *find_module(const char *name)
{
	return find_loaded_module_hash(hash_name(name));
}

static void *find_export(void *module, const char *name, tLoadLibraryA load, int depth)
{
	return find_export_hash(module, hash_name(name), load, depth);
}

 
 
 

static u32 wstr_len(const wchar *s)
{
	u32 n = 0;
	while (s[n])
		n++;
	return n;
}

static void wstr_copy(wchar *dst, const wchar *src)
{
	while ((*dst++ = *src++) != 0)
		;
}

static void wstr_append(wchar *dst, const wchar *src)
{
	while (*dst)
		dst++;
	while ((*dst++ = *src++) != 0)
		;
}

static void wstr_from_ascii(wchar *dst, const char *src)
{
	while ((*dst++ = (wchar)(u8)*src++) != 0)
		;
}

static void wstr_append_ascii(wchar *dst, const char *src)
{
	while (*dst)
		dst++;
	while ((*dst++ = (wchar)(u8)*src++) != 0)
		;
}

static void wstr_u32(wchar *dst, u32 value)
{
	wchar tmp[12];
	u32 n = 0;
	if (!value) {
		dst[0] = '0';
		dst[1] = 0;
		return;
	}
	while (value) {
		tmp[n++] = (wchar)('0' + value % 10);
		value /= 10;
	}
	u32 i = 0;
	while (n)
		dst[i++] = tmp[--n];
	dst[i] = 0;
}

static wchar wlower(wchar c)
{
	if (c >= 'A' && c <= 'Z')
		return (wchar)(c + 32);
	return c;
}

static int wstr_eq(const wchar *a, const wchar *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

static int wstr_eq_ci(const wchar *a, const wchar *b)
{
	while (*a && wlower(*a) == wlower(*b)) {
		a++;
		b++;
	}
	return wlower(*a) == wlower(*b);
}

static int wstr_starts_ci(const wchar *s, const wchar *prefix)
{
	while (*prefix) {
		if (!*s || wlower(*s) != wlower(*prefix))
			return 0;
		s++;
		prefix++;
	}
	return 1;
}

static int wstr_ends_ci(const wchar *s, const wchar *suffix)
{
	u32 n = wstr_len(s);
	u32 m = wstr_len(suffix);
	if (m > n)
		return 0;
	for (u32 i = 0; i < m; i++)
		if (wlower(s[n - m + i]) != wlower(suffix[i]))
			return 0;
	return 1;
}

static int wstr_contains_ci(const wchar *hay, const wchar *needle)
{
	for (u32 i = 0; hay[i]; i++) {
		u32 j = 0;
		while (needle[j] && wlower(hay[i + j]) == wlower(needle[j]))
			j++;
		if (!needle[j])
			return 1;
	}
	return 0;
}

 
static int wstr_has_hangul(const wchar *s)
{
	for (u32 i = 0; s[i]; i++) {
		u32 c = (u16)s[i];
		if ((c >= 0x1100 && c <= 0x11FF) || (c >= 0x3130 && c <= 0x318F) ||
		    (c >= 0xA960 && c <= 0xA97F) || (c >= 0xAC00 && c <= 0xD7A3) ||
		    (c >= 0xD7B0 && c <= 0xD7FF) || (c >= 0xFFA0 && c <= 0xFFDC))
			return 1;
	}
	return 0;
}

static int lang_is_korean(u32 value)
{
	return (value & 0x3FF) == 0x12;  
}

 
 
 

typedef i32 (__stdcall *tRegOpenKeyExA)(void *, const char *, u32, u32, void **);
typedef i32 (__stdcall *tRegQueryValueExA)(void *, const char *, u32 *, u32 *, u8 *, u32 *);
typedef i32 (__stdcall *tRegQueryValueExW)(void *, const wchar *, u32 *, u32 *, u8 *, u32 *);
typedef i32 (__stdcall *tRegCloseKey)(void *);
typedef i32 (__stdcall *tGetKeyboardLayoutList)(i32, void **);
typedef void *(__stdcall *tGetKeyboardLayout)(u32);
typedef u16 (__stdcall *tGetUILanguage)();
typedef u32 (__stdcall *tGetLCID)();
typedef u32 (__stdcall *tGetACP)();
typedef u32 (__stdcall *tGetWindowsDirectoryW)(wchar *, u32);
typedef u32 (__stdcall *tGetFileAttributesW)(const wchar *);
typedef u32 (__stdcall *tGetEnvironmentVariableW)(const wchar *, wchar *, u32);
typedef i32 (__stdcall *tGetUserDefaultLocaleName)(wchar *, i32);
typedef i32 (__stdcall *tGetUserDefaultGeoName)(wchar *, i32);

typedef struct {
	u32 attributes;
	u32 creation_lo, creation_hi;
	u32 access_lo, access_hi;
	u32 write_lo, write_hi;
	u32 size_high, size_low;
	u32 reserved0, reserved1;
	wchar cFileName[260];
	wchar cAlternateFileName[14];
} FIND_DATAW;

typedef void *(__stdcall *tFindFirstFileW)(const wchar *, FIND_DATAW *);
typedef i32 (__stdcall *tFindNextFileW)(void *, FIND_DATAW *);
typedef i32 (__stdcall *tFindClose)(void *);

 
 
 

static int reg_open(tRegOpenKeyExA open, void *root, const char *path, void **key)
{
	*key = 0;
	return open(root, path, 0, KEY_READ, key) == 0;
}

static int reg_key_exists(tRegOpenKeyExA open, tRegCloseKey close_key,
                          void *root, const char *path)
{
	void *key = 0;
	if (!open || !close_key || !reg_open(open, root, path, &key))
		return 0;
	close_key(key);
	return 1;
}

static int reg_get_str(tRegQueryValueExW query, void *key, const wchar *name,
                       wchar *out, u32 cap)
{
	if (!query || !cap)
		return 0;
	out[0] = 0;
	u32 type = 0;
	u32 cb = cap * (u32)sizeof(wchar);
	if (query(key, name, 0, &type, (u8 *)out, &cb) != 0)
		return 0;
	if (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_MULTI_SZ)
		return 0;
	u32 n = cb / (u32)sizeof(wchar);
	if (n >= cap)
		n = cap - 1;
	out[n] = 0;
	return 1;
}

static int reg_get_u32(tRegQueryValueExA query, void *key, const char *name,
                       u32 *out)
{
	if (!query)
		return 0;
	u8 buf[64];
	u32 type = 0;
	u32 cb = sizeof(buf);
	if (query(key, name, 0, &type, buf, &cb) != 0)
		return 0;
	if (type == REG_DWORD && cb >= 4) {
		*out = *(u32 *)buf;
		return 1;
	}
	if (type == REG_SZ) {
		u32 value = 0;
		int any = 0;
		for (u32 i = 0; i < cb && ((char *)buf)[i] >= '0' &&
		                ((char *)buf)[i] <= '9'; i++) {
			value = value * 10 + (u32)(((char *)buf)[i] - '0');
			any = 1;
		}
		if (any) {
			*out = value;
			return 1;
		}
	}
	return 0;
}

static int reg_str(tRegOpenKeyExA open, tRegQueryValueExW query,
                   tRegCloseKey close_key, void *root, const char *path,
                   const wchar *name, wchar *out, u32 cap)
{
	void *key = 0;
	if (!open || !query || !close_key || !reg_open(open, root, path, &key))
		return 0;
	int ok = reg_get_str(query, key, name, out, cap);
	close_key(key);
	return ok;
}

static int reg_u32(tRegOpenKeyExA open, tRegQueryValueExA query,
                   tRegCloseKey close_key, void *root, const char *path,
                   const char *name, u32 *out)
{
	void *key = 0;
	if (!open || !query || !close_key || !reg_open(open, root, path, &key))
		return 0;
	int ok = reg_get_u32(query, key, name, out);
	close_key(key);
	return ok;
}

 
 
 

extern "C" unsigned region_check()
{
	i32 total = 0;
	u32 user_hits = 0;
	int install_lang_hit = 0;

	void *kernel32 = find_module("kernel32.dll");
	tLoadLibraryA load = kernel32
	    ? (tLoadLibraryA)find_export(kernel32, "LoadLibraryA", 0, 0)
	    : 0;
	void *user32 = find_module("user32.dll");
	if (!user32 && load)
		user32 = load("user32.dll");
	void *advapi32 = find_module("advapi32.dll");
	if (!advapi32 && load)
		advapi32 = load("advapi32.dll");

	tGetKeyboardLayoutList kb_list = user32
	    ? (tGetKeyboardLayoutList)find_export(user32, "GetKeyboardLayoutList", load, 0)
	    : 0;
	tGetKeyboardLayout kb_active = user32
	    ? (tGetKeyboardLayout)find_export(user32, "GetKeyboardLayout", load, 0)
	    : 0;
	tGetUILanguage sys_ui_lang = kernel32
	    ? (tGetUILanguage)find_export(kernel32, "GetSystemDefaultUILanguage", load, 0)
	    : 0;
	tGetUILanguage user_ui_lang = kernel32
	    ? (tGetUILanguage)find_export(kernel32, "GetUserDefaultUILanguage", load, 0)
	    : 0;
	tGetLCID sys_lcid = kernel32
	    ? (tGetLCID)find_export(kernel32, "GetSystemDefaultLCID", load, 0)
	    : 0;
	tGetACP get_acp = kernel32
	    ? (tGetACP)find_export(kernel32, "GetACP", load, 0)
	    : 0;
	tGetWindowsDirectoryW get_windir = kernel32
	    ? (tGetWindowsDirectoryW)find_export(kernel32, "GetWindowsDirectoryW", load, 0)
	    : 0;
	tGetFileAttributesW get_attrs = kernel32
	    ? (tGetFileAttributesW)find_export(kernel32, "GetFileAttributesW", load, 0)
	    : 0;
	tGetEnvironmentVariableW get_env = kernel32
	    ? (tGetEnvironmentVariableW)find_export(kernel32, "GetEnvironmentVariableW", load, 0)
	    : 0;
	tGetUserDefaultLocaleName get_locale_name = kernel32
	    ? (tGetUserDefaultLocaleName)find_export(kernel32, "GetUserDefaultLocaleName", load, 0)
	    : 0;
	tGetUserDefaultGeoName get_geo_name = kernel32
	    ? (tGetUserDefaultGeoName)find_export(kernel32, "GetUserDefaultGeoName", load, 0)
	    : 0;
	tFindFirstFileW find_first = kernel32
	    ? (tFindFirstFileW)find_export(kernel32, "FindFirstFileW", load, 0)
	    : 0;
	tFindNextFileW find_next = kernel32
	    ? (tFindNextFileW)find_export(kernel32, "FindNextFileW", load, 0)
	    : 0;
	tFindClose find_close = kernel32
	    ? (tFindClose)find_export(kernel32, "FindClose", load, 0)
	    : 0;
	tRegOpenKeyExA reg_open_fn = advapi32
	    ? (tRegOpenKeyExA)find_export(advapi32, "RegOpenKeyExA", load, 0)
	    : 0;
	tRegQueryValueExA reg_query_a = advapi32
	    ? (tRegQueryValueExA)find_export(advapi32, "RegQueryValueExA", load, 0)
	    : 0;
	tRegQueryValueExW reg_query_w = advapi32
	    ? (tRegQueryValueExW)find_export(advapi32, "RegQueryValueExW", load, 0)
	    : 0;
	tRegCloseKey reg_close = advapi32
	    ? (tRegCloseKey)find_export(advapi32, "RegCloseKey", load, 0)
	    : 0;

	wchar windir[260];
	windir[0] = 0;
	if (get_windir && get_windir(windir, 260) == 0)
		wstr_copy(windir, L"C:\\Windows");

	 
	int hit = 0;
	if (kb_list) {
		i32 count = kb_list(0, 0);
		void *layouts[16];
		if (count > 16)
			count = 16;
		if (count > 0) {
			count = kb_list(count, layouts);
			for (i32 i = 0; i < count; i++) {
				u32 h = (u32)(u64)layouts[i];
				if (lang_is_korean(h & 0xFFFF) ||
				    lang_is_korean((h >> 16) & 0xFFFF)) {
					hit = 1;
					break;
				}
			}
		}
	}
	if (hit) {
		total += 5;
		user_hits++;
	}

	 
	hit = user_ui_lang ? lang_is_korean(user_ui_lang()) : 0;
	if (hit) {
		total += 3;
		user_hits++;
	}

	 
	hit = 0;
	{
		wchar name[85];
		name[0] = 0;
		int have = 0;
		if (get_locale_name && get_locale_name(name, 85) > 0)
			have = 1;
		if (!have)
			have = reg_str(reg_open_fn, reg_query_w, reg_close,
			               HKEY_CURRENT_USER, "Control Panel\\International",
			               L"LocaleName", name, 85);
		if (have && wstr_starts_ci(name, L"ko"))
			hit = 1;
	}
	if (hit) {
		total += 4;
		user_hits++;
	}

	 
	 
	hit = 0;
	{
		wchar name[32];
		name[0] = 0;
		if (get_geo_name && get_geo_name(name, 32) > 0 &&
		    (wstr_eq_ci(name, L"KR") || wstr_eq_ci(name, L"KOR") ||
		     wstr_eq_ci(name, L"Korea") || wstr_eq_ci(name, L"South Korea")))
			hit = 1;
		u32 nation = 0;
		if (reg_u32(reg_open_fn, reg_query_a, reg_close, HKEY_CURRENT_USER,
		            "Control Panel\\International\\Geo", "Nation", &nation) &&
		    (nation == 410 || nation == 134))
			hit = 1;
		if (reg_str(reg_open_fn, reg_query_w, reg_close, HKEY_CURRENT_USER,
		            "Control Panel\\International\\Geo", L"Name", name, 32) &&
		    (wstr_eq_ci(name, L"KR") || wstr_eq_ci(name, L"KOR") ||
		     wstr_eq_ci(name, L"Korea") || wstr_eq_ci(name, L"South Korea")))
			hit = 1;
	}
	if (hit) {
		total += 2;
		user_hits++;
	}

	 
	hit = 0;
	if (reg_open_fn && reg_query_w && reg_close) {
		for (u32 index = 1; index <= 16 && !hit; index++) {
			wchar idx_name[4];
			wstr_u32(idx_name, index);
			wchar preload[128];
			if (!reg_str(reg_open_fn, reg_query_w, reg_close,
			             HKEY_CURRENT_USER, "Keyboard Layout\\Preload",
			             idx_name, preload, 128))
				continue;
			if (wstr_contains_ci(preload, L"0412"))
				hit = 1;
			wchar substitute[128];
			if (reg_str(reg_open_fn, reg_query_w, reg_close,
			            HKEY_CURRENT_USER, "Keyboard Layout\\Substitutes",
			            preload, substitute, 128) &&
			    wstr_contains_ci(substitute, L"0412"))
				hit = 1;
		}
	}
	if (hit) {
		total += 2;
		user_hits++;
	}

	 
	hit = 0;
	if (kb_active) {
		u32 h = (u32)(u64)kb_active(0);
		hit = lang_is_korean(h & 0xFFFF) || lang_is_korean((h >> 16) & 0xFFFF);
	}
	if (hit) {
		total += 3;
		user_hits++;
	}

	 
	hit = 0;
	if (get_env) {
		const char *vars[] = { "USERPROFILE", "USERNAME", "HOMEPATH",
		                       "TEMP", "COMPUTERNAME" };
		wchar value[512];
		for (u32 i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
			wchar var_name[32];
			wstr_from_ascii(var_name, vars[i]);
			if (get_env(var_name, value, 512) && wstr_has_hangul(value)) {
				hit = 1;
				break;
			}
		}
	}
	if (hit) {
		total += 1;
		user_hits++;
	}

	 
	hit = 0;
	if (get_env && find_first && find_next && find_close) {
		wchar profile[512];
		wchar var_name[12];
		wstr_from_ascii(var_name, "USERPROFILE");
		if (get_env(var_name, profile, 512) && profile[0]) {
			const char *subdirs[] = { "", "\\Desktop", "\\Documents",
			                          "\\Downloads", "\\OneDrive" };
			u32 seen[64];
			u32 seen_n = 0;
			u32 korean = 0;
			for (u32 d = 0; d < sizeof(subdirs) / sizeof(subdirs[0]); d++) {
				wchar pattern[640];
				wstr_copy(pattern, profile);
				wstr_append_ascii(pattern, subdirs[d]);
				wstr_append_ascii(pattern, "\\*");
				FIND_DATAW data;
				void *handle = find_first(pattern, &data);
				if (!handle || handle == INVALID_HANDLE)
					continue;
				do {
					if (!wstr_has_hangul(data.cFileName))
						continue;
					u32 h = hash_wide(data.cFileName);
					int dup = 0;
					for (u32 j = 0; j < seen_n; j++)
						if (seen[j] == h)
							dup = 1;
					if (dup)
						continue;
					if (seen_n < sizeof(seen) / sizeof(seen[0]))
						seen[seen_n++] = h;
					korean++;
				} while (find_next(handle, &data));
				find_close(handle);
			}
			hit = korean >= 5;
		}
	}
	if (hit) {
		total += 1;
		user_hits++;
	}

	 
	hit = 0;
	{
		wchar tz_name[128];
		if (reg_str(reg_open_fn, reg_query_w, reg_close, HKEY_LOCAL_MACHINE,
		            "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
		            L"TimeZoneKeyName", tz_name, 128) &&
		    (wstr_contains_ci(tz_name, L"Korea") || wstr_has_hangul(tz_name)))
			hit = 1;
	}
	if (hit)
		total += 4;

	 
	hit = 0;
	{
		u32 bias = 0, standard = 0;
		if (reg_u32(reg_open_fn, reg_query_a, reg_close, HKEY_LOCAL_MACHINE,
		            "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
		            "Bias", &bias) &&
		    reg_u32(reg_open_fn, reg_query_a, reg_close, HKEY_LOCAL_MACHINE,
		            "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
		            "StandardBias", &standard) &&
		    (i32)bias == -540 && (i32)standard == 0)
			hit = 1;
	}
	if (hit)
		total += 1;

	 
	if (sys_lcid && lang_is_korean(sys_lcid()))
		total += 2;

	 
	hit = 0;
	if ((get_acp && get_acp() == 949))
		hit = 1;
	if (!hit) {
		wchar acp_text[16];
		if (reg_str(reg_open_fn, reg_query_w, reg_close, HKEY_LOCAL_MACHINE,
		            "SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage",
		            L"ACP", acp_text, 16) && wstr_eq(acp_text, L"949"))
			hit = 1;
	}
	if (hit)
		total += 3;

	 
	if (sys_ui_lang && lang_is_korean(sys_ui_lang()))
		total += 4;

	 
	hit = 0;
	{
		wchar value[32];
		if (reg_str(reg_open_fn, reg_query_w, reg_close, HKEY_LOCAL_MACHINE,
		            "SYSTEM\\CurrentControlSet\\Control\\Nls\\Language",
		            L"Default", value, 32) && wstr_eq_ci(value, L"0412"))
			hit = 1;
	}
	if (hit)
		total += 1;

	 
	hit = 0;
	{
		wchar value[32];
		if (reg_str(reg_open_fn, reg_query_w, reg_close, HKEY_LOCAL_MACHINE,
		            "SYSTEM\\CurrentControlSet\\Control\\Nls\\Language",
		            L"InstallLanguage", value, 32) && wstr_eq(value, L"0412")) {
			hit = 1;
			install_lang_hit = 1;
		}
	}
	if (hit)
		total += 3;

	 
	int mui_key = reg_key_exists(reg_open_fn, reg_close, HKEY_LOCAL_MACHINE,
	    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\MUI\\UILanguages\\ko-KR");
	if (mui_key)
		total += 1;

	 
	hit = mui_key;
	if (!hit && find_first && find_next && find_close) {
		wchar pattern[512];
		wstr_copy(pattern, windir);
		wstr_append_ascii(pattern, "\\System32\\ko-KR\\*.mui");
		FIND_DATAW data;
		void *handle = find_first(pattern, &data);
		if (handle && handle != INVALID_HANDLE) {
			u32 count = 0;
			do {
				count++;
			} while (count < 100 && find_next(handle, &data));
			find_close(handle);
			if (count >= 100)
				hit = 1;
		}
	}
	if (hit)
		total += 2;

	 
	hit = 0;
	if (get_attrs) {
		const char *fonts[] = {
			"malgun.ttf", "malgunbd.ttf", "batang.ttc", "gulim.ttc",
			"dotum.ttc", "gungsuh.ttc", "gulimche.ttc", "batangche.ttc",
			"dotumche.ttc", "gungsuhche.ttc",
		};
		u32 found = 0;
		for (u32 i = 0; i < sizeof(fonts) / sizeof(fonts[0]); i++) {
			wchar path[512];
			wstr_copy(path, windir);
			wstr_append_ascii(path, "\\Fonts\\");
			wstr_append_ascii(path, fonts[i]);
			if (get_attrs(path) != INVALID_FILE_ATTRIBUTES)
				found++;
		}
		hit = found >= 2;
	}
	if (hit)
		total += 1;

	 
	hit = 0;
	{
		wchar edition[64];
		wchar product[128];
		edition[0] = 0;
		product[0] = 0;
		reg_str(reg_open_fn, reg_query_w, reg_close, HKEY_LOCAL_MACHINE,
		        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
		        L"EditionID", edition, 64);
		reg_str(reg_open_fn, reg_query_w, reg_close, HKEY_LOCAL_MACHINE,
		        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
		        L"ProductName", product, 128);
		if (wstr_contains_ci(edition, L"Korea") ||
		    wstr_contains_ci(product, L"Korea") ||
		    wstr_ends_ci(edition, L"K"))
			hit = 1;
	}
	if (hit)
		total += 1;

	 
	 
	hit = 0;
	{
		wchar install[32];
		int have_install = reg_str(reg_open_fn, reg_query_w, reg_close,
		    HKEY_LOCAL_MACHINE,
		    "SYSTEM\\CurrentControlSet\\Control\\Nls\\Language",
		    L"InstallLanguage", install, 32);
		int install_korean = have_install && wstr_eq(install, L"0412");
		int korean_ui = mui_key || (sys_ui_lang && lang_is_korean(sys_ui_lang()));
		if (korean_ui && !install_korean)
			hit = 1;
	}
	if (hit)
		total -= 6;

	 
	 
	hit = 0;
	{
		wchar tz_name[128];
		u32 bias = 0;
		int have_name = reg_str(reg_open_fn, reg_query_w, reg_close,
		    HKEY_LOCAL_MACHINE,
		    "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
		    L"TimeZoneKeyName", tz_name, 128);
		int have_bias = reg_u32(reg_open_fn, reg_query_a, reg_close,
		    HKEY_LOCAL_MACHINE,
		    "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
		    "Bias", &bias);
		if (have_name || have_bias) {
			int kst_name = have_name &&
			    (wstr_contains_ci(tz_name, L"Korea") ||
			     wstr_has_hangul(tz_name));
			int utc9 = have_bias && (i32)bias == -540;
			if (kst_name != utc9)
				hit = 1;
		}
	}
	if (hit)
		total -= 2;

	i32 raw = total > 0 ? total : 0;
	u32 effective = (u32)raw;
	int capped = 0;
	if (!user_hits && !install_lang_hit && effective >= REGION_THRESHOLD) {
		effective = REGION_THRESHOLD - 1;
		capped = 1;
	}
	int korea = effective >= REGION_THRESHOLD;

#ifdef REGION_TEST_FORCE_NOT_KOREA
	raw = 0;
	effective = 0;
	user_hits = 0;
	capped = 0;
	korea = 0;
#endif

	u32 record = ((u32)raw & 0xFFu) |
	             ((effective & 0xFFu) << 8) |
	             ((user_hits & 0xFu) << 16) |
	             (install_lang_hit ? REGION_REC_INSTALL_LANG : 0) |
	             (capped ? REGION_REC_CAPPED : 0) |
	             REGION_REC_VALID |
	             (korea ? REGION_REC_KOREA : 0);
	return record;
}
