 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#include "anti_signals.h"
#include <intrin.h>

 
 
 

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

typedef void *HANDLE;
typedef u32 DWORD;
typedef u16 WORD;
typedef int BOOL;
typedef long NTSTATUS;

#define WINAPI __stdcall
#define TRUE 1
#define FALSE 0

#if IS64
typedef u64 ULONG_PTR;
#define CONTEXT_DEBUG_REGISTERS 0x00100010u  
#else
typedef u32 ULONG_PTR;
#define CONTEXT_DEBUG_REGISTERS 0x00010010u  
#endif
#define THREAD_QUERY_INFORMATION 0x0040u
#define TH32CS_SNAPPROCESS 0x00000002u
#define TH32CS_SNAPTHREAD 0x00000004u
#define PROCESS_DUP_HANDLE 0x0040u
#define DUPLICATE_SAME_ACCESS 0x0002u
#define MEM_COMMIT 0x00001000u
#define MEM_RESERVE 0x00002000u
#define MEM_RELEASE 0x00008000u
#define PAGE_READWRITE 0x04u
#define INVALID_HANDLE_VALUE ((HANDLE)(long long)-1)
#define CURRENT_THREAD ((HANDLE)(long long)-2)

 
typedef HANDLE(WINAPI *tFindWindowA)(const char *, const char *);
typedef HANDLE(WINAPI *tCreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL(WINAPI *tProcess32First)(HANDLE, void *);
typedef BOOL(WINAPI *tProcess32Next)(HANDLE, void *);
typedef BOOL(WINAPI *tThread32First)(HANDLE, void *);
typedef BOOL(WINAPI *tThread32Next)(HANDLE, void *);
typedef HANDLE(WINAPI *tOpenThread)(DWORD, BOOL, DWORD);
typedef HANDLE(WINAPI *tOpenProcess)(DWORD, BOOL, DWORD);
typedef BOOL(WINAPI *tDuplicateHandle)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
typedef HANDLE(WINAPI *tGetCurrentProcess)(void);
typedef DWORD(WINAPI *tGetCurrentProcessId)(void);
typedef DWORD(WINAPI *tGetCurrentThreadId)(void);
typedef DWORD(WINAPI *tGetProcessId)(HANDLE);
typedef DWORD(WINAPI *tGetProcessIdOfThread)(HANDLE);
typedef BOOL(WINAPI *tCloseHandle)(HANDLE);
typedef void *(WINAPI *tVirtualAlloc)(void *, ULONG_PTR, DWORD, DWORD);
typedef BOOL(WINAPI *tVirtualFree)(void *, ULONG_PTR, DWORD);
typedef HANDLE(WINAPI *tLoadLibraryA)(const char *);

 
typedef NTSTATUS(WINAPI *tNtGetContextThread)(HANDLE, void *);
typedef NTSTATUS(WINAPI *tNtQueryInformationThread)(HANDLE, int, void *, u32, u32 *);
typedef NTSTATUS(WINAPI *tNtQuerySystemInformation)(int, void *, u32, u32 *);

 
 
 

static void zero_mem(void *dst, u32 n)
{
	u8 *p = (u8 *)dst;
	for (u32 i = 0; i < n; i++)
		p[i] = 0;
}

static void put_u64(char *dst, u64 v)
{
	for (int i = 0; i < 8; i++) {
		dst[i] = (char)(u8)v;
		v >>= 8;
	}
}

 
static int module_contains(const void *addr)
{
	u64 a = (u64)(ULONG_PTR)addr;
#if IS64
	u8 *peb = (u8 *)__readgsqword(0x60);
	u8 *ldr = *(u8 **)(peb + 0x18);
	u8 *head = ldr + 0x10;
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	u8 *ldr = *(u8 **)(peb + 0x0C);
	u8 *head = ldr + 0x0C;
#endif
	u8 *cur = *(u8 **)head;
	while (cur && cur != head) {
#if IS64
		u64 base = *(u64 *)(cur + 0x30);  
		u32 size = *(u32 *)(cur + 0x40);  
#else
		u64 base = *(u32 *)(cur + 0x18);  
		u32 size = *(u32 *)(cur + 0x20);  
#endif
		if (base && size && a >= base && a < base + size)
			return 1;
		cur = *(u8 **)cur;
	}
	return 0;
}

 
static int wide_contains_ci(const wchar_t *hay, const char *needle)
{
	if (!hay || !needle || !*needle)
		return 0;
	for (u32 i = 0; hay[i]; i++) {
		u32 j = 0;
		while (needle[j]) {
			wchar_t a = hay[i + j];
			char b = needle[j];
			if (a >= L'A' && a <= L'Z')
				a = (wchar_t)(a + 32);
			if (b >= 'A' && b <= 'Z')
				b = (char)(b + 32);
			if (a != (wchar_t)b)
				break;
			j++;
		}
		if (!needle[j])
			return 1;
	}
	return 0;
}

 
static int is_clr_jit_module(const wchar_t *name)
{
	char n0[] = { 'm','s','c','o','r','e','e','.','d','l','l',0 };
	char n1[] = { 'c','l','r','j','i','t','.','d','l','l',0 };
	char n2[] = { 'm','s','c','o','r','l','i','b',0 };
	char n3[] = { 'c','l','r','.','d','l','l',0 };
	char n4[] = { 'c','o','r','e','c','l','r','.','d','l','l',0 };
	char n5[] = { 'm','s','c','o','r','w','k','s','.','d','l','l',0 };
	char n6[] = { 's','y','s','t','e','m','.','p','r','i','v','a','t','e',
	              '.','c','o','r','e','l','i','b','.','d','l','l',0 };
	return wide_contains_ci(name, n0) || wide_contains_ci(name, n1) ||
	       wide_contains_ci(name, n2) || wide_contains_ci(name, n3) ||
	       wide_contains_ci(name, n4) || wide_contains_ci(name, n5) ||
	       wide_contains_ci(name, n6);
}

 
static int clr_jit_thread(const void *addr)
{
	u64 a = (u64)(ULONG_PTR)addr;
#if IS64
	u8 *peb = (u8 *)__readgsqword(0x60);
	u8 *ldr = *(u8 **)(peb + 0x18);
	u8 *head = ldr + 0x10;
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	u8 *ldr = *(u8 **)(peb + 0x0C);
	u8 *head = ldr + 0x0C;
#endif
	u8 *cur = *(u8 **)head;
	while (cur && cur != head) {
#if IS64
		u64 base = *(u64 *)(cur + 0x30);
		u32 size = *(u32 *)(cur + 0x40);
		u16 len = *(u16 *)(cur + 0x58);
		wchar_t *buf = *(wchar_t **)(cur + 0x60);
#else
		u64 base = *(u32 *)(cur + 0x18);
		u32 size = *(u32 *)(cur + 0x20);
		u16 len = *(u16 *)(cur + 0x2C);
		wchar_t *buf = *(wchar_t **)(cur + 0x30);
#endif
		if (base && size && a >= base && a < base + size)
			return (len >= 2 && buf) ? is_clr_jit_module(buf) : 0;
		cur = *(u8 **)cur;
	}
	return 0;
}

 
#if IS64
typedef struct {
	u8 pad0[0x30];
	u32 ContextFlags;
	u32 MxCsr;
	u16 SegCs;
	u16 SegDs;
	u16 SegEs;
	u16 SegFs;
	u16 SegGs;
	u16 SegSs;
	u32 EFlags;
	u64 Dr0;
	u64 Dr1;
	u64 Dr2;
	u64 Dr3;
	u64 Dr6;
	u64 Dr7;
	u8 tail[0x4D0 - 0x78];
} AD_CONTEXT;

typedef char ad_context_size_check[(sizeof(AD_CONTEXT) == 0x4D0) ? 1 : -1];
#else
typedef struct {
	u32 ContextFlags;
	u32 Dr0;
	u32 Dr1;
	u32 Dr2;
	u32 Dr3;
	u32 Dr6;
	u32 Dr7;
	u8 tail[0x2CC - 0x1C];
} AD_CONTEXT;

typedef char ad_context_size_check[(sizeof(AD_CONTEXT) == 0x2CC) ? 1 : -1];
#endif

static int check_debug_registers(tNtGetContextThread get_context)
{
	if (!get_context)
		return 0;
	__declspec(align(16)) AD_CONTEXT ctx;
	zero_mem(&ctx, sizeof(ctx));
	ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
	if (get_context(CURRENT_THREAD, &ctx) < 0)
		return 0;
	if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
		return AD_W_DEBUG_REGS;
	if (ctx.Dr7 & 0x0000000Fu)  
		return AD_W_DEBUG_REGS;
	return 0;
}

 
 
 

#define AD_TIMING_ITERATIONS 64
#define AD_TIMING_SAMPLES 8
#define AD_TIMING_THRESHOLD 50000ull  

static int check_timing(void)
{
	u64 best = ~(u64)0;
	for (int s = 0; s < AD_TIMING_SAMPLES; s++) {
		_mm_lfence();
		u64 t0 = __rdtsc();
		u32 acc = (u32)t0 | 1;
		for (int i = 0; i < AD_TIMING_ITERATIONS; i++)
			acc = acc * 1664525u + 1013904223u;
		u64 t1 = __rdtsc();
		_mm_lfence();
		if (acc == 0x7FFFFFFFu)  
			best = 0;
		u64 d = t1 - t0;
		if (d < best)
			best = d;
	}
	return best > AD_TIMING_THRESHOLD ? AD_W_TIMING : 0;
}

 
 
 

static int find_window_class(tFindWindowA find_window, u64 w0, u64 w1, u64 w2)
{
	if (!find_window)
		return 0;
	char cls[25];
	put_u64(cls, w0);
	put_u64(cls + 8, w1);
	put_u64(cls + 16, w2);
	cls[24] = 0;
	return find_window(cls, 0) != 0;
}

static int check_windows(tFindWindowA find_window)
{
	if (!find_window)
		return 0;
	 
	if (find_window_class(find_window, 0x00474244594C4C4Full, 0, 0))  
		return AD_W_WINDOW;
	if (find_window_class(find_window, 0x72466762446E6957ull,
	                      0x7373616C43656D61ull, 0))  
		return AD_W_WINDOW;
	if (find_window_class(find_window, 0x646E695761644954ull,
	                      0x000000000000776Full, 0))  
		return AD_W_WINDOW;
	if (find_window_class(find_window, 0x48737365636F7250ull,
	                      0x00000072656B6361ull, 0))  
		return AD_W_WINDOW;
	if (find_window_class(find_window, 0x5F4E4F4D434F5250ull,
	                      0x435F574F444E4957ull,
	                      0x000000005353414Cull))  
		return AD_W_WINDOW;
	 
	if (find_window_class(find_window, 0x646E695751357451ull,
	                      0x00006E6F6349776Full, 0))  
		return AD_W_WINDOW_WEAK;
	return 0;
}

 
 
 

 
 
 
typedef struct {
	DWORD dwSize;
	DWORD cntUsage;
	DWORD th32ProcessID;
	ULONG_PTR th32DefaultHeapID;
	DWORD th32ModuleID;
	DWORD cntThreads;
	DWORD th32ParentProcessID;
	long pcPriClassBase;
	DWORD dwFlags;
	char szExeFile[260];
} AD_PROCESSENTRY32;

#if IS64
typedef char ad_processentry32_size_check[(sizeof(AD_PROCESSENTRY32) == 304) ? 1 : -1];
#else
typedef char ad_processentry32_size_check[(sizeof(AD_PROCESSENTRY32) == 296) ? 1 : -1];
#endif

static int is_debugger_process(u32 h)
{
	switch (h) {
	case 0xDFDC3CB2u: return 1;  
	case 0x1EC74213u: return 1;  
	case 0xF8278E32u: return 1;  
	case 0x035324B6u: return 1;  
	case 0x2DDAC76Du: return 1;  
	case 0xCC1DE49Fu: return 1;  
	case 0x329BD5F8u: return 1;  
	case 0xEFCA8C02u: return 1;  
	case 0xE0C97FF3u: return 1;  
	case 0x6B38F8F1u: return 1;  
	case 0xA84E1CF6u: return 1;  
	case 0x323D5123u: return 1;  
	case 0x48821412u: return 1;  
	}
	return 0;
}

static int check_processes(tCreateToolhelp32Snapshot snapshot,
                           tProcess32First first, tProcess32Next next,
                           tCloseHandle close_handle)
{
	if (!snapshot || !first || !next || !close_handle)
		return 0;
	HANDLE snap = snapshot(TH32CS_SNAPPROCESS, 0);
	if (!snap || snap == INVALID_HANDLE_VALUE)
		return 0;
	AD_PROCESSENTRY32 pe;
	zero_mem(&pe, sizeof(pe));
	pe.dwSize = (DWORD)sizeof(pe);
	int hit = 0;
	BOOL ok = first(snap, &pe);
	while (ok) {
		if (is_debugger_process(as_fnv1a(pe.szExeFile))) {
			hit = 1;
			break;
		}
		ok = next(snap, &pe);
	}
	close_handle(snap);
	return hit ? AD_W_PROCESS : 0;
}

 
 
 

 
 
typedef struct {
	DWORD dwSize;
	DWORD cntUsage;
	DWORD th32ThreadID;
	DWORD th32OwnerProcessID;
	long tpBasePri;
	long tpDeltaPri;
	DWORD dwFlags;
} AD_THREADENTRY32;

typedef char ad_threadentry32_size_check[(sizeof(AD_THREADENTRY32) == 28) ? 1 : -1];

#define THREAD_QUERY_SET_WIN32_START_ADDRESS 9

static int check_hidden_threads(tCreateToolhelp32Snapshot snapshot,
                                tThread32First first, tThread32Next next,
                                tOpenThread open_thread,
                                tNtQueryInformationThread query_thread,
                                tCloseHandle close_handle,
                                tGetCurrentProcessId current_pid)
{
	if (!snapshot || !first || !next || !open_thread || !query_thread ||
	    !close_handle || !current_pid)
		return 0;
	DWORD pid = current_pid();
	HANDLE snap = snapshot(TH32CS_SNAPTHREAD, 0);
	if (!snap || snap == INVALID_HANDLE_VALUE)
		return 0;
	AD_THREADENTRY32 te;
	zero_mem(&te, sizeof(te));
	te.dwSize = (DWORD)sizeof(te);
	int hit = 0;
	BOOL ok = first(snap, &te);
	while (ok) {
		if (te.th32OwnerProcessID == pid) {
			HANDLE thread = open_thread(THREAD_QUERY_INFORMATION, FALSE,
			                            te.th32ThreadID);
			if (thread) {
				void *start = 0;
				if (query_thread(thread,
				                 THREAD_QUERY_SET_WIN32_START_ADDRESS,
				                 &start, (u32)sizeof(start), 0) >= 0 &&
				    start && !module_contains(start) &&
				    !clr_jit_thread(start))
					hit = 1;
				close_handle(thread);
			}
		}
		if (hit)
			break;
		ok = next(snap, &te);
	}
	close_handle(snap);
	return hit ? AD_W_HIDDEN_THREAD : 0;
}

 
 
 

 
typedef struct {
#if IS64
	u64 Object;
	u64 UniqueProcessId;
	u64 HandleValue;
#else
	u32 Object;
	u32 UniqueProcessId;
	u32 HandleValue;
#endif
	u32 GrantedAccess;
	u16 CreatorBackTraceIndex;
	u16 ObjectTypeIndex;
	u32 HandleAttributes;
	u32 Reserved;
} AD_HANDLE_ENTRY;

typedef struct {
#if IS64
	u64 NumberOfHandles;
	u64 Reserved;
	AD_HANDLE_ENTRY Handles[1];
#else
	u32 NumberOfHandles;
	u32 Reserved;
	AD_HANDLE_ENTRY Handles[1];
#endif
} AD_HANDLE_INFO;

#if IS64
#define AD_HANDLE_HDR 16u
typedef char ad_handle_entry_size_check[(sizeof(AD_HANDLE_ENTRY) == 40) ? 1 : -1];
#else
#define AD_HANDLE_HDR 8u
typedef char ad_handle_entry_size_check[(sizeof(AD_HANDLE_ENTRY) == 28) ? 1 : -1];
#endif

#define SYSTEM_EXTENDED_HANDLE_INFORMATION 64
#define AD_HANDLE_SLACK 0x40000u
#define AD_SRC_CACHE_MAX 16

typedef struct {
	DWORD pid;
	HANDLE handle;
} AD_SRC_CACHE;

static HANDLE cached_open(AD_SRC_CACHE *cache, int *count,
                          tOpenProcess open_process, DWORD pid)
{
	for (int i = 0; i < *count; i++)
		if (cache[i].pid == pid)
			return cache[i].handle;
	if (*count >= AD_SRC_CACHE_MAX)
		return 0;
	HANDLE h = open_process(PROCESS_DUP_HANDLE, FALSE, pid);
	cache[*count].pid = pid;
	cache[*count].handle = h;
	(*count)++;
	return h;
}

static int check_handle_rights(tNtQuerySystemInformation query_system,
                               tOpenProcess open_process,
                               tDuplicateHandle duplicate,
                               tGetCurrentProcess current_process,
                               tGetCurrentProcessId current_pid,
                               tGetProcessId get_pid,
                               tGetProcessIdOfThread get_tid,
                               tCloseHandle close_handle,
                               tVirtualAlloc alloc, tVirtualFree free_mem,
                               tOpenThread open_thread,
                               tGetCurrentThreadId current_tid,
                               AD_SCRATCH *scratch)
{
	if (!query_system || !open_process || !duplicate || !current_process ||
	    !current_pid || !get_pid || !get_tid || !close_handle || !alloc ||
	    !free_mem)
		return 0;

	DWORD me = current_pid();
	HANDLE me_proc = current_process();
	/* Probe handles: their entries in the table below reveal the object
	 * type indexes of Process and Thread, so the main loop can skip every
	 * other object type before paying for DuplicateHandle. */
	HANDLE probe_proc = open_process(PROCESS_DUP_HANDLE, FALSE, me);
	HANDLE probe_thread = 0;
	if (open_thread && current_tid)
		probe_thread = open_thread(THREAD_QUERY_INFORMATION, FALSE,
		                           current_tid());

	u8 *buf = 0;
	u32 need = 0;
	int from_cache = 0;
	int have_table = 0;
	if (scratch && scratch->buf && scratch->cap >= sizeof(AD_HANDLE_INFO)) {
		buf = (u8 *)scratch->buf;
		need = scratch->cap;
		from_cache = 1;
	}
	for (;;) {
		if (!from_cache) {
			need = 0;
			if (query_system(SYSTEM_EXTENDED_HANDLE_INFORMATION, 0, 0,
			                 &need) >= 0 ||
			    need < sizeof(AD_HANDLE_INFO))
				break;
			need += AD_HANDLE_SLACK;
			buf = (u8 *)alloc(0, need, MEM_COMMIT | MEM_RESERVE,
			                  PAGE_READWRITE);
			if (!buf)
				break;
			if (scratch) {
				scratch->buf = buf;
				scratch->cap = need;
			}
		}
		if (query_system(SYSTEM_EXTENDED_HANDLE_INFORMATION, buf, need,
		                 &need) >= 0) {
			have_table = 1;
			break;
		}
		/* The cached block was too small (or the query failed): drop it
		 * and size once more. */
		free_mem(buf, 0, MEM_RELEASE);
		buf = 0;
		if (scratch) {
			scratch->buf = 0;
			scratch->cap = 0;
		}
		from_cache = 0;
		if (!scratch)
			break;
	}

	int result = 0;
	if (have_table) {
		AD_HANDLE_INFO *info = (AD_HANDLE_INFO *)buf;
		u64 count = info->NumberOfHandles;
		u64 room = ((u64)need - AD_HANDLE_HDR) / sizeof(AD_HANDLE_ENTRY);
		if (count > room)
			count = room;

		u32 proc_type = 0, thread_type = 0;
		if (scratch && scratch->types_known) {
			proc_type = scratch->process_type;
			thread_type = scratch->thread_type;
		} else {
			for (u64 i = 0; i < count; i++) {
				AD_HANDLE_ENTRY *e = &info->Handles[i];
				if ((DWORD)e->UniqueProcessId != me)
					continue;
				if (probe_proc && (HANDLE)e->HandleValue == probe_proc)
					proc_type = e->ObjectTypeIndex;
				if (probe_thread &&
				    (HANDLE)e->HandleValue == probe_thread)
					thread_type = e->ObjectTypeIndex;
			}
			if (scratch && proc_type && thread_type) {
				scratch->process_type = proc_type;
				scratch->thread_type = thread_type;
				scratch->types_known = 1;
			}
		}
		int type_filter = proc_type && thread_type;

		AD_SRC_CACHE cache[AD_SRC_CACHE_MAX];
		int cache_n = 0;
		int strong = 0, weak = 0;
		for (u64 i = 0; i < count && !strong; i++) {
			AD_HANDLE_ENTRY *e = &info->Handles[i];
			if ((DWORD)e->UniqueProcessId == me)
				continue;
			if (type_filter && e->ObjectTypeIndex != proc_type &&
			    e->ObjectTypeIndex != thread_type)
				continue;
			u32 ga = e->GrantedAccess;
			 
			 
			if (!(ga & 0x083Au))
				continue;
			HANDLE src = cached_open(cache, &cache_n, open_process,
			                         (DWORD)e->UniqueProcessId);
			if (!src)
				continue;
			HANDLE dup = 0;
			if (!duplicate(src, (HANDLE)e->HandleValue, me_proc, &dup, 0,
			               FALSE, DUPLICATE_SAME_ACCESS))
				continue;
			DWORD target = get_pid(dup);
			if (target == me) {  
				if (ga & (0x0020u | 0x0008u | 0x0002u | 0x0800u))
					strong = 1;  
				else if (ga & 0x0010u)
					weak = 1;  
			} else if (get_tid(dup) == me) {  
				if (ga & (0x0010u | 0x0002u | 0x0200u))
					strong = 1;  
				else
					weak = 1;
			}
			close_handle(dup);
		}
		for (int i = 0; i < cache_n; i++)
			if (cache[i].handle)
				close_handle(cache[i].handle);
		result = strong ? AD_W_HANDLE : (weak ? AD_W_HANDLE_READ : 0);
	}
	if (buf && !scratch)
		free_mem(buf, 0, MEM_RELEASE);
	if (probe_proc)
		close_handle(probe_proc);
	if (probe_thread)
		close_handle(probe_thread);
	return result;
}

 
  
  
 

static int ad_fast_checks(void *kernel32, void *ntdll)
{
	(void)kernel32;
	tNtGetContextThread get_context =
	    (tNtGetContextThread)as_find_export(ntdll, 0x1A946DF0u);
	AD_SCORE s;
	zero_mem(&s, sizeof(s));
	s.debug_regs = check_debug_registers(get_context);
	s.timing = check_timing();
	s.fired = (s.debug_regs ? AD_F_DEBUG_REGS : 0) |
	          (s.timing ? AD_F_TIMING : 0);
	s.total = s.debug_regs + s.timing;
	return s.total;
}

static int ad_deferred_checks(void *kernel32, void *ntdll, AD_SCRATCH *scratch)
{
	void *user32 = as_find_module(0xC0323159u);  
	if (!user32) {
		tLoadLibraryA load =
		    (tLoadLibraryA)as_find_export(kernel32, 0x4DBC712Fu);  
		if (load) {
			char name[16];
			put_u64(name, 0x642E323372657375ull);  
			put_u64(name + 8, 0x0000000000006C6Cull);  
			user32 = load(name);
		}
	}
	tFindWindowA find_window = 0;
	if (user32)
		find_window = (tFindWindowA)as_find_export(user32, 0x03940635u);  

	tCreateToolhelp32Snapshot snapshot =
	    (tCreateToolhelp32Snapshot)as_find_export(kernel32, 0x7F8FE695u);
	tProcess32First process_first =
	    (tProcess32First)as_find_export(kernel32, 0x4767C60Fu);
	tProcess32Next process_next =
	    (tProcess32Next)as_find_export(kernel32, 0xDAB098F2u);
	tThread32First thread_first =
	    (tThread32First)as_find_export(kernel32, 0x59108E12u);
	tThread32Next thread_next =
	    (tThread32Next)as_find_export(kernel32, 0xBBC3E935u);
	tOpenThread open_thread =
	    (tOpenThread)as_find_export(kernel32, 0x2FCB9A1Du);
	tOpenProcess open_process =
	    (tOpenProcess)as_find_export(kernel32, 0x6E477856u);
	tDuplicateHandle duplicate =
	    (tDuplicateHandle)as_find_export(kernel32, 0x87315870u);
	tGetCurrentProcess current_process =
	    (tGetCurrentProcess)as_find_export(kernel32, 0xABCBDC25u);
	tGetCurrentProcessId current_pid =
	    (tGetCurrentProcessId)as_find_export(kernel32, 0xBA31BF40u);
	tGetCurrentThreadId current_tid =
	    (tGetCurrentThreadId)as_find_export(kernel32, 0x218694D5u);
	tGetProcessId get_pid =
	    (tGetProcessId)as_find_export(kernel32, 0x9B3DAB69u);
	tGetProcessIdOfThread get_tid =
	    (tGetProcessIdOfThread)as_find_export(kernel32, 0x4B6EAE24u);
	tCloseHandle close_handle =
	    (tCloseHandle)as_find_export(kernel32, 0x8285ACA5u);
	tVirtualAlloc alloc =
	    (tVirtualAlloc)as_find_export(kernel32, 0x0700DA41u);
	tVirtualFree free_mem =
	    (tVirtualFree)as_find_export(kernel32, 0x6BCBC4B2u);

	tNtQueryInformationThread query_thread =
	    (tNtQueryInformationThread)as_find_export(ntdll, 0x5D756A21u);
	tNtQuerySystemInformation query_system =
	    (tNtQuerySystemInformation)as_find_export(ntdll, 0xE054604Au);

	AD_SCORE s;
	zero_mem(&s, sizeof(s));
	s.window = check_windows(find_window);
	s.process = check_processes(snapshot, process_first, process_next,
	                            close_handle);
	s.hidden_thread = check_hidden_threads(snapshot, thread_first, thread_next,
	                                       open_thread, query_thread,
	                                       close_handle, current_pid);
	s.handle = check_handle_rights(query_system, open_process, duplicate,
	                               current_process, current_pid, get_pid,
	                               get_tid, close_handle, alloc, free_mem,
	                               open_thread, current_tid, scratch);

	s.fired = (s.window ? AD_F_WINDOW : 0) |
	          (s.process ? AD_F_PROCESS : 0) |
	          (s.hidden_thread ? AD_F_HIDDEN_THREAD : 0) |
	          (s.handle ? AD_F_HANDLE : 0);
	s.total = s.window + s.process + s.hidden_thread + s.handle;
	return s.total;
}

int run_antidebug_checks(void *kernel32, void *ntdll, u32 phase,
                         AD_SCRATCH *scratch)
{
	if (!kernel32 || !ntdll)
		return 0;
	if (phase == AD_PHASE_STARTUP)
		return ad_fast_checks(kernel32, ntdll);
	if (phase == AD_PHASE_CHECKPOINT)
		return ad_fast_checks(kernel32, ntdll) +
		       ad_deferred_checks(kernel32, ntdll, scratch);
	return 0;
}
