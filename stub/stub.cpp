 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#include <intrin.h>
#include <stddef.h>

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

#include "anti_hook.h"
#include "anti_signals.h"
#include "anti_vm.h"
#include "decision_engine.h"
#include "integrity.h"
#include "pcs.h"
#include "region_check.h"
#include "guard_lock.h"
#include "freestanding.h"
#include "umbra_crypto.h"
#include "fp.h"

using fs::FNV_OFFSET;
using fs::FNV_PRIME;
using fs::fnv_step;
using fs::hash_name;
using fs::hash_wide_n;
using fs::find_export_hash;
using fs::find_export_ordinal;
using fs::find_loaded_module_hash;

typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

 
bool lzma_decode_table(const u8 *src, u32 src_size, u8 *dst, u32 dst_size);

#define STUB_MAGIC_SLOT 0x3F4
#define STUB_ENTRY_OFFSET 0x3F8  
#define STUB_TABLE_SLOT 0x3FC   
#define STUB_RES_SLOT 0x400     
#define STUB_NXIC_SLOT 0x404    
#define STUB_DECISION_SLOT 0x408  
#define STUB_CONFIG_SLOT 0x40C    
#define STUB_TLS_INDEX_SLOT 0x410  
#define STUB_TLS_ORIG_SLOT 0x414   
#define STUB_REGION_SLOT 0x418    
#define STUB_GUARD_SLOT 0x41C      
#define STUB_GUARD_SIZE_SLOT 0x420  
#define STUB_MARKER_SLOT 0x424
#define STUB_GUARD2_SLOT 0x428
#define STUB_GUARD2_SIZE_SLOT 0x42C
#define STUB_GUARD3_SLOT 0x430
#define STUB_GUARD3_SIZE_SLOT 0x434
#define STUB_GUARD_MASK_SLOT 0x438
#define STUB_OEP_MAC_SLOT 0x43C
#define STUB_CONFIG_REGION_REFUSE (1u << 1)
#define STUB_CONFIG_INTEGRITY (1u << 2)
#define STUB_CONFIG_GUARD (1u << 3)

#define FNV_SALT_TAG 0x51F70001u
#define NXIT_VERSION 1
#define NXRS_VERSION 1

typedef void *(__stdcall *tLoadLibraryA)(const char *);
typedef int(__stdcall *tVirtualProtect)(void *, size_t, u32, u32 *);

typedef struct {
	u16 Length;
	u16 MaximumLength;
	wchar_t *Buffer;
} UNICODE_STRING_VMP;

typedef struct {
	char magic[4];
	u16 version;
	u16 flags;
	u32 count;
	u8 key[32];
} NXIT_HEADER;

typedef struct {
	u32 dll_hash;   
	u32 func_hash;  
	u32 iat_rva;
} NXIT_RECORD;

typedef struct {
	char magic[4];  
	u16 version;
	u16 flags;
	u32 count;
	u8 key[32];
} NXRS_HEADER;

typedef struct {
	u32 type;
	u32 name;
	u32 lang;
	u32 data_rva;
	u32 size;
	u32 nonce;
} NXRS_RECORD;

 
 
 

   
static u32 mix32(u32 seed, u32 rva)
{
	u32 x = seed ^ (rva * 0x9E3779B1u);
	x ^= x >> 16;
	x *= 0x85EBCA6Bu;
	x ^= x >> 13;
	x *= 0xC2B2AE35u;
	x ^= x >> 16;
	return x;
}

  
static void table_magic(const u8 key[32], const char *tag, u32 tag_len,
                        u8 out[4])
{
	u8 mac[32];
	ucrypto::hmac_sha256(key, 32, (const u8 *)tag, tag_len, mac);
	for (u32 i = 0; i < 4; i++)
		out[i] = mac[i];
}

static bool magic_eq(const char a[4], const u8 b[4])
{
	u32 diff = 0;
	for (u32 i = 0; i < 4; i++)
		diff |= (u32)((u8)a[i] ^ b[i]);
	return diff == 0;
}

static u32 key_derive32(const u8 key[32], const char *label, u32 label_len)
{
	u8 mac[32];
	ucrypto::hmac_sha256(key, 32, (const u8 *)label, label_len, mac);
	return (u32)mac[0] | ((u32)mac[1] << 8) | ((u32)mac[2] << 16) |
	       ((u32)mac[3] << 24);
}

static u32 key_derive32_idx(const u8 key[32], const char *label,
                            u32 label_len, u32 index)
{
	u8 msg[16];
	for (u32 i = 0; i < label_len; i++)
		msg[i] = (u8)label[i];
	msg[label_len] = (u8)index;
	msg[label_len + 1] = (u8)(index >> 8);
	msg[label_len + 2] = (u8)(index >> 16);
	msg[label_len + 3] = (u8)(index >> 24);
	u8 mac[32];
	ucrypto::hmac_sha256(key, 32, msg, label_len + 4, mac);
	u32 value = (u32)mac[0] | ((u32)mac[1] << 8) | ((u32)mac[2] << 16) |
	            ((u32)mac[3] << 24);
	for (u32 i = 0; i < 32; i++)
		mac[i] = 0;
	return value;
}

  
#define SLOT_BLOCK_START 0x3F8
#define SLOT_DATA_END 0x440
#define SLOT_BLOCK_END 0x460
#define SLOT_DATA_WORDS ((SLOT_DATA_END - SLOT_BLOCK_START) / 4)
#define SLOT_TAG_WORDS ((SLOT_BLOCK_END - SLOT_DATA_END) / 4)
#define SLOT_WORDS (SLOT_DATA_WORDS + SLOT_TAG_WORDS)
#define SLOT_KEY_BYTES 128

typedef struct {
	u32 w[SLOT_DATA_WORDS];
} SLOT_SET;

typedef struct {
	u8 k[32];
} MASTER_KEY;

static const u8 SLOT_KEY_LABEL[] = "UMBRA-SLOT-v2";
static const u8 SLOT_MAC_LABEL[] = "UMBRA-SLOT-MAC-v1";
static const u8 MASTER_LABEL[] = "UMBRA-STUB-MASTER-v1";
static const u8 SLOT_NONCE[12] = { 'S','L','O','T','B','L','O','C','K',0,0,1 };

  
static void slot_key(const u8 *stub, u8 out[32])
{
	ucrypto::Sha256 ctx;
	ctx.init();
	ctx.update(SLOT_KEY_LABEL, sizeof(SLOT_KEY_LABEL) - 1);
	ctx.update(stub - SLOT_KEY_BYTES, SLOT_KEY_BYTES);
	ctx.final(out);
}

static void derive_master(const u8 slot_key_bytes[32], MASTER_KEY *out)
{
	ucrypto::hmac_sha256(slot_key_bytes, 32, MASTER_LABEL,
	                     sizeof(MASTER_LABEL) - 1, out->k);
}

static void slot_mac(const u8 slot_key_bytes[32], const u32 *words, u8 out[32])
{
	u8 key[32];
	ucrypto::hmac_sha256(slot_key_bytes, 32, SLOT_MAC_LABEL,
	                     sizeof(SLOT_MAC_LABEL) - 1, key);
	u8 msg[SLOT_DATA_WORDS * 4];
	for (u32 i = 0; i < SLOT_DATA_WORDS; i++) {
		u32 v = words[i];
		msg[4 * i] = (u8)v;
		msg[4 * i + 1] = (u8)(v >> 8);
		msg[4 * i + 2] = (u8)(v >> 16);
		msg[4 * i + 3] = (u8)(v >> 24);
	}
	ucrypto::hmac_sha256(key, 32, msg, sizeof(msg), out);
	for (u32 i = 0; i < 32; i++)
		key[i] = 0;
}

  
static bool slots_decode(const u8 *stub, SLOT_SET *out)
{
	u8 key[32];
	slot_key(stub, key);
	ucrypto::ChaCha20 stream;
	stream.init(key, SLOT_NONCE, 0);
	const u32 *src = (const u32 *)(stub + SLOT_BLOCK_START);
	u32 words[SLOT_WORDS];
	for (u32 i = 0; i < SLOT_WORDS; i++)
		words[i] = src[i] ^ stream.next32();
	u8 tag[32];
	slot_mac(key, words, tag);
	u8 stored[32];
	for (u32 i = 0; i < SLOT_TAG_WORDS; i++) {
		u32 v = words[SLOT_DATA_WORDS + i];
		stored[4 * i] = (u8)v;
		stored[4 * i + 1] = (u8)(v >> 8);
		stored[4 * i + 2] = (u8)(v >> 16);
		stored[4 * i + 3] = (u8)(v >> 24);
	}
	bool ok = ucrypto::tag_equal(tag, stored) != 0;
	for (u32 i = 0; i < SLOT_DATA_WORDS; i++)
		out->w[i] = ok ? words[i] : 0;
	for (u32 i = 0; i < SLOT_WORDS; i++)
		words[i] = 0;
	for (u32 i = 0; i < 32; i++) {
		key[i] = 0;
		tag[i] = 0;
		stored[i] = 0;
	}
	return ok;
}

static u32 slot_get(const SLOT_SET *s, u32 off)
{
	return s->w[(off - SLOT_BLOCK_START) >> 2];
}

static void slot_set(SLOT_SET *s, u32 off, u32 value)
{
	s->w[(off - SLOT_BLOCK_START) >> 2] = value;
}

#define SLOT_ENTRY_LEGACY 0
#define SLOT_ENTRY_OK 1
#define SLOT_ENTRY_BAD 2

static u32 oep_mask(const u8 key[32])
{
	return key_derive32(key, "UMBRA-OEP-MASK", 14);
}

static u32 oep_mac(const u8 key[32], u32 encoded)
{
	u8 msg[8] = { 'O','E','P','1',
	              (u8)encoded, (u8)(encoded >> 8),
	              (u8)(encoded >> 16), (u8)(encoded >> 24) };
	u8 mac[32];
	ucrypto::hmac_sha256(key, 32, msg, 8, mac);
	u32 value = (u32)mac[0] | ((u32)mac[1] << 8) | ((u32)mac[2] << 16) |
	            ((u32)mac[3] << 24);
	for (u32 i = 0; i < 32; i++)
		mac[i] = 0;
	return value;
}

static u32 slot_entry_rva(const u8 *stub, u8 *image, const SLOT_SET *slots,
                          u32 size_of_image, u32 *state)
{
	u32 encoded = slot_get(slots, STUB_ENTRY_OFFSET);
	u32 tag = slot_get(slots, STUB_OEP_MAC_SLOT);
	if (!encoded && !tag) {
		*state = SLOT_ENTRY_LEGACY;
		return 0;
	}
	u8 key[32];
	slot_key(stub, key);
	u32 want = oep_mac(key, encoded);
	u32 mask = oep_mask(key);
	for (u32 i = 0; i < 32; i++)
		key[i] = 0;
	if ((want ^ tag) != 0) {
		*state = SLOT_ENTRY_BAD;
		return 0;
	}
	u32 rva = (u32)(stub - image) + (encoded ^ mask);
	if (rva >= size_of_image) {
		*state = SLOT_ENTRY_BAD;
		return 0;
	}
	*state = SLOT_ENTRY_OK;
	return rva;
}

 
 
 

 
#if IS64
#define RESOURCE_DIR_OFF 112
#else
#define RESOURCE_DIR_OFF 96
#endif

static void *find_export_any_loaded(u32 want, tLoadLibraryA load)
{
	u8 *head = fs::peb_ldr_head();
	u8 *cur = fs::ldr_entry_next(head);
	while (cur && cur != head) {
		u8 *base = fs::ldr_entry_base(cur);
		if (base) {
			void *fn = find_export_hash(base, want, load, 0);
			if (fn)
				return fn;
		}
		cur = fs::ldr_entry_next(cur);
	}
	return 0;
}

static void *resolve_name(void *module, tLoadLibraryA load, const char *name)
{
	return find_export_hash(module, hash_name(name), load, 0);
}

static void *kernel32_module()
{
	char name[13] = { 'k','e','r','n','e','l','3','2','.','d','l','l',0 };
	return find_loaded_module_hash(hash_name(name));
}

static tLoadLibraryA load_library_a(void *kernel32)
{
	char name[13] = { 'L','o','a','d','L','i','b','r','a','r','y','A',0 };
	return kernel32
	    ? (tLoadLibraryA)find_export_hash(kernel32, hash_name(name), 0, 0)
	    : 0;
}

static tVirtualProtect virtual_protect_fn(void *kernel32, tLoadLibraryA load)
{
	char name[15] = { 'V','i','r','t','u','a','l','P','r','o','t','e','c','t' };
	return kernel32
	    ? (tVirtualProtect)find_export_hash(kernel32, hash_name(name), load, 0)
	    : 0;
}

extern "C" void *as_find_export(void *module, u32 name_hash)
{
	void *kernel32 = kernel32_module();
	tLoadLibraryA load = load_library_a(kernel32);
	return find_export_hash(module, name_hash, load, 0);
}

 
extern "C" void *as_find_module(u32 dll_hash)
{
	return find_loaded_module_hash(dll_hash);
}

 
static const u8 NXIT_POOL_NONCE[12] = { 'N','X','I','T','-','P','O','O','L',0,0,0 };

/* The DLL-name pool is rescanned for every unresolved import.  Decrypt it
 * once per resolve_imports() pass and reuse the plaintext instead of
 * re-running the ChaCha20 stream from counter 0 each time. */
typedef struct {
	u8 data[512];
	u32 size;
	u32 ready;
} POOL_CACHE;

static void *load_dll_from_pool(const u8 *pool, u32 pool_size,
                                const u8 key[32], u32 want,
                                tLoadLibraryA load, POOL_CACHE *cache)
{
	if (!load || !pool)
		return 0;
	u8 local[512];
	const u8 *plain = 0;
	int streaming = 0;
	ucrypto::ChaCha20 stream;
	if (pool_size <= sizeof(local)) {
		if (cache) {
			if (!cache->ready || cache->size != pool_size) {
				ucrypto::ChaCha20 init;
				init.init(key, NXIT_POOL_NONCE, 0);
				for (u32 i = 0; i < pool_size; i++)
					cache->data[i] = pool[i] ^ init.next_byte();
				cache->size = pool_size;
				cache->ready = 1;
			}
			plain = cache->data;
		} else {
			stream.init(key, NXIT_POOL_NONCE, 0);
			for (u32 i = 0; i < pool_size; i++)
				local[i] = pool[i] ^ stream.next_byte();
			plain = local;
		}
	} else {
		stream.init(key, NXIT_POOL_NONCE, 0);
		streaming = 1;
	}
	char name[128];
	u32 n = 0;
	u32 h = FNV_OFFSET;
	for (u32 i = 0; i < pool_size; i++) {
		u8 c = streaming ? (pool[i] ^ stream.next_byte()) : plain[i];
		if (c == 0) {
			if (n && h == want) {
				name[n] = 0;
				return load(name);
			}
			n = 0;
			h = FNV_OFFSET;
			continue;
		}
		if (n < 127) {
			if (c >= 'A' && c <= 'Z')
				c = (u8)(c + 32);
			name[n++] = (char)c;
		}
		h = fnv_step(h, c);
	}
	return 0;
}

 
 
 

static bool protect_iat_pages(u8 *image, u32 rva, u32 size, u32 prot, u32 *old, tVirtualProtect vp)
{
	if (!vp)
		return false;
	return vp(image + rva, size, prot, old) != 0;
}

/* IAT entries are scattered over a handful of pages; each page is switched
 * to RW once and restored once instead of flipping protection around every
 * single pointer. */
typedef struct {
	u32 page;
	u32 size;
	u32 old;
} IAT_PAGE;

#define IAT_PAGE_MAX 32

static void iat_restore_pages(u8 *image, IAT_PAGE *pages, u32 *count,
                              tVirtualProtect vp)
{
	for (u32 i = 0; i < *count; i++) {
		u32 tmp = 0;
		vp(image + pages[i].page, pages[i].size, pages[i].old, &tmp);
	}
	*count = 0;
}

 
 
 
static bool resolve_imports(u8 *image, u32 table_rva, u32 size_of_image,
                            tVirtualProtect vp, tLoadLibraryA load,
                            const MASTER_KEY *master)
{
	if (!table_rva)
		return true;  
	if (!vp || !load || table_rva >= size_of_image ||
	    size_of_image - table_rva < sizeof(NXIT_HEADER))
		return false;
	NXIT_HEADER *h = (NXIT_HEADER *)(image + table_rva);
	u8 key[32];
	for (u32 i = 0; i < 32; i++)
		key[i] = h->key[i];
	ucrypto::key_wrap(key, master->k, "NXIT-KEY");
	u8 magic[4];
	table_magic(key, "NXIT", 4, magic);
	if (!magic_eq(h->magic, magic) || h->version != NXIT_VERSION) {
		for (u32 i = 0; i < 32; i++)
			key[i] = 0;
		return false;
	}
	u32 count = h->count;
	if (count > 4096) {
		for (u32 i = 0; i < 32; i++)
			key[i] = 0;
		return false;
	}
	 
	 
	u64 pool_off = (u64)table_rva + sizeof(NXIT_HEADER) +
	               (u64)count * sizeof(NXIT_RECORD);
	// The NXIT header, records and DLL-name pool are one appended section, so
	// the pool ends at the section's virtual end - not at a fixed 4KB guess.
	u32 pool_end = size_of_image;
	u32 nt = *(u32 *)(image + 0x3c);
	u16 section_count = *(u16 *)(image + nt + 6);
	u8 *section = image + nt + 24 + *(u16 *)(image + nt + 20);
	for (u16 i = 0; i < section_count; i++, section += 40) {
		u32 vsize = *(u32 *)(section + 8);
		u32 vaddr = *(u32 *)(section + 12);
		if (table_rva >= vaddr && table_rva - vaddr < vsize) {
			u32 end = vaddr + vsize;
			pool_end = (end > size_of_image || end < vaddr) ? size_of_image : end;
			break;
		}
	}
	bool ok = pool_off <= pool_end;
	u32 pool_size = ok ? (u32)(pool_end - pool_off) : 0;
	u32 salt = key_derive32(key, "NXIT-SALT", 9);
	NXIT_RECORD *rec = (NXIT_RECORD *)(h + 1);
	u8 *pool = (u8 *)(rec + count);
	POOL_CACHE pcache;
	pcache.size = 0;
	pcache.ready = 0;
	IAT_PAGE pages[IAT_PAGE_MAX];
	u32 page_count = 0;
	int resolved = 0;
	for (u32 i = 0; i < count; i++) {
		u32 rkey = key_derive32_idx(key, "NXIT-REC", 8, i);
		u32 iat = rec[i].iat_rva ^ rkey;
		if (!iat || iat >= size_of_image ||
		    size_of_image - iat < sizeof(void *))
			goto done;
		u32 dh = (rec[i].dll_hash ^ rkey) ^ salt;
		u32 fh_raw = rec[i].func_hash ^ rkey;
		u32 fh = (fh_raw & 0x80000000u) |
		         ((fh_raw ^ salt) & 0x7FFFFFFFu);
		void *mod = find_loaded_module_hash(dh);
		if (!mod)
			mod = load_dll_from_pool(pool, pool_size, key, dh, load,
			                         &pcache);
		if (!mod)
			goto done;
		void *fn;
		if (fh & 0x80000000u) {
			fn = find_export_ordinal(mod, fh & 0xFFFFu, load, 0);
		} else {
			fn = find_export_hash(mod, fh, load, 0);
			if (!fn)
				fn = find_export_any_loaded(fh, load);
		}
		if (!fn)
			goto done;
		u32 page = iat & ~0xFFFu;
		IAT_PAGE *slot = 0;
		for (u32 p = 0; p < page_count; p++)
			if (pages[p].page == page) {
				slot = &pages[p];
				break;
			}
		if (!slot) {
			if (page_count == IAT_PAGE_MAX)
				iat_restore_pages(image, pages, &page_count, vp);
			slot = &pages[page_count];
			slot->page = page;
			slot->size = size_of_image - page;
			if (slot->size > 0x1000)
				slot->size = 0x1000;
			slot->old = 0;
			if (!protect_iat_pages(image, page, slot->size, 0x04,
			                      &slot->old, vp))
				goto done;
			page_count++;
		}
		*(void **)(image + iat) = fn;
	}
	resolved = 1;
done:
	iat_restore_pages(image, pages, &page_count, vp);
	for (u32 i = 0; i < 32; i++)
		key[i] = 0;
	return resolved != 0;
}

 
 
 

 
static void put_u32le(u8 *out, u32 v)
{
	out[0] = (u8)v;
	out[1] = (u8)(v >> 8);
	out[2] = (u8)(v >> 16);
	out[3] = (u8)(v >> 24);
}

static void leaf_key(const u8 key[32], u32 type, u32 name, u32 lang,
                     u32 nonce, u8 out[32])
{
	u8 msg[16];
	put_u32le(msg, type);
	put_u32le(msg + 4, name);
	put_u32le(msg + 8, lang);
	put_u32le(msg + 12, nonce);
	ucrypto::hmac_sha256(key, 32, msg, 16, out);
}

static const u8 ZERO_NONCE[12] = { 0,0,0,0,0,0,0,0,0,0,0,0 };

 
 
static void decrypt_blob(u8 *data, u32 size, const u8 key[32])
{
	ucrypto::chacha20_xor(data, size, key, ZERO_NONCE, 0);
}

 
 
 
 
static u32 find_live_resource(u8 *image, u32 nt, u32 size_of_image,
                              u32 type, u32 name, u32 lang, u32 *size)
{
	u32 rsrc_rva = *(u32 *)(image + nt + 24 + RESOURCE_DIR_OFF + 8 * 2);
	if (!rsrc_rva || rsrc_rva >= size_of_image)
		return 0;
	u8 *base = image + rsrc_rva;
	u8 *dir = base;
	u32 keys[3] = { type, name, lang };
	for (u32 level = 0; level < 3; level++) {
		if ((u32)(dir - image) + 16 > size_of_image)
			return 0;
		u32 count = (u32)*(u16 *)(dir + 12) + (u32)*(u16 *)(dir + 14);
		if (count > 4096)
			return 0;
		if ((u32)(dir - image) + 16 + 8 * count > size_of_image)
			return 0;
		u32 found = 0;
		int have = 0;
		for (u32 i = 0; i < count; i++) {
			if (*(u32 *)(dir + 16 + 8 * i) == keys[level]) {
				found = *(u32 *)(dir + 20 + 8 * i);
				have = 1;
				break;
			}
		}
		if (!have)
			return 0;
		if (level < 2) {
			if (!(found & 0x80000000))
				return 0;
			u64 sub = (u64)rsrc_rva + (found & 0x7FFFFFFF);
			if (sub >= size_of_image)
				return 0;
			dir = image + sub;
		} else {
			if (found & 0x80000000)
				return 0;
			u64 de = (u64)rsrc_rva + found;
			if (de + 8 > size_of_image)
				return 0;
			u32 rva = *(u32 *)(image + de);
			*size = *(u32 *)(image + de + 4);
			return rva;
		}
	}
	return 0;
}

 
 
 
 
 
static void decrypt_resources(u8 *image, u32 nt, u32 table_rva, u32 size_of_image,
                              tVirtualProtect vp, const MASTER_KEY *master)
{
	if (!table_rva || !vp || table_rva >= size_of_image ||
	    size_of_image - table_rva < sizeof(NXRS_HEADER))
		return;
	NXRS_HEADER *h = (NXRS_HEADER *)(image + table_rva);
	u8 key[32];
	for (u32 i = 0; i < 32; i++)
		key[i] = h->key[i];
	ucrypto::key_wrap(key, master->k, "NXRS-KEY");
	u8 magic[4];
	table_magic(key, "NXRS", 4, magic);
	if (!magic_eq(h->magic, magic) || h->version != NXRS_VERSION) {
		for (u32 i = 0; i < 32; i++)
			key[i] = 0;
		return;
	}
	u32 count = h->count;
	if (count > 4096) {
		for (u32 i = 0; i < 32; i++)
			key[i] = 0;
		return;
	}
	 
	u32 rsrc_rva = *(u32 *)(image + nt + 24 + RESOURCE_DIR_OFF + 8 * 2);
	NXRS_RECORD *rec = (NXRS_RECORD *)(h + 1);
	for (u32 i = 0; i < count; i++) {
		u32 rva = rec[i].data_rva;
		u32 size = rec[i].size;
		 
		if (!rva || !size || rva >= size_of_image || size > size_of_image - rva)
			continue;
		u32 live_size = 0;
		u32 live = find_live_resource(image, nt, size_of_image, rec[i].type,
		                              rec[i].name, rec[i].lang, &live_size);
		if (live && live_size == size) {
			if (live >= size_of_image || size > size_of_image - live)
				continue;
			rva = live;
		} else if (rsrc_rva && rsrc_rva < size_of_image) {
			 
			 
			 
			continue;
		}
		u8 leaf_k[32];
		leaf_key(key, rec[i].type, rec[i].name, rec[i].lang,
		         rec[i].nonce, leaf_k);
		u32 old = 0;
		if (vp(image + rva, size, 0x04, &old)) {  
			decrypt_blob(image + rva, size, leaf_k);
			u32 tmp = 0;
			vp(image + rva, size, old, &tmp);
		}
		for (u32 j = 0; j < 32; j++)
			leaf_k[j] = 0;
	}
	for (u32 i = 0; i < 32; i++)
		key[i] = 0;
}

 
 
 

#ifdef UMBRA_PROFILE
typedef void(__stdcall *tOutputDebugStringA)(const char *);
#endif

typedef struct {
	NXIC_CTX nxic;
	void *kernel32;
	void *ntdll;
	u8 *image;
	u32 size_of_image;
	SLOT_SET *slots;
#ifdef UMBRA_PROFILE
	tOutputDebugStringA prof_out;
#endif
} EXT_CTX;

#define EXT_CHK_ANTIDEBUG 0
#define EXT_CHK_ANTIVM 1
#define EXT_CHK_ANTIHOOK 2
#define EXT_CHK_INTEGRITY 3
#define EXT_CHK_COUNT 4

 
#ifdef UMBRA_PROFILE
static __declspec(noinline) void prof_emit(tOutputDebugStringA out,
                                          const char *tag, u64 cycles)
{
	if (!out)
		return;
	char line[80];
	u32 n = 0;
	while (tag[n] && n < 32) {
		line[n] = tag[n];
		n++;
	}
	line[n++] = '=';
	char tmp[20];
	int m = 0;
	do {
		u32 d = (u32)(cycles & 0xFu);
		tmp[m++] = (char)(d < 10 ? '0' + d : 'A' + d - 10);
		cycles >>= 4;
	} while (cycles);
	while (m)
		line[n++] = tmp[--m];
	line[n] = 0;
	out(line);
}

static tOutputDebugStringA prof_init(void *kernel32, tLoadLibraryA load)
{
	char ods_name[19] = { 'O','u','t','p','u','t','D','e','b','u','g',
	                      'S','t','r','i','n','g','A',0 };
	return (tOutputDebugStringA)find_export_hash(
	    kernel32, hash_name(ods_name), load, 0);
}

static const char *check_tag(u32 id)
{
	switch (id) {
	case EXT_CHK_ANTIDEBUG: return "anti_debug";
	case EXT_CHK_ANTIVM: return "anti_vm";
	case EXT_CHK_ANTIHOOK: return "anti_hook";
	case EXT_CHK_INTEGRITY: return "integrity";
	}
	return "unknown";
}
#endif

static void zero_bytes(void *dst, u32 n)
{
	volatile u8 *p = (volatile u8 *)dst;
	for (u32 i = 0; i < n; i++)
		p[i] = 0;
}

 
 
static __declspec(noinline) void run_check(u32 id, EXT_CTX *e, de_signal *out)
{
	out->family = 0;
	out->id = (u8)id;
	out->weight = 0;
	out->flags = 0;
	if (id == EXT_CHK_ANTIDEBUG) {
		/* Only the in-process checks (DRx, timing) run before the
		 * payload entry point; the window/process/thread/handle
		 * scans are deferred to the checkpoint thread. */
		int score = run_antidebug_checks(e->kernel32, e->ntdll,
		                                AD_PHASE_STARTUP, 0);
		out->family = DE_FAM_ANTI_DEBUG;
		out->weight = (u8)(score > 255 ? 255 : score);
		if (score >= AD_THRESHOLD)
			out->flags = DE_SIG_HARD;
#ifdef DE_TEST_FORCE_HARD
		/* Test builds only: pretend a DRx hit so the startup refusal
		 * can be exercised on a clean machine. */
		out->weight = AD_W_DEBUG_REGS;
		out->flags = DE_SIG_HARD;
#endif
	} else if (id == EXT_CHK_ANTIVM) {
		ANTI_VM_RESULT r;
		zero_bytes(&r, sizeof(r));
		anti_vm_u32 score = anti_vm_score(&r);
		out->family = DE_FAM_ANTI_VM;
		out->weight = r.whitelisted ? 0 : (u8)(score > 255 ? 255 : score);
		if (r.hard && !r.whitelisted)
			out->flags = DE_SIG_HARD;
#ifdef DE_TEST_FORCE_HARD
		/* Test builds only: a second hard family, because the decision
		 * engine caps a lone family at DEGRADE (false-positive policy). */
		out->weight = 30;
		out->flags = DE_SIG_HARD;
#endif
	} else if (id == EXT_CHK_ANTIHOOK) {
		AH_SIGNALS s;
		zero_bytes(&s, sizeof(s));
		/* Startup only runs the cheap stages; the deep ones are
		 * rescheduled on the checkpoint thread. */
		anti_hook_scan_mask(&s, AH_MASK_FAST);
		out->family = DE_FAM_ANTI_HOOK;
		out->weight = (u8)(s.score > 255 ? 255 : s.score);
#ifdef UMBRA_PROFILE
		prof_emit(e->prof_out, "ah_iat", s.prof_iat);
		prof_emit(e->prof_out, "ah_iat_deep", s.prof_iat_deep);
		prof_emit(e->prof_out, "ah_eat", s.prof_eat);
		prof_emit(e->prof_out, "ah_ssn", s.prof_ssn);
		prof_emit(e->prof_out, "ah_fresh", s.prof_fresh);
		prof_emit(e->prof_out, "ah_modules", s.prof_modules);
		prof_emit(e->prof_out, "ah_space", s.prof_space);
#endif
	} else if (id == EXT_CHK_INTEGRITY) {
		int mismatches = integrity_check(&e->nxic);
		out->family = DE_FAM_INTEGRITY;
		if (mismatches < 0) {
			/* Missing/invalid NXIC in a build that carries one: a hard
			 * signal with the family cap as weight. */
			out->weight = 10;
			out->flags = DE_SIG_HARD;
		} else if (mismatches > 0) {
			out->weight = (u8)(mismatches > 5 ? 10 : mismatches * 2);
			out->flags = DE_SIG_HARD;
		}
	}
}


 
 
static __declspec(noinline) u32 run_extended_layer(EXT_CTX *e)
{
	pcs::CheckDef defs[EXT_CHK_COUNT];
	for (u32 i = 0; i < EXT_CHK_COUNT; i++) {
		defs[i].fn = 0;  
		defs[i].family = (u8)i;
		defs[i].weight = 1;
		defs[i].shape = (u8)(i & 3);
		defs[i].cost = (u8)(i & 1);
	}
	pcs::ScheduleConfig scfg;
	scfg.mean_interval = 300;
	scfg.start_offset = 40;
	scfg.decoy_count = 2;
	pcs::Schedule sched;
	u64 seed = __rdtsc() ^ ((u64)e->slots << 12) ^ (u64)e->image;
	if (!pcs::build_schedule(defs, EXT_CHK_COUNT, scfg, seed, &sched))
		return 0;

	de_config dcfg;
	de_default_config(&dcfg);
	u32 cfg = slot_get(e->slots, STUB_CONFIG_SLOT);
	u32 enforce = cfg & 1;
	dcfg.log_only = enforce ? 0 : 1;
	/* Startup is an enforcement site too: with the hard floor at TERMINATE a
	 * hard signal (debug registers, PEB/process anomalies, timing, image
	 * integrity) is refused here instead of stopping at the inert DEGRADE
	 * band.  Family caps and min_families still gate the score path, so a
	 * single weak family can never terminate.  The band (not the hysteretic
	 * applied level) is used because startup is a single sample. */
	if (enforce)
		dcfg.hard_floor = DE_RESP_TERMINATE;
	de_engine eng;
	de_init(&eng, &dcfg);

	de_signal sigs[EXT_CHK_COUNT];
	u32 count = 0;
	u64 t0 = __rdtsc();
	for (u8 i = 0; i < sched.count; i++) {
		while ((u32)(__rdtsc() - t0) < sched.items[i].arrival)
			_mm_pause();
		if (sched.items[i].is_decoy || count >= EXT_CHK_COUNT)
			continue;  
#ifdef UMBRA_PROFILE
		u64 prof_t0 = __rdtsc();
#endif
		run_check(sched.items[i].source, e, &sigs[count]);
#ifdef UMBRA_PROFILE
		prof_emit(e->prof_out, check_tag(sched.items[i].source),
		          __rdtsc() - prof_t0);
#endif
		count++;
	}

	de_sample_result last;
	zero_bytes(&last, sizeof(last));
	if (count)
		last = de_step(&eng, sigs, count);

	 
	 
	u32 rec = (last.total > 0xFF ? 0xFFu : (u32)last.total) |
	          ((u32)(last.families & 0xFu) << 8) |
	          ((u32)(last.band & 0x3u) << 12) |
	          ((u32)(last.held & 0x3u) << 16) |
	          ((u32)(last.applied & 0x3u) << 20) |
	          ((u32)(last.hard & 0x1u) << 24);
	slot_set(e->slots, STUB_DECISION_SLOT, rec);
	return (enforce && last.band >= DE_RESP_TERMINATE) ? 1u : 0u;
}

 
 
 
static __declspec(noinline) u8 *find_self_section(u8 *image, u32 nt, u16 count,
                                                 u8 *self, u32 *size_out)
{
	u32 self_rva = (u32)(self - image);
	u16 optional_size = *(u16 *)(image + nt + 20);
	u8 *section = image + nt + 24 + optional_size;
	for (u16 i = 0; i < count; i++, section += 40) {
		u32 vsize = *(u32 *)(section + 8);
		u32 vaddr = *(u32 *)(section + 12);
		if (vsize && self_rva >= vaddr && self_rva < vaddr + vsize) {
			*size_out = vsize;
			return image + vaddr;
		}
	}
	return 0;
}

 
 
 
/* Relocate the position-independent blob's absolute fixups in place.
 * Each touched page is raised to RWX only for the duration of the write and
 * put back to its previous protection afterwards; the pass itself runs from
 * the section it patches, so the pages must stay executable while written. */
static __declspec(noinline) void patch_abs_relocs(u8 *base, u32 size,
                                                 tVirtualProtect vp)
{
	if (!base || size < 12 || !vp)
		return;
	if (*(u32 *)base != FP_ABS_MAGIC)  
		return;
	u32 count = *(u32 *)(base + 4);
	if (count > (size - 12) / 8)
		return;
	u32 pages = (size + 0xFFFu) >> 12;
	for (u32 p = 0; p < pages; p++) {
		u32 start = p << 12;
		u32 len = size - start;
		if (len > 0x1000)
			len = 0x1000;
		int need = p == 0; /* the magic word itself is rewritten */
		for (u32 i = 0; i < count && !need; i++) {
			u32 site = *(u32 *)(base + 12 + i * 8);
			/* the fixup site holds a pointer: a pointer may straddle
			 * a page boundary, so test for overlap, not containment */
			if (site < start + len && site + (u32)sizeof(size_t) > start)
				need = 1;
		}
		if (!need)
			continue;
		/* The loop runs from the section it patches and its own page
		 * has not been rebased yet, so keep every touched page
		 * executable while it is written (restored afterwards). */
		u32 prot = 0x40u; /* PAGE_EXECUTE_READWRITE */
		u32 old = 0;
		if (!vp(base + start, len, prot, &old))
			return;
		if (p == 0)
			*(u32 *)base = 0x3252584Eu;
		for (u32 i = 0; i < count; i++) {
			u32 site = *(u32 *)(base + 12 + i * 8);
			u32 target = *(u32 *)(base + 16 + i * 8);
			size_t value = (size_t)base + target;
			const u8 *bytes = (const u8 *)&value;
			for (u32 b = 0; b < sizeof(size_t); b++) {
				u32 at = site + b;
				if (at >= start && at < start + len)
					base[at] = bytes[b];
			}
		}
		u32 tmp = 0;
		vp(base + start, len, old, &tmp);
	}
	/* The table header sits on page 0, already restored above. */
	u32 old = 0;
	if (vp(base, 4, 0x40u, &old)) {
		*(u32 *)base = FP_ABS_MAGIC_DONE;
		u32 tmp = 0;
		vp(base, 4, old, &tmp);
	}
}

  
typedef void *(__stdcall *tCreateThread)(void *, size_t,
    unsigned long(__stdcall *)(void *), void *, u32, u32 *);
typedef void(__stdcall *tSleepFn)(u32);
typedef void(__stdcall *tExitFn)(u32);
typedef u32(__stdcall *tGetTid)(void);
typedef void *(__stdcall *tVirtualAlloc)(void *, size_t, u32, u32);

static tExitFn exit_process_fn(void *kernel32, tLoadLibraryA load)
{
	char name[12] = { 'E','x','i','t','P','r','o','c','e','s','s',0 };
	return (tExitFn)resolve_name(kernel32, load, name);
}

static tVirtualAlloc virtual_alloc_fn(void *kernel32, tLoadLibraryA load)
{
	char name[13] = { 'V','i','r','t','u','a','l','A','l','l','o','c',0 };
	return (tVirtualAlloc)resolve_name(kernel32, load, name);
}

#define CP_INTERVAL 3000
/* Short CLI payloads may exit before this expires; the deferred scans
 * then never run, which is the price of keeping startup cheap. */
#define CP_DELAY 200

/* Guard self-check (VEH chain + handler bytes); the guard context lives
 * further down, so the helpers are opaque here. */
static int g_guard_required;
static int guard_self_check(void);

/* Checkpoint state lives on a private RW allocation, not in the stub's .bss:
 * the stub stays RX, so nothing has to be un-protected to fill it in. */
typedef struct {
	NXIC_CTX nxic;
	void *kernel32;
	void *ntdll;
	tSleepFn sleep;
	tExitFn exit_fn;
	u32 interval;
	u32 tick;
	u8 log_only;
	AD_SCRATCH ad;
} CP_STATE;

  
static u32 guard_debug_weight(void);

extern "C" __declspec(noinline) unsigned long __stdcall
checkpoint_thread(void *param)
{
	CP_STATE *cp = (CP_STATE *)param;
	if (!cp)
		return 0;
	if (cp->sleep)
		cp->sleep(CP_DELAY);
	de_config dcfg;
	de_default_config(&dcfg);
	dcfg.log_only = cp->log_only;
	/* This loop is the enforcement site: a hard signal (debugger, image
	 * mismatch) must be able to refuse after the hysteresis, otherwise the
	 * response would stay at DEGRADE forever.  Weak signals still need the
	 * score/family thresholds, so a single one cannot terminate. */
	dcfg.hard_floor = DE_RESP_TERMINATE;
	de_engine eng;
	de_init(&eng, &dcfg);
	for (;;) {
#ifdef CP_TEST_PROBE
		/* Test builds only: the probe proves the checkpoint loop ran. */
		if (cp->exit_fn)
			cp->exit_fn(0xC0DE0001u);
#endif
		de_signal sig[5];
		u32 n = 0;
		int mismatches = integrity_check(&cp->nxic);
		/* A removed or patched guard VEH is a hard signal: without it the
		 * guarded pages would stay decrypted and unprotected. */
		if (!guard_self_check()) {
			if (!cp->log_only && cp->exit_fn)
				cp->exit_fn(0xE0000002u);
		}
#ifdef CP_TEST_EXIT
		if (mismatches && cp->exit_fn)
			cp->exit_fn(0xE0000000u | (u32)(mismatches & 0xFF));
#endif
		zero_bytes(&sig[n], sizeof(sig[n]));
		sig[n].family = DE_FAM_INTEGRITY;
		if (mismatches < 0) {
			sig[n].weight = 10;
			sig[n].flags = DE_SIG_HARD;
		} else if (mismatches > 0) {
			sig[n].weight = (u8)(mismatches > 5 ? 10 : mismatches * 2);
			sig[n].flags = DE_SIG_HARD;
		}
		n++;
		int score = run_antidebug_checks(cp->kernel32, cp->ntdll,
		                                 AD_PHASE_CHECKPOINT, &cp->ad);
		zero_bytes(&sig[n], sizeof(sig[n]));
		sig[n].family = DE_FAM_ANTI_DEBUG;
		sig[n].weight = (u8)(score > 255 ? 255 : score);
		if (score >= AD_THRESHOLD)
			sig[n].flags = DE_SIG_HARD;
		n++;
		/* Deferred anti-VM probe: the startup layer skips it. */
		ANTI_VM_RESULT vm;
		zero_bytes(&vm, sizeof(vm));
		anti_vm_u32 vm_score = anti_vm_score(&vm);
		zero_bytes(&sig[n], sizeof(sig[n]));
		sig[n].family = DE_FAM_ANTI_VM;
		sig[n].weight = vm.whitelisted ? 0 : (u8)(vm_score > 255 ? 255 : vm_score);
		if (vm.hard && !vm.whitelisted)
			sig[n].flags = DE_SIG_HARD;
		n++;
		/* Deep anti-hook families rotate over ticks so one checkpoint
		 * never pays for all of them: IAT/EAT, fresh ntdll, address
		 * space.  Each family is revisited every third checkpoint. */
		u32 ah_mask;
		switch (cp->tick % 3u) {
		case 0: ah_mask = AH_MASK_IAT_DEEP | AH_MASK_EAT; break;
		case 1: ah_mask = AH_MASK_FRESH; break;
		default: ah_mask = AH_MASK_SPACE; break;
		}
		cp->tick++;
		AH_SIGNALS ahs;
		zero_bytes(&ahs, sizeof(ahs));
		anti_hook_scan_mask(&ahs, ah_mask);
		zero_bytes(&sig[n], sizeof(sig[n]));
		sig[n].family = DE_FAM_ANTI_HOOK;
		sig[n].weight = (u8)(ahs.score > 255 ? 255 : ahs.score);
		n++;
		u32 guard_weight = guard_debug_weight();
		zero_bytes(&sig[n], sizeof(sig[n]));
		sig[n].family = DE_FAM_ANTI_DEBUG;
		sig[n].id = 2;
		sig[n].weight = (u8)(guard_weight > 255 ? 255 : guard_weight);
		if (guard_weight)
			sig[n].flags = DE_SIG_HARD;
		n++;
		de_sample_result r = de_step(&eng, sig, n);
		if (!cp->log_only && r.applied >= DE_RESP_TERMINATE && cp->exit_fn)
			cp->exit_fn(0xC0000002u);
		if (cp->sleep)
			cp->sleep(cp->interval ? cp->interval : CP_INTERVAL);
		else
			for (volatile u32 spin = 0; spin < 0x8000000u; spin++)
				_mm_pause();
	}
}

static __declspec(noinline) void exit_with(void *kernel32, tLoadLibraryA load,
                                           u32 code);
static void fail_closed(void *kernel32, tLoadLibraryA load);

static __declspec(noinline) u32 extended_layer(u8 *image, u32 nt,
                                               u16 section_count,
                                               u32 size_of_image,
                                               u8 *stub_anchor,
                                               SLOT_SET *slots,
                                               const MASTER_KEY *master,
                                               void *kernel32,
                                               tLoadLibraryA load,
                                               tVirtualProtect vp)
{
	u32 stub_size = 0;
	u8 *stub_base = find_self_section(image, nt, section_count, stub_anchor,
	                                  &stub_size);
	if (!stub_base || !vp)
		return 0;  
	 
	 
	 
	patch_abs_relocs(stub_base, stub_size, vp);

	EXT_CTX ext;
	zero_bytes(&ext, sizeof(ext));
	ext.kernel32 = kernel32;
	ext.image = image;
	ext.size_of_image = size_of_image;
	ext.slots = slots;
	char ntdll_name[10] = { 'n','t','d','l','l','.','d','l','l',0 };
	ext.ntdll = as_find_module(hash_name(ntdll_name));

	u32 cfg = slot_get(slots, STUB_CONFIG_SLOT);
	ext.nxic.required = (cfg & STUB_CONFIG_INTEGRITY) ? 1 : 0;
	u32 nxic_rva = slot_get(slots, STUB_NXIC_SLOT);
	int armed = 0;
	if (nxic_rva && nxic_rva + NXIC_HEADER_SIZE <= size_of_image) {
		NXIC_HEADER *nh = (NXIC_HEADER *)(image + nxic_rva);
		if (nh->count <= 4096 &&
		    nxic_rva + NXIC_HEADER_SIZE + nh->count * NXIC_RECORD_SIZE <=
		        size_of_image)
			armed = integrity_arm(&ext.nxic, image + nxic_rva,
			                      (u32)(NXIC_HEADER_SIZE +
			                            nh->count * NXIC_RECORD_SIZE));
	}
	/* Fail closed: a build that carries NXIC must not silently lose it.
	 * Enforce mode refuses to run; log-only keeps going and reports a
	 * capped hard signal through the decision engine. */
	if (ext.nxic.required && !armed && (cfg & 1))
		exit_with(kernel32, load, 0xC0000002u);

#ifdef UMBRA_PROFILE
	ext.prof_out = prof_init(kernel32, load);
	u64 prof_start = __rdtsc();
#endif


	/* The checkpoint thread carries the scans that are too expensive for
	 * the startup path.  Create it before the startup layer: after
	 * CP_DELAY its first deferred pass can then overlap the tail of
	 * startup instead of waiting for the whole layer to finish. */
	char ct_name[14] = { 'C','r','e','a','t','e','T','h','r','e','a','d',0 };
	char sl_name[6] = { 'S','l','e','e','p',0 };
	char gt_name[19] = { 'G','e','t','C','u','r','r','e','n','t','T','h','r',
	                     'e','a','d','I','d',0 };
	tCreateThread create_thread =
	    (tCreateThread)resolve_name(kernel32, load, ct_name);
	tSleepFn sleep_fn =
	    (tSleepFn)resolve_name(kernel32, load, sl_name);
	tExitFn exit_fn = exit_process_fn(kernel32, load);
	tGetTid get_tid =
	    (tGetTid)resolve_name(kernel32, load, gt_name);
	tVirtualAlloc va = virtual_alloc_fn(kernel32, load);
	CP_STATE *cp = va ? (CP_STATE *)va(0, sizeof(CP_STATE), 0x3000, 0x04) : 0;
	if (cp) {
		zero_bytes(cp, sizeof(*cp));
		cp->kernel32 = kernel32;
		cp->ntdll = ext.ntdll;
		cp->sleep = sleep_fn;
		cp->exit_fn = exit_fn;
		cp->interval = CP_INTERVAL;
		cp->log_only = (slot_get(slots, STUB_CONFIG_SLOT) & 1) ? 0 : 1;
		cp->nxic = ext.nxic;
	}
	/* The checkpoint is arch-neutral: CP_STATE lives on a private RW
	 * allocation, and the thread entry is __stdcall, which is the native
	 * thread ABI on x86 as well as the one ignored by x64.  The deferred
	 * re-checks (anti-VM, deep anti-hook, integrity, anti-debug) therefore
	 * run on both architectures. */
	if (create_thread && get_tid && cp)
		create_thread(0, 0, checkpoint_thread, cp, 0, 0);
	u32 refuse = run_extended_layer(&ext);
	if (refuse)
		return refuse;

	/* region_check queries the registry, environment and file system; the
	 * result is only consumed when the region gate is enabled, so skip it
	 * otherwise. */
	u32 region = 0;
#ifdef REGION_TEST_EXIT_WITH_RECORD
	int want_region = 1;
#else
	int want_region = (cfg & STUB_CONFIG_REGION_REFUSE) != 0;
#endif
	if (want_region) {
#ifdef UMBRA_PROFILE
		u64 prof_r0 = __rdtsc();
#endif
		region = region_check();
#ifdef UMBRA_PROFILE
		prof_emit(ext.prof_out, "region_check", __rdtsc() - prof_r0);
#endif
#ifdef REGION_TEST_FORCE_NOT_KOREA
		region = REGION_REC_VALID;
#endif
		slot_set(slots, STUB_REGION_SLOT, region);
	}
#ifdef UMBRA_PROFILE
	prof_emit(ext.prof_out, "extended_total", __rdtsc() - prof_start);
#endif
	return 0;
}

 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#define EXC_GUARD_PAGE 0x80000001u
#define EXC_SINGLE_STEP 0x80000004u
#define EXC_ACCESS_VIOLATION 0xC0000005u
#define GUARD_PROT 0x102u  
#define PAGE_RW 0x04u      
#define PAGE_RX 0x20u      
#define PAGE_RWX 0x40u     
#define GUARD_MAX_PAGES 64
#define ACCESS_WRITE 1u
#define ACCESS_EXECUTE 8u

 
 
 
 
#define TLS_PHASE_MASK 3u
#define TLS_PHASE_IDLE 0u
#define TLS_PHASE_HANDLER 1u
#define TLS_PHASE_TRAP 2u
#define TLS_PHASE_KEPT 3u  
#define TLS_PAGE_SHIFT 2
#define TLS_PAGE_MASK 0x3Fu
#define TLS_DEPTH_SHIFT 8
#define TLS_DEPTH_MASK 0xFu
#define TLS_STACK_SHIFT 12
#define TLS_STACK_BITS (~(size_t)0 << TLS_STACK_SHIFT)
#if IS64
#define GUARD_MAX_DEPTH 8u
#else
#define GUARD_MAX_DEPTH 2u
#endif

// AddVectoredExceptionHandler and the handler are WINAPI (__stdcall) on x86;
// a cdecl pointer leaves the caller popping the arguments again and skews the
// stack by 8 bytes, so the stub eventually returns into its own argument area.
typedef long (__stdcall *tVeh)(void *);
typedef void *(__stdcall *tAddVeh)(u32, tVeh);
typedef u32(__stdcall *tTlsAlloc)();
typedef void *(__stdcall *tTlsGetValue)(u32);
typedef int(__stdcall *tTlsSetValue)(u32, void *);
typedef size_t(__stdcall *tVirtualQuery)(void *, void *, size_t);
typedef int(__stdcall *tSwitchToThread)(void);
typedef u32(__stdcall *tGetCurrentThreadId)(void);

#if IS64
typedef struct {
	u32 code;
	u32 flags;
	void *record;
	void *address;
	u32 params;
	u32 pad;
	u64 info[15];
} EXC_RECORD;
#else
typedef struct {
	u32 code;
	u32 flags;
	void *record;
	void *address;
	u32 params;
	u32 info[15];
} EXC_RECORD;
#endif

typedef struct {
	EXC_RECORD *record;
	void *context;
} EXC_PTRS;

// The x86 stub runs under WOW64 on 64-bit Windows and the 32-bit VEH receives
// the 32-bit CONTEXT (ContextFlags 0x1007F), so the x86 offsets are valid
// there; the x64 stub only runs in native x64 processes.
#if IS64
#define CTX_EFLAGS 0x44
#define CTX_IP 0xF8
#else
#define CTX_EFLAGS 0xC0
#define CTX_IP 0xB8
#endif

#define GUARD_MAX_REGIONS 3
#define GUARD_HANDLER_BYTES 0x200
#define GUARD_LINGER_MAX 256

/* One guarded range.  Region 0 is the decoy section the packer encrypted
 * ahead of time: it keeps its stored key word and is never armed for
 * encryption by the stub.  Regions 1.. are real payload pages (OEP, IAT)
 * that the stub encrypts itself at arm time, first word included, so the
 * cipher key is not readable in a dump. */
typedef struct {
	u8 *base;        
	u32 size;        
	u32 data_size;   
	u32 key;         
	u32 page_first;  
	u32 page_count;  
	u32 skip_first;  
	u32 arm_encrypt; 
} GUARD_REGION;

typedef struct {
	u32 region_count;
	u32 tls_index;
	tVirtualProtect vp;
	tVirtualQuery vq;
	tTlsGetValue tls_get;
	tTlsSetValue tls_set;
	tSwitchToThread st;  
	tGetCurrentThreadId gctid;  
	volatile long first_tid;    
	volatile long multi;       
	volatile long fault_seq;   
	u8 *stub_base;
	u32 stub_size;
	volatile long foreign_faults;
	volatile long hw_breakpoints;
	void *veh_item;
	u32 handler_hash;
	u32 handler_off;
	tExitFn exit_fn;
	GUARD_REGION region[GUARD_MAX_REGIONS];
	GUARD_PAGE page[GUARD_MAX_PAGES];
} GUARD_CTX;

 
 
static GUARD_CTX *g_guard;

static u32 guard_debug_weight(void)
{
	GUARD_CTX *g = g_guard;
	if (!g)
		return 0;
	long foreign = g->foreign_faults;
	long hw = g->hw_breakpoints;
	if (foreign > 4)
		foreign = 4;
	if (hw > 4)
		hw = 4;
	return (u32)(foreign * 3 + hw * 4);
}

 
 
static void guard_yield(void)
{
	if (g_guard && g_guard->st)
		g_guard->st();
	else
		gp_pause();
}

static u32 rol32(u32 value, int shift);

 
static size_t ctx_ip(u8 *ctx)
{
#if IS64
	return (size_t)*(u64 *)(ctx + CTX_IP);
#else
	return (size_t)*(u32 *)(ctx + CTX_IP);
#endif
}

 
 
 
static GUARD_REGION *guard_region_of(GUARD_CTX *g, u32 pi)
{
	for (u32 i = 0; i < g->region_count; i++) {
		GUARD_REGION *r = &g->region[i];
		if (pi >= r->page_first && pi < r->page_first + r->page_count)
			return r;
	}
	return 0;
}

static u8 *guard_page_addr(GUARD_REGION *r, u32 pi)
{
	return r->base + ((size_t)(pi - r->page_first) << 12);
}

static u32 guard_pages(GUARD_CTX *g)
{
	u32 n = 0;
	for (u32 i = 0; i < g->region_count; i++)
		n += g->region[i].page_count;
	return n;
}

static void guard_xor_page(GUARD_REGION *r, u8 *page)
{
	u32 off = (u32)(page - r->base);
	if (off >= r->data_size)
		return;
	u32 n = r->data_size - off;
	if (n > 0x1000)
		n = 0x1000;
	for (u32 j = (off || !r->skip_first) ? 0 : 4; j < n; j++) {
		u32 i = off + j;
		u32 k = rol32(r->key, (int)(i + 1));
		page[j] ^= (u8)(k + i);
	}
}

 
static u32 guard_phase(size_t tls)
{
	return (u32)tls & TLS_PHASE_MASK;
}

static u32 guard_page_of(size_t tls)
{
	return (u32)(tls >> TLS_PAGE_SHIFT) & TLS_PAGE_MASK;
}

static u32 guard_depth(size_t tls)
{
	return (u32)(tls >> TLS_DEPTH_SHIFT) & TLS_DEPTH_MASK;
}

static u32 guard_stack_page(size_t tls, u32 i)
{
	return (u32)(tls >> (TLS_STACK_SHIFT + i * 6)) & TLS_PAGE_MASK;
}

static size_t guard_push(size_t stack, u32 depth, u32 page)
{
	size_t slot = (size_t)TLS_PAGE_MASK << (TLS_STACK_SHIFT + depth * 6);
	return (stack & ~slot) | ((size_t)page << (TLS_STACK_SHIFT + depth * 6));
}

static void guard_set_tls(GUARD_CTX *g, u32 phase, u32 page, u32 depth,
                          size_t stack)
{
	g->tls_set(g->tls_index,
	           (void *)(stack | ((size_t)depth << TLS_DEPTH_SHIFT) |
	                    ((size_t)page << TLS_PAGE_SHIFT) | phase));
}

 
 
 
 
static int guard_enter_page(GUARD_CTX *g, size_t tls, u32 pi)
{
	if (guard_phase(tls) == TLS_PHASE_KEPT) {
		u32 old_page = guard_page_of(tls);
		if (old_page < guard_pages(g) && old_page != pi)
			gp_leave(&g->page[old_page]);
		else if (old_page == pi)
			return 1;
	}
	gp_enter(&g->page[pi]);
	return 0;
}

 
static void guard_restore_frame(GUARD_CTX *g, u32 depth, size_t stack)
{
	if (depth > 0) {
		depth--;
		g->tls_set(g->tls_index,
		           (void *)(stack | ((size_t)depth << TLS_DEPTH_SHIFT) |
		                    ((size_t)guard_stack_page(stack, depth)
		                     << TLS_PAGE_SHIFT) |
		                    TLS_PHASE_TRAP));
	} else {
		g->tls_set(g->tls_index, 0);
	}
}

static int guard_contains(GUARD_CTX *g, u32 pi, size_t ip)
{
	GUARD_REGION *r = guard_region_of(g, pi);
	if (!r)
		return 0;
	u8 *page = guard_page_addr(r, pi);
	return ip >= (size_t)page && ip < (size_t)page + 0x1000;
}

static u32 guard_page_index(GUARD_CTX *g, size_t addr, u8 **page)
{
	*page = (u8 *)(addr & ~(size_t)0xFFF);
	for (u32 i = 0; i < g->region_count; i++) {
		GUARD_REGION *r = &g->region[i];
		if (*page >= r->base && *page < r->base + r->size)
			return r->page_first + (u32)((*page - r->base) >> 12);
	}
	return ~0u;
}

static long guard_trap(GUARD_CTX *g, u8 *ctx, u32 pi, u32 depth,
                       size_t stack)
{
	*(u32 *)(ctx + CTX_EFLAGS) |= 0x100u;
	guard_set_tls(g, TLS_PHASE_TRAP, pi, depth, stack);
	return -1;
}

static long guard_vp_fail(GUARD_CTX *g, u32 pi, u32 depth, size_t stack)
{
	gp_abort_decrypt(&g->page[pi]);
	gp_leave(&g->page[pi]);
	guard_restore_frame(g, depth, stack);
	return 0;
}

static int guard_begin_fault(GUARD_CTX *g, size_t tls, u32 pi,
                             u32 *depth_out, size_t *stack_out)
{
	u32 phase = guard_phase(tls);
	int nested = phase == TLS_PHASE_HANDLER || phase == TLS_PHASE_TRAP;
	u32 depth = guard_depth(tls);
	if (nested && depth >= GUARD_MAX_DEPTH)
		return -2;
	size_t stack = tls & TLS_STACK_BITS;
	if (nested) {
		stack = guard_push(stack, depth, guard_page_of(tls));
		depth++;
	}
	guard_enter_page(g, tls, pi);
	guard_set_tls(g, TLS_PHASE_HANDLER, pi, depth, stack);
	_InterlockedIncrement(&g->fault_seq);
	int claim = gp_claim_decrypt(&g->page[pi], guard_yield);
	if (claim < 0) {
		gp_leave(&g->page[pi]);
		guard_restore_frame(g, depth, stack);
	}
	*depth_out = depth;
	*stack_out = stack;
	return claim;
}

static int guard_verify(GUARD_CTX *g);

static int ctx_hw_breakpoint(u8 *ctx)
{
#if IS64
	u32 flags = *(u32 *)(ctx + 0x30);
	if (!(flags & 0x10u))
		return 0;
	if (*(u64 *)(ctx + 0x48) || *(u64 *)(ctx + 0x50) ||
	    *(u64 *)(ctx + 0x58) || *(u64 *)(ctx + 0x60))
		return 1;
	return (*(u64 *)(ctx + 0x70) & 0xFFu) != 0;
#else
	u32 flags = *(u32 *)ctx;
	if (!(flags & 0x10u))
		return 0;
	if (*(u32 *)(ctx + 0x04) || *(u32 *)(ctx + 0x08) ||
	    *(u32 *)(ctx + 0x0C) || *(u32 *)(ctx + 0x10))
		return 1;
	return (*(u32 *)(ctx + 0x18) & 0xFFu) != 0;
#endif
}

static int guard_foreign(GUARD_CTX *g, size_t ip)
{
	if (!g->stub_base || !g->stub_size)
		return 0;
	return ip < (size_t)g->stub_base ||
	       ip >= (size_t)g->stub_base + g->stub_size;
}

static void guard_note_debug(GUARD_CTX *g, u8 *ctx, EXC_RECORD *r)
{
	if (ctx_hw_breakpoint(ctx))
		_InterlockedIncrement(&g->hw_breakpoints);
	if ((r->code == EXC_GUARD_PAGE || r->code == EXC_ACCESS_VIOLATION ||
	     r->code == EXC_SINGLE_STEP) &&
	    guard_foreign(g, (size_t)r->address))
		_InterlockedIncrement(&g->foreign_faults);
}

extern "C" static long __stdcall guard_veh(void *param)
{
	EXC_PTRS *p = (EXC_PTRS *)param;
	if (!p || !p->record || !p->context)
		return 0;
	GUARD_CTX *g = g_guard;
	if (!g || !g->region_count || !g->vp || !g->tls_get || !g->tls_set)
		return 0;
	EXC_RECORD *r = p->record;
	u8 *ctx = (u8 *)p->context;
	size_t tls = (size_t)g->tls_get(g->tls_index);
	u32 phase = guard_phase(tls);

	guard_note_debug(g, ctx, r);

	/* First fault doubles as a runtime check of the VEH chain and the
	 * handler bytes: if either was tampered with, leave hard. */
	if (g->fault_seq == 0 && g->exit_fn && !guard_verify(g))
		g->exit_fn(0xE0000002u);

	 
	 
	if (g->gctid) {
		long tid = (long)g->gctid();
		long first = g->first_tid;
		if (first == 0) {
			if (gp_cas(&g->first_tid, tid, 0) != 0 &&
			    g->first_tid != tid)
				g->multi = 1;
		} else if (first != tid) {
			g->multi = 1;
		}
	}

	if (r->code == EXC_GUARD_PAGE) {
		size_t addr = (size_t)r->info[1];
		u8 *page;
		u32 pi = guard_page_index(g, addr, &page);
		if (pi == ~0u) {
			addr = (size_t)r->address;
			pi = guard_page_index(g, addr, &page);
			if (pi == ~0u)
				return 0;  
		}
		u32 depth;
		size_t stack;
		int claim = guard_begin_fault(g, tls, pi, &depth, &stack);
		if (claim == -2 || claim < 0)
			return 0;
		if (claim == 0) {
			size_t ip = ctx_ip(ctx);
			u32 access = (u32)r->info[0];
			int here = guard_contains(g, pi, ip);
			int exec = access == ACCESS_EXECUTE || addr == ip || here ||
			           g->page[pi].exec_seen;
			GUARD_REGION *reg = guard_region_of(g, pi);
			u32 old = 0;
			if (reg && g->vp(page, 0x1000, PAGE_RW, &old)) {
				guard_xor_page(reg, page);
				u32 want = gp_want_prot(exec || here);
				u32 tmp = 0;
				g->vp(page, 0x1000, want, &tmp);
				gp_publish_decrypted(&g->page[pi], exec || here, 0);
			} else {
				return guard_vp_fail(g, pi, depth, stack);
			}
		}
		return guard_trap(g, ctx, pi, depth, stack);
	}

	if (r->code == EXC_ACCESS_VIOLATION) {
		size_t addr = (size_t)r->info[1];
		u8 *page;
		u32 pi = guard_page_index(g, addr, &page);
		if (pi == ~0u)
			return 0;
		GUARD_REGION *reg = guard_region_of(g, pi);
		int nested = phase == TLS_PHASE_HANDLER || phase == TLS_PHASE_TRAP;
		u32 access = (u32)r->info[0];
		size_t ip = ctx_ip(ctx);
		int exec = access == ACCESS_EXECUTE || addr == ip;
		u32 depth;
		size_t stack;
		int claim;

		if (exec) {
			if (phase == TLS_PHASE_HANDLER)
				return 0;
			claim = guard_begin_fault(g, tls, pi, &depth, &stack);
			if (claim == -2 || claim < 0)
				return 0;
			if (claim == 0) {
				u32 old = 0;
				if (!g->vp(page, 0x1000, PAGE_RW, &old))
					return guard_vp_fail(g, pi, depth, stack);
				guard_xor_page(reg, page);
				u32 tmp = 0;
				g->vp(page, 0x1000, PAGE_RX, &tmp);
				gp_publish_decrypted(&g->page[pi], 1, 0);
			} else {
				g->page[pi].exec_seen = 1;
				u32 old = 0;
				g->vp(page, 0x1000, PAGE_RX, &old);
				g->page[pi].rwx = 0;
			}
			return guard_trap(g, ctx, pi, depth, stack);
		}

		if (!nested && phase != TLS_PHASE_IDLE && phase != TLS_PHASE_KEPT)
			return 0;
		if (access != ACCESS_WRITE)
			return 0;
		if (g->page[pi].state != GP_GUARDED)
			return 0;
		u8 mbi[64];
		if (!g->vq || !g->vq(page, mbi, sizeof mbi))
			return 0;
		u32 prot = *(u32 *)(mbi + (IS64 ? 0x24 : 0x14));
		if (!(prot & 0x100u))
			return 0;
		claim = guard_begin_fault(g, tls, pi, &depth, &stack);
		if (claim == -2 || claim < 0)
			return 0;
		if (claim == 0) {
			u32 old = 0;
			if (!g->vp(page, 0x1000, PAGE_RW, &old))
				return guard_vp_fail(g, pi, depth, stack);
			guard_xor_page(reg, page);
			u32 want = gp_want_prot(0);
			u32 tmp = 0;
			g->vp(page, 0x1000, want, &tmp);
			gp_publish_decrypted(&g->page[pi], 0, 0);
		}
		return guard_trap(g, ctx, pi, depth, stack);
	}

	if (r->code == EXC_SINGLE_STEP) {
		if (phase != TLS_PHASE_TRAP)
			return 0;  
		u32 depth = guard_depth(tls);
		u32 cur = guard_page_of(tls);
		*(u32 *)(ctx + CTX_EFLAGS) &= ~0x100u;
		size_t ip = ctx_ip(ctx);
		u32 total = guard_pages(g);
		 
		 
		 
		 
		int kept = 0;
		u32 kept_page = 0;
		if (cur < total) {
			if (guard_contains(g, cur, ip)) {
				kept = 1;
				kept_page = cur;
			} else {
				gp_leave(&g->page[cur]);
			}
		}
		for (u32 d = 0; d < depth && d < GUARD_MAX_DEPTH; d++) {
			u32 pg = guard_stack_page(tls, d);
			if (pg >= total)
				continue;
			if (!kept && guard_contains(g, pg, ip)) {
				kept = 1;
				kept_page = pg;
				continue;
			}
			gp_leave(&g->page[pg]);
		}
		/* Bounded linger: a page kept decrypted because execution stays
		 * on it is re-encrypted after GUARD_LINGER_MAX further traps, so
		 * it is not left READY forever. */
		if (kept) {
			GUARD_PAGE *kp = &g->page[kept_page];
			if (kp->linger >= GUARD_LINGER_MAX && kp->users == 1) {
				gp_leave(kp);
				GUARD_REGION *kr = guard_region_of(g, kept_page);
				u8 *kpage = kr ? guard_page_addr(kr, kept_page) : 0;
				u32 old = 0;
				if (kr && gp_claim_rearm(kp)) {
					if (g->vp(kpage, 0x1000, PAGE_RW, &old)) {
						guard_xor_page(kr, kpage);
						u32 tmp = 0;
						g->vp(kpage, 0x1000, GUARD_PROT, &tmp);
						gp_finish_rearm(kp);
						kept = 0;
					} else {
						gp_abort_rearm(kp);
						_InterlockedIncrement(&kp->users);
					}
				} else {
					_InterlockedIncrement(&kp->users);
				}
			} else if (kp->linger < 0x7FFFFFFF) {
				_InterlockedIncrement(&kp->linger);
			}
		}
		for (u32 i = 0; i < total; i++) {
			GUARD_PAGE *pg = &g->page[i];
			if (pg->state != GP_READY)
				continue;
			if (g->multi)
				continue;  
			GUARD_REGION *reg = guard_region_of(g, i);
			if (!reg)
				continue;
			u8 *page = guard_page_addr(reg, i);
			if (guard_contains(g, i, ip)) {
				 
				 
				gp_mark_exec(pg);
				if (pg->rwx) {
					u32 old = 0;
					g->vp(page, 0x1000, PAGE_RX, &old);
					pg->rwx = 0;
				}
				continue;  
			}
			if (pg->shared)
				continue;
			if (pg->users)
				continue;
			 
			 
			 
			 
			long seq0 = g->fault_seq;
			for (int q = 0; q < 256; q++)
				guard_yield();
			if (g->multi || g->fault_seq != seq0)
				continue;
			if (!gp_claim_rearm(pg))
				continue;  
			u32 old = 0;
			 
			if (g->vp(page, 0x1000, PAGE_RW, &old)) {
				guard_xor_page(reg, page);
				u32 tmp = 0;
				g->vp(page, 0x1000, GUARD_PROT, &tmp);
				gp_finish_rearm(pg);
			} else {
				gp_abort_rearm(pg);
			}
		}
		guard_set_tls(g, kept ? TLS_PHASE_KEPT : TLS_PHASE_IDLE,
		              kept ? kept_page : 0, 0, 0);
		return -1;
	}
	return 0;  
}

 
 
static u32 guard_hash(const u8 *p, u32 n)
{
	u32 h = FNV_OFFSET;
	for (u32 i = 0; i < n; i++)
		h = (h ^ p[i]) * FNV_PRIME;
	return h;
}

static int guard_verify(GUARD_CTX *g)
{
	if (!g || !g->veh_item)
		return 0;
	if (guard_hash((const u8 *)guard_veh, GUARD_HANDLER_BYTES) != g->handler_hash)
		return 0;
	u8 *item = (u8 *)g->veh_item;
	u8 *fl = *(u8 **)item;
	u8 *bl = *((u8 **)item + 1);
	if (!fl || !bl)
		return 0;
	if (((size_t)fl | (size_t)bl) & (sizeof(void *) - 1))
		return 0;
	/* the item must still be linked in the VEH chain: a neighbour has to
	 * point back at it (an insert may race one direction, a removal drops
	 * both) */
	if (*(u8 **)(fl + sizeof(void *)) != item && *(u8 **)bl != item)
		return 0;
	if (g->handler_off) {
		u32 off = g->handler_off - 1;
		if (*(void **)(item + off) != (void *)guard_veh)
			return 0;
	}
	return 1;
}

static int guard_self_check(void)
{
	if (!g_guard_required)
		return 1;
	if (!g_guard)
		return 0;
	return guard_verify(g_guard);
}

static __declspec(noinline) int arm_guard(u8 *image, u32 size_of_image,
                                         SLOT_SET *slots, void *kernel32,
                                         tLoadLibraryA load,
                                         tVirtualProtect vp,
                                         u8 *stub_base, u32 stub_size)
{
	if (!slots || !vp || !kernel32)
		return 1;
	u32 rva[GUARD_MAX_REGIONS];
	u32 size[GUARD_MAX_REGIONS];
	rva[0] = slot_get(slots, STUB_GUARD_SLOT);
	size[0] = slot_get(slots, STUB_GUARD_SIZE_SLOT);
	rva[1] = slot_get(slots, STUB_GUARD2_SLOT);
	size[1] = slot_get(slots, STUB_GUARD2_SIZE_SLOT);
	rva[2] = slot_get(slots, STUB_GUARD3_SLOT);
	size[2] = slot_get(slots, STUB_GUARD3_SIZE_SLOT);
	u32 wanted = 0;
	for (u32 i = 0; i < GUARD_MAX_REGIONS; i++)
		if (rva[i] && size[i])
			wanted++;
	if (!wanted)
		return 1;

	char add_name[29] = { 'A','d','d','V','e','c','t','o','r','e','d','E','x',
	                      'c','e','p','t','i','o','n','H','a','n','d','l','e','r',0 };
	char vq_name[13] = { 'V','i','r','t','u','a','l','Q','u','e','r','y',0 };
	char ta_name[9] = { 'T','l','s','A','l','l','o','c',0 };
	char tg_name[13] = { 'T','l','s','G','e','t','V','a','l','u','e',0 };
	char ts_name[13] = { 'T','l','s','S','e','t','V','a','l','u','e',0 };
	char st_name[15] = { 'S','w','i','t','c','h','T','o','T','h','r','e','a','d',0 };
	char ct_name[19] = { 'G','e','t','C','u','r','r','e','n','t','T','h','r','e','a','d','I','d',0 };
	tAddVeh add = (tAddVeh)resolve_name(kernel32, load, add_name);
	tVirtualQuery vq = (tVirtualQuery)resolve_name(kernel32, load, vq_name);
	tVirtualAlloc va = virtual_alloc_fn(kernel32, load);
	tTlsAlloc ta = (tTlsAlloc)resolve_name(kernel32, load, ta_name);
	tTlsGetValue tg = (tTlsGetValue)resolve_name(kernel32, load, tg_name);
	tTlsSetValue ts = (tTlsSetValue)resolve_name(kernel32, load, ts_name);
	tSwitchToThread st = (tSwitchToThread)resolve_name(kernel32, load, st_name);
	tGetCurrentThreadId gctid = (tGetCurrentThreadId)resolve_name(kernel32, load, ct_name);
	if (!add || !vq || !va || !ta || !tg || !ts)
		return 0;
	u32 tls_index = ta();
	if (tls_index == 0xFFFFFFFFu)
		return 0;
	GUARD_CTX *g = (GUARD_CTX *)va(0, sizeof(GUARD_CTX), 0x3000, 0x04);
	if (!g)
		return 0;
	g->tls_index = tls_index;
	g->vp = vp;
	g->vq = vq;
	g->tls_get = tg;
	g->tls_set = ts;
	g->st = st;
	g->gctid = gctid;
	g->stub_base = stub_base;
	g->stub_size = stub_size;
	g->exit_fn = exit_process_fn(kernel32, load);
	u32 total = 0;
	u32 armed = 0;
	for (u32 i = 0; i < GUARD_MAX_REGIONS; i++) {
		if (!rva[i] || !size[i])
			continue;
		u32 start = rva[i] & ~0xFFFu;
		u32 delta = rva[i] - start;
		if (start >= size_of_image)
			return 0;
		u64 end = (u64)start + delta + size[i];
		if (end > size_of_image)
			end = size_of_image;
		u32 span = (u32)(end - start);
		u32 pages = (span + 0xFFF) >> 12;
		if (pages > GUARD_MAX_PAGES - total)
			pages = GUARD_MAX_PAGES - total;
		if (!pages)
			return 0;
		u8 *base = image + start;
		u32 mapped = pages << 12;
		int overlap = 0;
		for (u32 k = 0; k < g->region_count; k++) {
			GUARD_REGION *o = &g->region[k];
			if (base < o->base + o->size && o->base < base + mapped)
				overlap = 1;
		}
		if (overlap)
			continue;
		GUARD_REGION *r = &g->region[g->region_count++];
		r->base = base;
		r->size = mapped;
		r->data_size = i ? mapped : (span < mapped ? span : mapped);
		r->key = *(u32 *)base;
		r->page_first = total;
		r->page_count = pages;
		r->skip_first = i ? 0 : 1;
		r->arm_encrypt = i ? 1 : 0;
		total += pages;
		armed |= 1u << i;
	}
	if (!g->region_count)
		return 0;
	u32 mask = slot_get(slots, STUB_GUARD_MASK_SLOT);
	if (mask && (mask & ~armed))
		return 0;   /* an expected region could not be covered */
	u8 *pp = (u8 *)((size_t)&g_guard & ~(size_t)0xFFF);
	u8 *cp = (u8 *)((size_t)&arm_guard & ~(size_t)0xFFF);
	u32 raise = (pp == cp) ? PAGE_RWX : PAGE_RW;
	u32 old = 0;
	if (!vp(pp, 0x1000, raise, &old))
		return 0;
	g_guard = g;
	g_guard_required = 1;
	u32 tmp = 0;
	vp(pp, 0x1000, old, &tmp);
	g->veh_item = add(1, (tVeh)guard_veh);
	if (!g->veh_item)
		return 0;
	g->handler_hash = guard_hash((const u8 *)guard_veh, GUARD_HANDLER_BYTES);
	for (u32 off = 0; off + sizeof(void *) <= 0x28; off += sizeof(void *)) {
		if (*(void **)((u8 *)g->veh_item + off) == (void *)guard_veh) {
			g->handler_off = off + 1;
			break;
		}
	}
	if (!guard_verify(g))
		return 0;
	/* Payload regions are encrypted here, first word included; the decoy
	 * was already encrypted by the packer and keeps its stored key word.
	 * The pages may be RX (OEP) or RO, so raise them to RW first. */
	u32 enc_old[GUARD_MAX_REGIONS];
	for (u32 i = 0; i < g->region_count; i++) {
		GUARD_REGION *r = &g->region[i];
		enc_old[i] = 0;
		if (!r->arm_encrypt)
			continue;
		if (!vp(r->base, r->size, PAGE_RW, &enc_old[i])) {
			for (u32 k = 0; k < i; k++) {
				GUARD_REGION *q = &g->region[k];
				if (!q->arm_encrypt)
					continue;
				for (u32 p = 0; p < q->page_count; p++)
					guard_xor_page(q, q->base + ((size_t)p << 12));
				u32 back = 0;
				vp(q->base, q->size, enc_old[k], &back);
			}
			return 0;
		}
		for (u32 p = 0; p < r->page_count; p++)
			guard_xor_page(r, r->base + ((size_t)p << 12));
	}
	u32 saved[GUARD_MAX_REGIONS];
	for (u32 i = 0; i < g->region_count; i++) {
		GUARD_REGION *r = &g->region[i];
		saved[i] = 0;
		if (!vp(r->base, r->size, GUARD_PROT, &saved[i])) {
			for (u32 k = 0; k < i; k++) {
				GUARD_REGION *q = &g->region[k];
				u32 back = 0;
				vp(q->base, q->size, saved[k], &back);
			}
			for (u32 k = 0; k <= i; k++) {
				GUARD_REGION *q = &g->region[k];
				if (!q->arm_encrypt)
					continue;
				for (u32 p = 0; p < q->page_count; p++)
					guard_xor_page(q, q->base + ((size_t)p << 12));
				u32 back = 0;
				vp(q->base, q->size, enc_old[k], &back);
			}
			return 0;
		}
	}
	return 1;
}

 
 
 

 
 
 
 
 
extern "C" void *memset(void *dst, int value, size_t n)
{
	volatile u8 *p = (volatile u8 *)dst;
	for (size_t i = 0; i < n; i++)
		p[i] = (u8)value;
	return dst;
}

extern "C" void *memcpy(void *dst, const void *src, size_t n)
{
	volatile u8 *d = (volatile u8 *)dst;
	const u8 *s = (const u8 *)src;
	for (size_t i = 0; i < n; i++)
		d[i] = s[i];
	return dst;
}


#if IS64

static u64 get_image_base()
{
	// PEB->ImageBaseAddress: the loader knows the real base, so this neither
	// faults on unmapped gaps nor misses images larger than 256MB.
	u8 *peb = (u8 *)__readgsqword(0x60);
	return *(u64 *)(peb + 0x10);
}

#else

__declspec(noinline) static u8 *get_image_base()
{
	u8 *peb = (u8 *)__readfsdword(0x30);
	return *(u8 **)(peb + 0x08);
}

 
 
 
__declspec(noinline) static u8 *self_anchor()
{
	return (u8 *)_ReturnAddress();
}

 
 
 
 
 
static u8 *find_slots_in_section(u8 *image, u32 nt, u16 section_count,
                                u32 size_of_image, u8 *anchor,
                                tVirtualProtect vp)
{
	u16 optional_size = *(u16 *)(image + nt + 20);
	u8 *section = image + nt + 24 + optional_size;
	u32 anchor_rva = (u32)(anchor - image);
	for (u16 i = 0; i < section_count; i++, section += 40) {
		u32 vsize = *(u32 *)(section + 8);
		u32 vaddr = *(u32 *)(section + 12);
		if (!vsize || anchor_rva < vaddr || anchor_rva >= vaddr + vsize)
			continue;
		u32 end = vsize;
		if (vaddr + end > size_of_image)
			end = size_of_image - vaddr;
		u8 *base = image + vaddr;
		/* The absolute-fixup pass must run before anything below reads a
		 * relocated address (slots_decode/slot_key do). */
		if (vp)
			patch_abs_relocs(base, end, vp);
		u8 *tampered = 0;
		for (u32 off = STUB_MAGIC_SLOT; off + 16 <= end; off++) {
			if (off - STUB_MAGIC_SLOT + SLOT_BLOCK_END > end)
				continue;
			u32 w = *(u32 *)(base + off);
			if ((w ^ FP_STUB_MAGIC_KEY) != FP_STUB_MAGIC)
				continue;
			u8 *cand = base + off - STUB_MAGIC_SLOT;
			SLOT_SET dec;
			bool mac_ok = slots_decode(cand, &dec);
			u32 state;
			u32 e = slot_entry_rva(cand, image, &dec, size_of_image,
			                       &state);
			u32 t = slot_get(&dec, STUB_TABLE_SLOT);
			u32 r = slot_get(&dec, STUB_RES_SLOT);
			if (state == SLOT_ENTRY_BAD)
				continue;
			if (state == SLOT_ENTRY_LEGACY && (!e || e >= size_of_image))
				continue;
			if ((t && t >= size_of_image) || (r && r >= size_of_image))
				continue;
			if (mac_ok)
				return base + off;
			/* A plausible block with a bad MAC: surface it so the caller
			 * can terminate instead of falling back to the OEP. */
			tampered = base + off;
		}
		if (tampered)
			return tampered;
	}
	return 0;
}

#endif

static u32 rol32(u32 value, int shift)
{
	shift &= 31;
	return shift ? ((value << shift) | (value >> (32 - shift))) : value;
}

static bool name_has_marker(const u8 *name, u32 marker)
{
	return name[0] == (u8)(marker & 0xFF) &&
	       name[1] == (u8)((marker >> 8) & 0xFF) &&
	       name[2] == (u8)((marker >> 16) & 0xFF);
}

  
static void decoy_key(u32 key, u32 rva, u32 size, u8 out[32])
{
	static const u8 label[] = "UMBRA-DECOY-v2";
	u8 msg[12];
	put_u32le(msg, key);
	put_u32le(msg + 4, rva);
	put_u32le(msg + 8, size);
	ucrypto::Sha256 ctx;
	ctx.init();
	ctx.update(label, sizeof(label) - 1);
	ctx.update(msg, 12);
	ctx.final(out);
}

  
static void decrypt_section(u8 *data, unsigned size, u32 rva)
{
	if (size < 4)
		return;
	u32 key = *(u32 *)data ^ mix32(rva, size);
	u8 k[32];
	decoy_key(key, rva, size, k);
	ucrypto::chacha20_xor(data + 4, size - 4, k, ZERO_NONCE, 0);
	for (u32 i = 0; i < 32; i++)
		k[i] = 0;
}

 
 
 
 
#define MAX_DECOY_PAYLOAD 0x1000

static bool decrypt_section_lzma(u8 *data, u32 size, u32 rva)
{
	if (size < 4 + 28)
		return false;
	u32 key = *(u32 *)data ^ mix32(rva, size);
	const u8 *src = data + 4;
	u32 src_size = size - 4;
	if (src[0] != 'N' || src[1] != 'X' || src[2] != 'L' || src[3] != 'Z')
		return false;
	u32 version = *(u16 *)(src + 4);
	u32 record = version == 2 ? 24 : 16;  
	u32 tag = version == 2 ? 4 : 0;       
	u32 count = *(u32 *)(src + 8);
	u32 dst_size = *(u32 *)(src + 12);
	u32 compressed = *(u32 *)(src + 16);
	if (count > 0x100 || dst_size > MAX_DECOY_PAYLOAD)
		return false;
	u32 blob = 28 + record * count + tag + compressed;
	if (blob > src_size)
		return false;
	u8 tmp[MAX_DECOY_PAYLOAD];
	if (!lzma_decode_table(src, blob, tmp, dst_size))
		return false;
	u8 k[32];
	decoy_key(key, rva, size, k);
	ucrypto::ChaCha20 stream;
	stream.init(k, ZERO_NONCE, 0);
	for (u32 i = 0; i < dst_size; i++)
		data[4 + i] = tmp[i] ^ stream.next_byte();
	for (u32 i = 0; i < 32; i++)
		k[i] = 0;
	return true;
}

static __declspec(noinline) void exit_with(void *kernel32, tLoadLibraryA load,
                                           u32 code)
{
	tExitFn exit_process = kernel32 ? exit_process_fn(kernel32, load) : 0;
	if (exit_process)
		exit_process(code);
	__fastfail(5);  
}

static __declspec(noinline) void fail_closed(void *kernel32, tLoadLibraryA load)
{
	exit_with(kernel32, load, 0xC0000001u);
}

 
 
 
extern "C" __declspec(noreturn) void stub_entry();
#if IS64
static u32 g_first_stage_done;
#endif

static bool first_stage(u8 *image, u32 nt, u16 section_count,
                        u32 size_of_image, SLOT_SET *slots, u32 marker,
                        const MASTER_KEY *master, tVirtualProtect vp,
                        tLoadLibraryA load)
{
	u32 table_rva = slots ? slot_get(slots, STUB_TABLE_SLOT) : 0;
	u32 res_rva = slots ? slot_get(slots, STUB_RES_SLOT) : 0;
	u32 guard_rva = slots ? slot_get(slots, STUB_GUARD_SLOT) : 0;
	u32 guard_size = slots ? slot_get(slots, STUB_GUARD_SIZE_SLOT) : 0;
	u16 optional_size = *(u16 *)(image + nt + 20);
	u8 *section = image + nt + 24 + optional_size;
	for (u16 i = 0; i < section_count; i++, section += 40) {
		u32 vsize = *(u32 *)(section + 8);
		u32 vaddr = *(u32 *)(section + 12);
		if (vsize && name_has_marker(section, marker)) {
			 
			 
			if (guard_rva && vaddr >= guard_rva &&
			    vaddr - guard_rva < guard_size)
				continue;
			 
			if ((table_rva && vaddr == table_rva) ||
			    (res_rva && vaddr == res_rva))
				continue;
			 
			if (!vp)
				continue;
			u32 old = 0;
			 
			 
			if (vp(image + vaddr, vsize, 0x04, &old)) {  
				 
				 
				if (!decrypt_section_lzma(image + vaddr, vsize, vaddr))
					decrypt_section(image + vaddr, vsize, vaddr);
				u32 tmp = 0;
				vp(image + vaddr, vsize, old, &tmp);
			}
		}
	}
	if (!resolve_imports(image, table_rva, size_of_image, vp, load, master))
		return false;
	decrypt_resources(image, nt, res_rva, size_of_image, vp, master);
	return true;
}

 
 
 
 
static u8 *stub_image(u32 *nt, u16 *section_count, u32 *size_of_image)
{
#if IS64
	u8 *image = (u8 *)get_image_base();
#else
	u8 *image = get_image_base();
#endif
	*nt = *(u32 *)(image + 0x3c);
	*section_count = *(u16 *)(image + *nt + 6);
	*size_of_image = *(u32 *)(image + *nt + 24 + 56);
	return image;
}

static u8 *locate_stub(u8 *image, u32 nt, u16 section_count,
                       u32 size_of_image, tVirtualProtect vp)
{
#if IS64
	return (u8 *)stub_entry;
#else
	u8 *magic = find_slots_in_section(image, nt, section_count, size_of_image,
	                                 self_anchor(), vp);
	return magic ? magic - STUB_MAGIC_SLOT : 0;
#endif
}

static u32 stub_config(const u8 *stub, SLOT_SET *slots, MASTER_KEY *master,
                       bool *ok)
{
	if (!slots_decode(stub, slots)) {
		for (u32 i = 0; i < 32; i++)
			master->k[i] = 0;
		*ok = false;
		return 0;
	}
	u8 key[32];
	slot_key(stub, key);
	derive_master(key, master);
	for (u32 i = 0; i < 32; i++)
		key[i] = 0;
	*ok = true;
	return slot_get(slots, STUB_MARKER_SLOT);
}

static u32 *first_stage_flag(u8 *image, u32 nt, u16 section_count, u8 *stub)
{
#if IS64
	return &g_first_stage_done;
#else
	u32 stub_size = 0;
	u8 *stub_base = stub ? find_self_section(image, nt, section_count, stub,
	                                        &stub_size) : 0;
	return stub_base ? (u32 *)(stub_base + 8) : 0;
#endif
}

extern "C" void __stdcall stub_tls_entry(void *h, u32 reason, void *reserved)
{
	u32 nt;
	u16 section_count;
	u32 size_of_image;
	u8 *image = stub_image(&nt, &section_count, &size_of_image);
	void *kernel32 = kernel32_module();
	tLoadLibraryA load = load_library_a(kernel32);
	tVirtualProtect vp = virtual_protect_fn(kernel32, load);
	u8 *stub = locate_stub(image, nt, section_count, size_of_image, vp);
	SLOT_SET dec;
	MASTER_KEY master;
	bool ok = false;
	u32 marker = stub ? stub_config(stub, &dec, &master, &ok) : 0;
	if (!stub || !ok) {
		if (reason == 1)
			fail_closed(kernel32, load);
		return;
	}
	SLOT_SET *slots = &dec;

	u32 idx_rva = slot_get(slots, STUB_TLS_INDEX_SLOT);
	if (idx_rva >= size_of_image || size_of_image - idx_rva < 4)
		idx_rva = 0;
	u32 saved_index = idx_rva ? *(u32 *)(image + idx_rva) : 0;

	u32 *first_done = first_stage_flag(image, nt, section_count, stub);
	if (reason == 1   && first_done && !*first_done) {
		 
		 
		u8 *flag_page = (u8 *)((size_t)first_done & ~(size_t)0xFFF);
		u32 old = 0;
		if (vp && vp(flag_page, 0x1000, 0x04, &old)) {  
			if (!first_stage(image, nt, section_count, size_of_image, slots,
			                 marker, &master, vp, load))
				fail_closed(kernel32, load);
			*first_done = 1;
			u32 tmp = 0;
			vp(flag_page, 0x1000, old, &tmp);
		}
	}

	if (idx_rva)
		*(u32 *)(image + idx_rva) = saved_index;

	u32 orig = slot_get(slots, STUB_TLS_ORIG_SLOT);
	if (orig) {
		void (__stdcall *cb)(void *, u32, void *) =
		    (void (__stdcall *)(void *, u32, void *))(image + orig);
		cb(h, reason, reserved);
		if (idx_rva)
			*(u32 *)(image + idx_rva) = saved_index;
	}
}

static __declspec(noinline) void transfer_to_oep(u8 *image, u32 nt,
                                                u16 section_count,
                                                u32 size_of_image,
                                                SLOT_SET *slots, u8 *stub,
                                                void *kernel32,
                                                tLoadLibraryA load,
                                                tVirtualProtect vp)
{
	u32 entry_rva = 0;
	if (slots) {
		u32 entry_state;
		entry_rva = slot_entry_rva(stub, image, slots, size_of_image,
		                           &entry_state);
		if (entry_state == SLOT_ENTRY_BAD)
			fail_closed(kernel32, load);
		if (entry_state == SLOT_ENTRY_LEGACY)
			entry_rva = *(u32 *)(image + nt + 24 + 16);
	}
	if (entry_rva == 0 || entry_rva >= size_of_image)
		fail_closed(kernel32, load);
	u32 stub_size = 0;
	u8 *stub_base = stub ? find_self_section(image, nt, section_count, stub,
	                                        &stub_size) : 0;
	u32 guard_cfg = slots ? slot_get(slots, STUB_CONFIG_SLOT) : 0;
	int guard_required = (guard_cfg & STUB_CONFIG_GUARD) != 0;
	if (guard_required) {
		u32 mask = slots ? slot_get(slots, STUB_GUARD_MASK_SLOT) : 0;
		if (!mask)
			mask = 1;
		u32 gr[GUARD_MAX_REGIONS];
		u32 gs[GUARD_MAX_REGIONS];
		gr[0] = slots ? slot_get(slots, STUB_GUARD_SLOT) : 0;
		gs[0] = slots ? slot_get(slots, STUB_GUARD_SIZE_SLOT) : 0;
		gr[1] = slots ? slot_get(slots, STUB_GUARD2_SLOT) : 0;
		gs[1] = slots ? slot_get(slots, STUB_GUARD2_SIZE_SLOT) : 0;
		gr[2] = slots ? slot_get(slots, STUB_GUARD3_SLOT) : 0;
		gs[2] = slots ? slot_get(slots, STUB_GUARD3_SIZE_SLOT) : 0;
		for (u32 i = 0; i < GUARD_MAX_REGIONS; i++)
			if ((mask & (1u << i)) && (!gr[i] || !gs[i]))
				exit_with(kernel32, load, 0xE0000004u);
	}
	if (!arm_guard(image, size_of_image, slots, kernel32, load, vp,
	               stub_base, stub_size) && guard_required)
		exit_with(kernel32, load, 0xE0000003u);
	if (slots)
		zero_bytes(slots, sizeof(*slots));
	void (*target)() = (void (*)())(image + entry_rva);
	target();
}

extern "C" __declspec(noreturn) void stub_entry()
{
	u32 nt;
	u16 section_count;
	u32 size_of_image;
	u8 *image = stub_image(&nt, &section_count, &size_of_image);
	void *kernel32 = kernel32_module();
	tLoadLibraryA load = load_library_a(kernel32);
	tVirtualProtect virtual_protect = virtual_protect_fn(kernel32, load);
	u8 *stub = locate_stub(image, nt, section_count, size_of_image,
	                       virtual_protect);
	SLOT_SET dec;
	MASTER_KEY master;
	bool ok = false;
	SLOT_SET *slots = 0;
	u32 marker = 0;
	if (stub) {
		marker = stub_config(stub, &dec, &master, &ok);
		if (!ok)
			fail_closed(kernel32, load);
		slots = &dec;
	} else {
		fail_closed(kernel32, load);
	}


	u32 *first_done = first_stage_flag(image, nt, section_count, stub);
	if (!first_done || !*first_done) {
		if (!first_stage(image, nt, section_count, size_of_image, slots,
		                 marker, &master, virtual_protect, load))
			fail_closed(kernel32, load);
	}

	 
	 
	 
	 
	 
	if (slots) {
		if (extended_layer(image, nt, section_count, size_of_image, stub,
		                   slots, &master, kernel32, load,
		                   virtual_protect))
			exit_with(kernel32, load, 0xC0000002u);
		 
		 
		 
		u32 cfg = slot_get(slots, STUB_CONFIG_SLOT);
		u32 region = slot_get(slots, STUB_REGION_SLOT);
#ifdef REGION_TEST_EXIT_WITH_RECORD
		 
		if (region & REGION_REC_VALID)
			exit_with(kernel32, load, region);
#endif
		if ((cfg & STUB_CONFIG_REGION_REFUSE) &&
		    (region & REGION_REC_VALID) && !(region & REGION_REC_KOREA))
			exit_with(kernel32, load, 0xC0000003u);
	}

	transfer_to_oep(image, nt, section_count, size_of_image, slots, stub,
	                kernel32, load, virtual_protect);
	for (;;) {
	}
}

 
 
 

