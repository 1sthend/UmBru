 
 
 
 
 
 
 
 
 
 
 
 
 
 

#include "integrity.h"
#include <intrin.h>

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

 
typedef char nxic_header_must_be_16[(sizeof(NXIC_HEADER) == NXIC_HEADER_SIZE) ? 1 : -1];
typedef char nxic_record_must_be_12[(sizeof(NXIC_RECORD) == NXIC_RECORD_SIZE) ? 1 : -1];

 
#define NX_P32_1 0x9E3779B1u
#define NX_P32_2 0x85EBCA77u
#define NX_P32_3 0xC2B2AE3Du
#define NX_P32_4 0x27D4EB2Fu
#define NX_P32_5 0x165667B1u

static __forceinline u32 rotl32(u32 value, int shift)
{
	return (value << shift) | (value >> (32 - shift));
}

 
static __forceinline u32 load32le(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

 
 
 

u32 integrity_crc32(const u8 *data, u32 size, u32 seed)
{
	u32 c = seed ^ 0xFFFFFFFFu;
	for (u32 i = 0; i < size; i++) {
		c ^= data[i];
		for (int bit = 0; bit < 8; bit++)
			c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
	}
	return c ^ 0xFFFFFFFFu;
}

 
 
 

static __forceinline u32 xxh_round(u32 acc, u32 input)
{
	acc += input * NX_P32_2;
	acc = rotl32(acc, 13);
	return acc * NX_P32_1;
}

u32 integrity_xxh32(const u8 *data, u32 size, u32 seed)
{
	const u8 *p = data;
	const u8 *end = data + size;
	u32 h;

	if (size >= 16) {
		const u8 *limit = end - 16;
		u32 v1 = seed + NX_P32_1;
		v1 += NX_P32_2;
		u32 v2 = seed + NX_P32_2;
		u32 v3 = seed;
		u32 v4 = seed - NX_P32_1;
		do {
			v1 = xxh_round(v1, load32le(p));
			p += 4;
			v2 = xxh_round(v2, load32le(p));
			p += 4;
			v3 = xxh_round(v3, load32le(p));
			p += 4;
			v4 = xxh_round(v4, load32le(p));
			p += 4;
		} while (p <= limit);
		h = rotl32(v1, 1) + rotl32(v2, 7) + rotl32(v3, 12) + rotl32(v4, 18);
	} else {
		h = seed + NX_P32_5;
	}

	h += size;
	while (p + 4 <= end) {
		h += load32le(p) * NX_P32_3;
		h = rotl32(h, 17) * NX_P32_4;
		p += 4;
	}
	while (p < end) {
		h += (u32)(*p) * NX_P32_5;
		h = rotl32(h, 11) * NX_P32_1;
		p++;
	}

	h ^= h >> 15;
	h *= NX_P32_2;
	h ^= h >> 13;
	h *= NX_P32_3;
	h ^= h >> 16;
	return h;
}

u32 integrity_hash_region(const u8 *data, u32 size, u32 seed)
{
	return integrity_xxh32(data, size, seed);
}

 
 
 

#if IS64

static u64 self_image_base(void)
{
	 
	 
	 
	u8 *here = (u8 *)((u64)&self_image_base & ~0xFFFULL);
	for (u32 i = 0; i < 0x10000; i++, here -= 0x1000) {
		if (here[0] != 'M' || here[1] != 'Z')
			continue;
		u32 nt = *(u32 *)(here + 0x3c);
		if (nt >= 0x1000 || here[nt] != 'P' || here[nt + 1] != 'E' ||
		    here[nt + 2] != 0 || here[nt + 3] != 0)
			continue;
		u32 soi = *(u32 *)(here + nt + 24 + 56);
		if ((u64)here + soi > (u64)&self_image_base)
			return (u64)here;
	}
	return (u64)&self_image_base & ~0xFFFFULL;
}

#else

 
 
__declspec(noinline) static u64 self_image_base(void)
{
	u8 *seed = (u8 *)_ReturnAddress();
	u8 *here = (u8 *)((u32)seed & ~0xFFFu);
	for (u32 i = 0; i < 0x10000; i++, here -= 0x1000) {
		if (here[0] != 'M' || here[1] != 'Z')
			continue;
		u32 nt = *(u32 *)(here + 0x3c);
		if (nt >= 0x1000 || here[nt] != 'P' || here[nt + 1] != 'E' ||
		    here[nt + 2] != 0 || here[nt + 3] != 0)
			continue;
		u32 soi = *(u32 *)(here + nt + 24 + 56);
		if ((u32)here + soi > (u32)seed)
			return (u64)here;
	}
	return (u64)((u32)seed & ~0xFFFFu);
}

#endif

 
 
 

 
 

  
#define NXIC_TAG 0x4E584943u

static __forceinline u32 nxic_mix32(u32 seed, u32 rva)
{
	u32 x = seed ^ (rva * 0x9E3779B1u);
	x ^= x >> 16;
	x *= 0x85EBCA6Bu;
	x ^= x >> 13;
	x *= 0xC2B2AE35u;
	x ^= x >> 16;
	return x;
}

static int table_valid(const u8 *table, u32 table_size)
{
	if (!table || table_size < NXIC_HEADER_SIZE)
		return 0;
	const NXIC_HEADER *h = (const NXIC_HEADER *)table;
	if (load32le((const u8 *)h->magic) != nxic_mix32(h->seed, NXIC_TAG))
		return 0;
	if (h->version != NXIC_VERSION || h->reserved != 0)
		return 0;
	if (h->count > (table_size - NXIC_HEADER_SIZE) / NXIC_RECORD_SIZE)
		return 0;
	return 1;
}

extern "C" void integrity_arm(NXIC_CTX *ctx, const u8 *table, u32 table_size)
{
	if (!ctx)
		return;
	ctx->table = 0;
	ctx->table_size = 0;
	if (!table_valid(table, table_size))
		return;
	ctx->table = table;
	ctx->table_size = table_size;
}

extern "C" int integrity_check(NXIC_CTX *ctx)
{
	if (!ctx || !table_valid(ctx->table, ctx->table_size))
		return -1;

	u8 *image = (u8 *)self_image_base();
	if (image[0] != 'M' || image[1] != 'Z')
		return -1;
	u32 nt = *(u32 *)(image + 0x3c);
	if (nt >= 0x1000 || image[nt] != 'P' || image[nt + 1] != 'E' ||
	    image[nt + 2] != 0 || image[nt + 3] != 0)
		return -1;
	u32 size_of_image = *(u32 *)(image + nt + 24 + 56);

	const NXIC_HEADER *h = (const NXIC_HEADER *)ctx->table;
	const NXIC_RECORD *rec = (const NXIC_RECORD *)(ctx->table + NXIC_HEADER_SIZE);
	int mismatches = 0;
	for (u32 i = 0; i < h->count; i++) {
		u32 rva = rec[i].rva;
		u32 size = rec[i].size;
		 
		if (rva >= size_of_image || size > size_of_image - rva) {
			mismatches++;
			continue;
		}
		u32 got = integrity_hash_region(image + rva, size, h->seed);
		if (got != rec[i].expected_hash)
			mismatches++;
	}
	return mismatches;
}
