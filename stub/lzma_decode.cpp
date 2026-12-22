 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#include "third-party/lzma/LzmaDecode.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

#define NXLZ_HEADER_SIZE 28
#define NXLZ_RECORD_SIZE 24
#define NXLZ_RECORD_SIZE_LEGACY 16
#define NXLZ_TABLE_TAG_SIZE 4
#define NXLZ_VERSION 2
#define NXLZ_VERSION_LEGACY 1

 
 
 
#define LZMA_DEC_MAX_LC_LP 3

static u16 rd16(const u8 *p)
{
	return (u16)(p[0] | ((u16)p[1] << 8));
}

static u32 rd32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static bool props_supported(const u8 *props)
{
	u32 p0 = props[0];
	if (p0 >= 9 * 5 * 5)
		return false;
	u32 lc = p0 % 9;
	u32 lp = (p0 / 9) % 5;
	return lc + lp <= LZMA_DEC_MAX_LC_LP;
}

 
 
 

#ifdef NXLZ_USE_EXTERNAL_XXH32
 
static u32 nxlz_hash(const u8 *data, u32 size)
{
	return xxh32(data, size, 0);
}
#else
static u32 nxlz_rotl32(u32 value, int shift)
{
	return (value << shift) | (value >> (32 - shift));
}

static u32 nxlz_load32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u32 nxlz_round(u32 acc, u32 input)
{
	acc += input * 0x85EBCA77u;
	acc = nxlz_rotl32(acc, 13);
	return acc * 0x9E3779B1u;
}

static u32 nxlz_hash(const u8 *data, u32 size)
{
	const u8 *p = data;
	const u8 *end = data + size;
	u32 h;

	if (size >= 16) {
		const u8 *limit = end - 16;
		u32 v1 = 0x9E3779B1u + 0x85EBCA77u;
		u32 v2 = 0x85EBCA77u;
		u32 v3 = 0;
		u32 v4 = 0u - 0x9E3779B1u;
		do {
			v1 = nxlz_round(v1, nxlz_load32(p));
			p += 4;
			v2 = nxlz_round(v2, nxlz_load32(p));
			p += 4;
			v3 = nxlz_round(v3, nxlz_load32(p));
			p += 4;
			v4 = nxlz_round(v4, nxlz_load32(p));
			p += 4;
		} while (p <= limit);
		h = nxlz_rotl32(v1, 1) + nxlz_rotl32(v2, 7) +
		    nxlz_rotl32(v3, 12) + nxlz_rotl32(v4, 18);
	} else {
		h = 0x165667B1u;
	}

	h += size;
	while (p + 4 <= end) {
		h += nxlz_load32(p) * 0xC2B2AE3Du;
		h = nxlz_rotl32(h, 17) * 0x27D4EB2Fu;
		p += 4;
	}
	while (p < end) {
		h += (u32)(*p) * 0x165667B1u;
		h = nxlz_rotl32(h, 11) * 0x9E3779B1u;
		p++;
	}

	h ^= h >> 15;
	h *= 0x85EBCA77u;
	h ^= h >> 13;
	h *= 0xC2B2AE3Du;
	h ^= h >> 16;
	return h;
}
#endif

 
 
bool lzma_decode_props(const u8 *props, const u8 *src, u32 src_size,
	u8 *dst, u32 dst_size)
{
	if (!props || !src || !dst || !props_supported(props))
		return false;

	CLzmaDecoderState state;
	if (LzmaDecodeProperties(&state.Properties, props, LZMA_PROPERTIES_SIZE)
		!= LZMA_RESULT_OK)
		return false;

	CProb probs[LZMA_BASE_SIZE + (LZMA_LIT_SIZE << LZMA_DEC_MAX_LC_LP)];
	state.Probs = probs;

	SizeT in_processed = 0;
	SizeT out_processed = 0;
	int result = LzmaDecode(&state, src, src_size, &in_processed,
		dst, dst_size, &out_processed);
	return result == LZMA_RESULT_OK && out_processed == dst_size;
}

 
 
bool lzma_decode(const u8 *src, u32 src_size, u8 *dst, u32 dst_size)
{
	u8 props[LZMA_PROPERTIES_SIZE];
	props[0] = (u8)((2 * 5 + 0) * 9 + 3);
	props[1] = 0x00;
	props[2] = 0x00;
	props[3] = 0x01;
	props[4] = 0x00;
	return lzma_decode_props(props, src, src_size, dst, dst_size);
}

 
 
 
 
bool lzma_decode_table(const u8 *src, u32 src_size, u8 *dst, u32 dst_size)
{
	if (!src || !dst || src_size < 8)
		return false;
	if (src[0] != 'N' || src[1] != 'X' || src[2] != 'L' || src[3] != 'Z')
		return false;

	u32 version = rd16(src + 4);
	u32 record_size;
	u32 table_tag;
	if (version == NXLZ_VERSION) {
		record_size = NXLZ_RECORD_SIZE;
		table_tag = NXLZ_TABLE_TAG_SIZE;
	} else if (version == NXLZ_VERSION_LEGACY) {
		record_size = NXLZ_RECORD_SIZE_LEGACY;
		table_tag = 0;
	} else {
		return false;
	}
	if (src_size < NXLZ_HEADER_SIZE + table_tag)
		return false;

	u32 count = rd32(src + 8);
	u32 total = rd32(src + 12);
	u32 compressed = rd32(src + 16);
	const u8 *props = src + 20;

	if (total != dst_size || !props_supported(props))
		return false;
	if (count > (src_size - NXLZ_HEADER_SIZE - table_tag) / record_size)
		return false;
	u32 table_end = NXLZ_HEADER_SIZE + count * record_size + table_tag;
	if (compressed != src_size - table_end)
		return false;

	const u8 *table = src + NXLZ_HEADER_SIZE;
	const u8 *data = src + table_end;

	if (version == NXLZ_VERSION) {
		u32 expected = rd32(src + table_end - NXLZ_TABLE_TAG_SIZE);
		if (nxlz_hash(src, table_end - NXLZ_TABLE_TAG_SIZE) != expected)
			return false;
	}

	u32 dst_covered = 0;
	u32 src_covered = 0;
	for (u32 i = 0; i < count; i++) {
		const u8 *rec = table + i * record_size;
		u32 dst_off = rd32(rec);
		u32 dst_len = rd32(rec + 4);
		u32 src_off = rd32(rec + 8);
		u32 src_len = rd32(rec + 12);
		if (dst_off > dst_size || dst_len > dst_size - dst_off)
			return false;
		if (src_off > compressed || src_len > compressed - src_off)
			return false;

		if (version == NXLZ_VERSION) {
			u32 src_hash = rd32(rec + 16);
			u32 dst_hash = rd32(rec + 20);
			 
			 
			if (dst_off != dst_covered || src_off != src_covered)
				return false;
			if (nxlz_hash(data + src_off, src_len) != src_hash)
				return false;
			if (!lzma_decode_props(props, data + src_off, src_len,
				dst + dst_off, dst_len))
				return false;
			if (nxlz_hash(dst + dst_off, dst_len) != dst_hash)
				return false;
			dst_covered += dst_len;
			src_covered += src_len;
		} else {
			if (dst_len > dst_size - dst_covered)
				return false;
			dst_covered += dst_len;
			if (!lzma_decode_props(props, data + src_off, src_len,
				dst + dst_off, dst_len))
				return false;
		}
	}

	if (version == NXLZ_VERSION)
		return dst_covered == dst_size && src_covered == compressed;
	return dst_covered == dst_size;
}
