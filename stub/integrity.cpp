#include "integrity.h"
#include "umbra_crypto.h"
#include <intrin.h>

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

typedef char nxic_header_must_be_44[(sizeof(NXIC_HEADER) == NXIC_HEADER_SIZE) ? 1 : -1];
typedef char nxic_record_must_be_40[(sizeof(NXIC_RECORD) == NXIC_RECORD_SIZE) ? 1 : -1];

u32 integrity_tag(const u8 *data, u32 size, const u8 key[32], u8 out[32])
{
	ucrypto::hmac_sha256(key, 32, data, size, out);
	return 0;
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

static void table_magic(const u8 key[32], const char *tag, u32 tag_len,
                        u8 out[4])
{
	u8 mac[32];
	ucrypto::hmac_sha256(key, 32, (const u8 *)tag, tag_len, mac);
	for (u32 i = 0; i < 4; i++)
		out[i] = mac[i];
}

static int magic_eq(const char a[4], const u8 b[4])
{
	u32 diff = 0;
	for (u32 i = 0; i < 4; i++)
		diff |= (u32)((u8)a[i] ^ b[i]);
	return diff == 0;
}

static int table_valid(const u8 *table, u32 table_size)
{
	if (!table || table_size < NXIC_HEADER_SIZE)
		return 0;
	const NXIC_HEADER *h = (const NXIC_HEADER *)table;
	u8 magic[4];
	table_magic(h->key, "NXIC", 4, magic);
	if (!magic_eq(h->magic, magic))
		return 0;
	if (h->version != NXIC_VERSION || h->reserved != 0)
		return 0;
	if (h->count > (table_size - NXIC_HEADER_SIZE) / NXIC_RECORD_SIZE)
		return 0;
	return 1;
}

/* Current image base and SizeOfImage, or 0 when the PE header is not
 * readable (never trust it blindly from inside the stub). */
static u8 *current_image(u32 *size_out)
{
	u8 *image = (u8 *)self_image_base();
	if (image[0] != 'M' || image[1] != 'Z')
		return 0;
	u32 nt = *(u32 *)(image + 0x3c);
	if (nt >= 0x1000 || image[nt] != 'P' || image[nt + 1] != 'E' ||
	    image[nt + 2] != 0 || image[nt + 3] != 0)
		return 0;
	*size_out = *(u32 *)(image + nt + 24 + 56);
	return image;
}

extern "C" void integrity_arm(NXIC_CTX *ctx, const u8 *table, u32 table_size)
{
	if (!ctx)
		return;
	ctx->table = 0;
	ctx->table_size = 0;
	if (!table_valid(table, table_size))
		return;
	const NXIC_HEADER *h = (const NXIC_HEADER *)table;
	const NXIC_RECORD *rec =
	    (const NXIC_RECORD *)(table + NXIC_HEADER_SIZE);
	u32 size_of_image = 0;
	u8 *image = current_image(&size_of_image);
	if (!image)
		return;
	ctx->table = table;
	ctx->table_size = table_size;
}

extern "C" int integrity_check(NXIC_CTX *ctx)
{
	if (!ctx || !table_valid(ctx->table, ctx->table_size))
		return -1;

	u32 size_of_image = 0;
	u8 *image = current_image(&size_of_image);
	if (!image)
		return -1;

	const NXIC_HEADER *h = (const NXIC_HEADER *)ctx->table;
	const NXIC_RECORD *rec = (const NXIC_RECORD *)(ctx->table + NXIC_HEADER_SIZE);
	int mismatches = 0;
	for (u32 i = 0; i < h->count; i++) {
		u32 rva = rec[i].rva;
		u32 size = rec[i].size & NXIC_SIZE_MASK;
		 
		if (rva >= size_of_image || size > size_of_image - rva) {
			mismatches++;
			continue;
		}
		u8 tag[32];
		integrity_tag(image + rva, size, h->key, tag);
		if (!ucrypto::tag_equal(tag, rec[i].tag))
			mismatches++;
	}
	return mismatches;
}
