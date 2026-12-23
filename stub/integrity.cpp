#include "integrity.h"
#include "umbra_crypto.h"
#include <intrin.h>

#if defined(_M_X64) || defined(_M_AMD64)
#define IS64 1
#else
#define IS64 0
#endif

typedef char nxic_header_must_be_76[(sizeof(NXIC_HEADER) == NXIC_HEADER_SIZE) ? 1 : -1];
typedef char nxic_record_must_be_40[(sizeof(NXIC_RECORD) == NXIC_RECORD_SIZE) ? 1 : -1];

u32 integrity_tag(const u8 *data, u32 size, const u8 key[32], u8 out[32])
{
	ucrypto::hmac_sha256(key, 32, data, size, out);
	return 0;
}

static u64 self_image_base(void)
{
	// PEB->ImageBaseAddress: no page walk over unmapped gaps, and no wrong
	// base for images larger than the 256MB search window.
#if IS64
	u8 *peb = (u8 *)__readgsqword(0x60);
	return *(u64 *)(peb + 0x10);
#else
	u8 *peb = (u8 *)__readfsdword(0x30);
	return (u64)*(u32 *)(peb + 0x08);
#endif
}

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

/* Header self-hash: HMAC(key, "NXIC-HDR" || magic || version || reserved ||
 * count).  Editing the version, count or key without re-deriving this tag is
 * detected, and a zeroed header never matches. */
static void header_tag(const NXIC_HEADER *h, u8 out[32])
{
	static const char label[8] = { 'N', 'X', 'I', 'C', '-', 'H', 'D', 'R' };
	u8 msg[8 + 4 + 2 + 2 + 4];
	for (u32 i = 0; i < 8; i++)
		msg[i] = (u8)label[i];
	for (u32 i = 0; i < 4; i++)
		msg[8 + i] = (u8)h->magic[i];
	msg[12] = (u8)h->version;
	msg[13] = (u8)(h->version >> 8);
	msg[14] = (u8)h->reserved;
	msg[15] = (u8)(h->reserved >> 8);
	msg[16] = (u8)h->count;
	msg[17] = (u8)(h->count >> 8);
	msg[18] = (u8)(h->count >> 16);
	msg[19] = (u8)(h->count >> 24);
	ucrypto::hmac_sha256(h->key, 32, msg, sizeof(msg), out);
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
	u8 tag[32];
	header_tag(h, tag);
	if (!ucrypto::tag_equal(tag, h->tag))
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

extern "C" int integrity_arm(NXIC_CTX *ctx, const u8 *table, u32 table_size)
{
	if (!ctx)
		return 0;
	ctx->table = 0;
	ctx->table_size = 0;
	if (!table_valid(table, table_size))
		return 0;
	u32 size_of_image = 0;
	u8 *image = current_image(&size_of_image);
	if (!image)
		return 0;
	ctx->table = table;
	ctx->table_size = table_size;
	return 1;
}

extern "C" int integrity_check(NXIC_CTX *ctx)
{
	if (!ctx)
		return -1;
	/* No table in a build that does not carry NXIC is not a signal; a
	 * missing or invalid table in a build that does is. */
	if (!table_valid(ctx->table, ctx->table_size))
		return ctx->required ? -1 : 0;

	u32 size_of_image = 0;
	u8 *image = current_image(&size_of_image);
	if (!image)
		return -1;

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
		u8 tag[32];
		integrity_tag(image + rva, size, h->key, tag);
		if (!ucrypto::tag_equal(tag, rec[i].tag))
			mismatches++;
	}
	return mismatches;
}
