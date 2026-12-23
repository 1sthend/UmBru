#ifndef UMBRA_CRYPTO_H
#define UMBRA_CRYPTO_H

// Freestanding ChaCha20 (RFC 8439), SHA-256 (FIPS 180-4) and
// HMAC-SHA256 (RFC 2104).  No CRT, no allocations: the stub and the
// dropper both include this header and must match tools/umbra_crypto.py.

namespace ucrypto {

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

static inline u32 rotl32(u32 v, int c)
{
	return (v << c) | (v >> (32 - c));
}

static inline u32 rotr32(u32 v, int c)
{
	return (v >> c) | (v << (32 - c));
}

static inline u32 load32le(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline u32 load32be(const u8 *p)
{
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static inline void store32be(u8 *p, u32 v)
{
	p[0] = (u8)(v >> 24);
	p[1] = (u8)(v >> 16);
	p[2] = (u8)(v >> 8);
	p[3] = (u8)v;
}

// ---------------------------------------------------------------- ChaCha20

static inline void chacha_quarter(u32 &a, u32 &b, u32 &c, u32 &d)
{
	a += b; d ^= a; d = rotl32(d, 16);
	c += d; b ^= c; b = rotl32(b, 12);
	a += b; d ^= a; d = rotl32(d, 8);
	c += d; b ^= c; b = rotl32(b, 7);
}

struct ChaCha20 {
	u32 st[16];
	u32 out[16];
	u32 pos;

	void init(const u8 key[32], const u8 nonce[12], u32 counter)
	{
		st[0] = 0x61707865u;
		st[1] = 0x3320646Eu;
		st[2] = 0x79622D32u;
		st[3] = 0x6B206574u;
		for (int i = 0; i < 8; i++)
			st[4 + i] = load32le(key + 4 * i);
		st[12] = counter;
		for (int i = 0; i < 3; i++)
			st[13 + i] = load32le(nonce + 4 * i);
		pos = 64;
	}

	void refill()
	{
		u32 x[16];
		for (int i = 0; i < 16; i++)
			x[i] = st[i];
		for (int round = 0; round < 10; round++) {
			chacha_quarter(x[0], x[4], x[8], x[12]);
			chacha_quarter(x[1], x[5], x[9], x[13]);
			chacha_quarter(x[2], x[6], x[10], x[14]);
			chacha_quarter(x[3], x[7], x[11], x[15]);
			chacha_quarter(x[0], x[5], x[10], x[15]);
			chacha_quarter(x[1], x[6], x[11], x[12]);
			chacha_quarter(x[2], x[7], x[8], x[13]);
			chacha_quarter(x[3], x[4], x[9], x[14]);
		}
		for (int i = 0; i < 16; i++)
			out[i] = x[i] + st[i];
		st[12]++;
		pos = 0;
	}

	u32 next32()
	{
		if (pos >= 64)
			refill();
		u32 value = out[pos >> 2];
		pos += 4;
		return value;
	}

	u8 next_byte()
	{
		if (pos >= 64)
			refill();
		u32 word = out[pos >> 2];
		u8 value = (u8)(word >> ((pos & 3) * 8));
		pos++;
		return value;
	}

	void xor_buf(u8 *data, u32 size)
	{
		for (u32 i = 0; i < size; i++)
			data[i] ^= next_byte();
	}
};

static inline void chacha20_xor(u8 *data, u32 size, const u8 key[32],
                                const u8 nonce[12], u32 counter = 0)
{
	ChaCha20 stream;
	stream.init(key, nonce, counter);
	stream.xor_buf(data, size);
}

// ----------------------------------------------------------------- SHA-256

static const u32 k256[64] = {
	0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u,
	0x3956C25Bu, 0x59F111F1u, 0x923F82A4u, 0xAB1C5ED5u,
	0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u,
	0x72BE5D74u, 0x80DEB1FEu, 0x9BDC06A7u, 0xC19BF174u,
	0xE49B69C1u, 0xEFBE4786u, 0x0FC19DC6u, 0x240CA1CCu,
	0x2DE92C6Fu, 0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu,
	0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u,
	0xC6E00BF3u, 0xD5A79147u, 0x06CA6351u, 0x14292967u,
	0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu, 0x53380D13u,
	0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u,
	0xA2BFE8A1u, 0xA81A664Bu, 0xC24B8B70u, 0xC76C51A3u,
	0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u,
	0x19A4C116u, 0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u,
	0x391C0CB3u, 0x4ED8AA4Au, 0x5B9CCA4Fu, 0x682E6FF3u,
	0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u,
	0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u, 0xC67178F2u,
};

static inline void sha256_compress(u32 h[8], const u8 block[64])
{
	u32 w[64];
	for (int i = 0; i < 16; i++)
		w[i] = load32be(block + 4 * i);
	for (int i = 16; i < 64; i++) {
		u32 s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		u32 s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	u32 a = h[0], b = h[1], c = h[2], d = h[3];
	u32 e = h[4], f = h[5], g = h[6], k = h[7];
	for (int i = 0; i < 64; i++) {
		u32 s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		u32 ch = (e & f) ^ (~e & g);
		u32 t1 = k + s1 + ch + k256[i] + w[i];
		u32 s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		u32 maj = (a & b) ^ (a & c) ^ (b & c);
		u32 t2 = s0 + maj;
		k = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	h[0] += a; h[1] += b; h[2] += c; h[3] += d;
	h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

struct Sha256 {
	u32 h[8];
	u8 buf[64];
	u32 used;
	u64 total;

	void init()
	{
		h[0] = 0x6A09E667u; h[1] = 0xBB67AE85u;
		h[2] = 0x3C6EF372u; h[3] = 0xA54FF53Au;
		h[4] = 0x510E527Fu; h[5] = 0x9B05688Cu;
		h[6] = 0x1F83D9ABu; h[7] = 0x5BE0CD19u;
		used = 0;
		total = 0;
	}

	void update(const u8 *data, u32 size)
	{
		total += size;
		for (u32 i = 0; i < size; i++) {
			buf[used++] = data[i];
			if (used == 64) {
				sha256_compress(h, buf);
				used = 0;
			}
		}
	}

	void final(u8 out[32])
	{
		u64 bits = total * 8;
		buf[used++] = 0x80;
		if (used > 56) {
			while (used < 64)
				buf[used++] = 0;
			sha256_compress(h, buf);
			used = 0;
		}
		while (used < 56)
			buf[used++] = 0;
		for (int i = 0; i < 8; i++)
			buf[56 + i] = (u8)(bits >> (56 - 8 * i));
		sha256_compress(h, buf);
		for (int i = 0; i < 8; i++)
			store32be(out + 4 * i, h[i]);
	}
};

static inline void sha256(const u8 *data, u32 size, u8 out[32])
{
	Sha256 ctx;
	ctx.init();
	ctx.update(data, size);
	ctx.final(out);
}

static inline void hmac_sha256(const u8 *key, u32 keylen, const u8 *msg,
                              u32 msglen, u8 out[32])
{
	u8 k0[64];
	u8 pad[64];
	u8 inner[32];
	for (u32 i = 0; i < 64; i++)
		k0[i] = 0;
	if (keylen > 64) {
		sha256(key, keylen, inner);
		for (u32 i = 0; i < 32; i++)
			k0[i] = inner[i];
	} else {
		for (u32 i = 0; i < keylen; i++)
			k0[i] = key[i];
	}
	for (u32 i = 0; i < 64; i++)
		pad[i] = k0[i] ^ 0x36;
	Sha256 ctx;
	ctx.init();
	ctx.update(pad, 64);
	ctx.update(msg, msglen);
	ctx.final(inner);
	for (u32 i = 0; i < 64; i++)
		pad[i] = k0[i] ^ 0x5C;
	ctx.init();
	ctx.update(pad, 64);
	ctx.update(inner, 32);
	ctx.final(out);
}

// Reversible 256-bit key wrap (XOR with a ChaCha20 stream under master).
// `label` is a domain separator of at most 12 bytes; wrapping and unwrapping
// are the same call.  Keep in sync with umbra_crypto.wrap_key().
static inline void key_wrap(u8 key[32], const u8 master[32], const char *label)
{
	u8 nonce[12];
	for (int i = 0; i < 12; i++)
		nonce[i] = 0;
	for (int i = 0; i < 12 && label[i]; i++)
		nonce[i] = (u8)label[i];
	ChaCha20 stream;
	stream.init(master, nonce, 0);
	for (int i = 0; i < 32; i++)
		key[i] ^= stream.next_byte();
}

// Constant-time comparison of two 32-byte tags.
static inline int tag_equal(const u8 a[32], const u8 b[32])
{
	u32 diff = 0;
	for (int i = 0; i < 32; i++)
		diff |= (u32)(a[i] ^ b[i]);
	return diff == 0;
}

}  // namespace ucrypto

#endif  // UMBRA_CRYPTO_H
