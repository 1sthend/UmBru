// Cross-language test vectors: prints 100 lines
//   <index> <length> <key-hex> <hmac-sha256-hex>
// generated from an xorshift32 buffer generator.  Compare with
//   python tools/integrity_tool.py crosscheck <this output>
#include <stdio.h>
#include "../stub/umbra_crypto.h"

static unsigned next(unsigned state)
{
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

int main()
{
    unsigned state = 0x12345678u;
    for (int i = 0; i < 100; i++) {
        state = next(state);
        unsigned length = state % 256;
        ucrypto::u8 buf[256];
        for (unsigned j = 0; j < length; j++) {
            state = next(state);
            buf[j] = (ucrypto::u8)(state >> 24);
        }
        ucrypto::u8 key[32];
        for (int w = 0; w < 8; w++) {
            state = next(state);
            key[4 * w + 0] = (ucrypto::u8)state;
            key[4 * w + 1] = (ucrypto::u8)(state >> 8);
            key[4 * w + 2] = (ucrypto::u8)(state >> 16);
            key[4 * w + 3] = (ucrypto::u8)(state >> 24);
        }
        ucrypto::u8 tag[32];
        ucrypto::hmac_sha256(key, 32, buf, length, tag);
        printf("%d %u ", i, length);
        for (int k = 0; k < 32; k++)
            printf("%02x", key[k]);
        printf(" ");
        for (int k = 0; k < 32; k++)
            printf("%02x", tag[k]);
        printf("\n");
    }
    return 0;
}
