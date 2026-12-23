/* Unit harness for anti_hook.cpp's signed-EDR trust classification.
 *
 * Includes the stub source directly (the helpers are static) and builds a
 * minimal in-memory PE header for the module walk.  Exit code = number of
 * failed cases.
 */
#include <stdio.h>

#include "anti_hook.cpp"

static int failures;

static void expect(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

static unsigned char image[0x400];

static void build_image(u32 cert_off, u32 cert_size)
{
    for (u32 i = 0; i < sizeof(image); i++)
        image[i] = 0;
    image[0] = 'M';
    image[1] = 'Z';
    *(u32 *)(image + 0x3C) = 0x80;
    image[0x80] = 'P';
    image[0x81] = 'E';
    *(u16 *)(image + 0x80 + 24) = 0x20B;
    u32 dir = 0x80 + 24 + 112 + 4 * 8; /* PE32+ security directory */
    *(u32 *)(image + dir) = cert_off;
    *(u32 *)(image + dir + 4) = cert_size;
}

static void make_module(AH_MODULE *mo, const wchar_t *name)
{
    u32 n = 0;
    while (name[n])
        n++;
    mo->base = image;
    mo->size = 0x1000;
    mo->full_len = 0;
    mo->full_buf = 0;
    mo->base_len = (u16)(n * 2);
    mo->base_buf = (wchar_t *)name;
}

int main(void)
{
    expect("Defender module name is known",
           edr_module_name(hash_wide_n(L"mpclient.dll", 12)));
    expect("CrowdStrike module name is known",
           edr_module_name(hash_wide_n(L"csfalcon.dll", 12)));
    expect("unrelated module name is not",
           !edr_module_name(hash_wide_n(L"kernel32.dll", 12)));

    expect("empty certificate range is rejected", !signed_range(0, 0));
    expect("tiny certificate range is rejected",
           !signed_range(0x200, AH_CERT_MIN - 1));
    expect("oversized certificate range is rejected",
           !signed_range(0x200, AH_CERT_MAX + 1));
    expect("overflowing certificate range is rejected",
           !signed_range(0xFFFFFFFFu, 0x100));
    expect("plausible certificate range is accepted",
           signed_range(0x200, 0x800));

    AH_MODULE mo;
    build_image(0x200, 0x800);
    make_module(&mo, L"mpclient.dll");
    expect("signed Defender module is trusted", module_is_trusted_edr(&mo));

    build_image(0x200, 0);
    make_module(&mo, L"mpclient.dll");
    expect("unsigned Defender module is not trusted",
           !module_is_trusted_edr(&mo));

    build_image(0x200, 0x800);
    make_module(&mo, L"kernel32.dll");
    expect("signed non-EDR module is not trusted",
           !module_is_trusted_edr(&mo));

    return failures;
}
