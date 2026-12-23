/* Unit harness for anti_debug.cpp's CLR/JIT thread exclusion.
 *
 * Includes the stub source directly (the helper is static) and provides the
 * two symbols the rest of anti_debug.cpp resolves at runtime.  Exit code =
 * number of failed cases.
 */
#include <stdio.h>

#include "anti_signals.h"

extern "C" void *as_find_export(void *module, u32 name_hash)
{
    (void)module;
    (void)name_hash;
    return 0;
}

extern "C" void *as_find_module(u32 dll_hash)
{
    (void)dll_hash;
    return 0;
}

#include "anti_debug.cpp"

static int failures;

static void expect(const char *name, const wchar_t *module_path, int want)
{
    int got = is_clr_jit_module(module_path);
    int ok = got == want;
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

int main(void)
{
    expect("mscoree.dll", L"C:\\Windows\\Microsoft.NET\\Framework64\\"
           L"v4.0.30319\\mscoree.dll", 1);
    expect("clrjit.dll", L"C:\\Windows\\Microsoft.NET\\Framework64\\"
           L"v4.0.30319\\clrjit.dll", 1);
    expect("mscorlib.dll", L"C:\\Windows\\Microsoft.NET\\Framework64\\"
           L"v4.0.30319\\mscorlib.dll", 1);
    expect("mscorlib.ni.dll", L"C:\\Windows\\assembly\\NativeImages_v4.0."
           L"30319_64\\mscorlib\\abc\\mscorlib.ni.dll", 1);
    expect("clr.dll", L"C:\\Windows\\Microsoft.NET\\Framework64\\"
           L"v4.0.30319\\clr.dll", 1);
    expect("coreclr.dll", L"C:\\Program Files\\dotnet\\shared\\Microsoft."
           L"NETCore.App\\8.0.0\\coreclr.dll", 1);
    expect("kernel32.dll", L"C:\\Windows\\System32\\kernel32.dll", 0);
    expect("ntdll.dll", L"C:\\Windows\\System32\\ntdll.dll", 0);
    expect("unrelated helper.dll", L"C:\\app\\helper.dll", 0);
    return failures;
}
