/* Freestanding x64 payload: no CRT, exits with code 16. */
__declspec(dllimport) void __stdcall ExitProcess(unsigned int code);

void entry(void)
{
    ExitProcess(16);
}
