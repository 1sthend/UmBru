#include <intrin.h>
#include <stdio.h>
#include <windows.h>

int main(void)
{
    LARGE_INTEGER freq, a, b;
    unsigned long long t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&a);
    t0 = __rdtsc();
    Sleep(200);
    t1 = __rdtsc();
    QueryPerformanceCounter(&b);
    double seconds = (double)(b.QuadPart - a.QuadPart) / freq.QuadPart;
    printf("%.0f\n", (double)(t1 - t0) / seconds);
    return 0;
}
