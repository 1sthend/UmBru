#include <stdio.h>
#include <windows.h>

/* x86 payload: stays alive past the checkpoint's first tick and exits with
 * 7, so a protected run must both start the checkpoint and preserve the
 * payload's own exit code. */
int main(void)
{
    printf("hello\n");
    Sleep(4000);
    return 7;
}
