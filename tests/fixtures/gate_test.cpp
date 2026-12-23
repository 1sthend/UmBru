/* Unit harness for anti_vm.cpp's combination gating.
 *
 * Includes the stub source directly so the static helper is visible, then
 * checks that core/RAM, screen and input signals only count when at least
 * two of them agree.  Exit code = number of failed cases.
 */
#include <stdio.h>

#include "anti_vm.cpp"

static int failures;

static void expect(const char *name, u32 hw, u32 screen, u32 input,
                   u32 want_hw, u32 want_screen, u32 want_input)
{
    ANTI_VM_RESULT r;
    u8 *p = (u8 *)&r;
    for (u32 i = 0; i < sizeof(r); i++)
        p[i] = 0;
    r.family[ANTI_VM_FAM_HW_SIZE] = hw;
    r.family[ANTI_VM_FAM_SCREEN] = screen;
    r.family[ANTI_VM_FAM_INTERACTION] = input;
    gate_combo_signals(&r);
    int ok = r.family[ANTI_VM_FAM_HW_SIZE] == want_hw &&
             r.family[ANTI_VM_FAM_SCREEN] == want_screen &&
             r.family[ANTI_VM_FAM_INTERACTION] == want_input;
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

int main(void)
{
    expect("cores/RAM alone is dropped", 2, 0, 0, 0, 0, 0);
    expect("small screen alone is dropped", 0, 1, 0, 0, 0, 0);
    expect("no user input alone is dropped", 0, 0, 1, 0, 0, 0);
    expect("cores/RAM + screen counts", 2, 1, 0, 2, 1, 0);
    expect("screen + input counts", 0, 1, 1, 0, 1, 1);
    expect("all three count", 2, 1, 1, 2, 1, 1);
    return failures;
}
