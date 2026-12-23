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

static void expect_wl(const char *name, u32 hv, int guest, int firmware,
                      u32 vdi, int hard, int want)
{
    ANTI_VM_RESULT r;
    u8 *p = (u8 *)&r;
    for (u32 i = 0; i < sizeof(r); i++)
        p[i] = 0;
    r.hard = hard ? 1 : 0;
    int got = default_whitelist(&r, hv, guest, firmware, vdi);
    int ok = got == want;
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

    expect_wl("Hyper-V bare metal is whitelisted", ANTI_VM_HV_MICROSOFT,
              0, 0, 0, 0, 1);
    expect_wl("Hyper-V guest without VDI is not", ANTI_VM_HV_MICROSOFT,
              1, 1, 0, 0, 0);
    expect_wl("Citrix VDI on Hyper-V is whitelisted", ANTI_VM_HV_MICROSOFT,
              1, 1, ANTI_VM_HV_CITRIX, 0, 1);
    expect_wl("Horizon VDI on VMware is whitelisted", ANTI_VM_HV_VMWARE,
              1, 1, ANTI_VM_HV_VDI, 0, 1);
    expect_wl("plain VMware guest is not", ANTI_VM_HV_VMWARE,
              1, 1, 0, 0, 0);
    expect_wl("Citrix Hypervisor vendor is whitelisted", ANTI_VM_HV_CITRIX,
              1, 1, 0, 0, 1);
    expect_wl("hard sandbox signal is never whitelisted",
              ANTI_VM_HV_MICROSOFT, 1, 1, ANTI_VM_HV_CITRIX, 1, 0);
    return failures;
}
