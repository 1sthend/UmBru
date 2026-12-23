# Enterprise-safe profile

Managed fleets commonly run protected binaries inside VDI sessions with EDR
hooks in every process. The heuristics are tuned so that those environments
are observed, not terminated.

## `--enterprise`

`umbra.exe` and `tools\pipeline.py` accept `--enterprise`. The profile implies
`--log-only`: dynamic checks still run and the decision record is written to
`STUB_DECISION_SLOT`, but the applied response is clamped to `LOG`, so a
false positive cannot degrade or terminate the process. Use it for signed
builds deployed through VDI/EDR management. Enforcement stays the default for
everything else.

## EDR allowlist (anti-hook)

`stub\anti_hook.cpp` recognises well-known endpoint-security user-mode
modules by name hash (Microsoft Defender, Symantec, Cortex XDR, Sophos,
CrowdStrike, SentinelOne, Bitdefender, Trellix). A name match is trusted only
when the module's PE security directory carries a plausible Authenticode
certificate range. Trusted modules are skipped by the IAT/EAT and module
bounds checks and counted in `AH_SIGNALS.trusted_edr`; an unsigned module
with the same name is not trusted.

## Weight tuning

- `AD_W_HANDLE` 4 -> 2, `AD_W_HANDLE_READ` 2 -> 1, `AD_W_HIDDEN_THREAD`
  3 -> 2: handle and thread inspection alone no longer reaches
  `AD_THRESHOLD` (6).
- Sandbox-DLL family 6 -> 3, and `ANTI_VM_RESULT.hard` now requires the
  sandbox DLL plus at least two other VM families.
- The decision engine caps the hard floor at `DEGRADE` when only one family
  contributes (integrity evidence is exempt). The enforcement checkpoint can
  therefore no longer terminate a process on one heuristic family alone.

## VDI whitelist (anti-VM)

The anti-VM result is whitelisted, and its signal weight is zeroed, when:

- a VDI marker is present (Citrix, VMware Horizon or Terminal Server
  registry) and a hypervisor is present;
- the hypervisor is Microsoft Hyper-V on bare metal (no guest key, no VM
  firmware strings);
- the vendor string identifies Citrix Hypervisor.

A hard sandbox signal is never whitelisted.
