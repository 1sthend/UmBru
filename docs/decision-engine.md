# Decision engine and stub configuration

The stub records its runtime configuration in `STUB_CONFIG_SLOT`
(`stub_entry + 0x40C`). The bits are:

| bit | meaning |
|---|---|
| 0 | enforce the decision engine (release default) |
| 1 | refuse to run outside Korea (`--korean-gate`) |

Release builds set bit 0 by default: `tools\pipeline.py` always passes
`--stub-config` with enforcement enabled. `--log-only` clears bit 0 again,
so dynamic checks are observed but cannot degrade or terminate the process.
The bit meanings and the slot mechanics are unchanged; only the default
flipped from log-only to enforce.

## Response policy

`stub\decision_engine.cpp` turns per-check signals into one of
`NONE`, `LOG`, `DEGRADE` or `TERMINATE`:

- Scores are capped per family (`family_cap`), so one noisy check family
  cannot dominate the total. Default caps: anti-debug 8, anti-VM 8,
  anti-hook 3, integrity 10.
- `DEGRADE` and `TERMINATE` require evidence from at least
  `min_families` (default 2) families. A single weak signal therefore
  never terminates, however often it repeats.
- A hard signal (`DE_SIG_HARD`) raises the band to at least `hard_floor`.
  The shared default is `DEGRADE`; the enforcement checkpoint
  (`checkpoint_thread` in `stub\stub.cpp`) raises its floor to `TERMINATE`,
  because it is the site that acts on the response. `TERMINATE` from the
  score alone additionally needs the terminate score and either hard
  evidence, a hostile flag or an integrity hit.
- Escalation is hysteretic: `enter_degrade_samples` /
  `enter_terminate_samples` consecutive samples are needed to queue a
  response, and a lower score must persist for `exit_samples` to release
  it.

When the applied response reaches `TERMINATE` and enforcement is on, the
stub exits with `0xC0000002`. The Korea region gate exits with
`0xC0000003` when bit 1 is set and the machine is outside Korea.

## Tests

`tests\fixtures\decision_test.cpp` pins the policy: family caps, the
single-family floor, hard multi-family termination and the absence of
termination for weak evidence. `tests\stub_selftest.py` runs it together
with the protected hello/bare64 fixtures.
