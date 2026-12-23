# Umbra stub startup profile

Per-module cost of the stub's extended layer on a short CLI payload (`tests\fixtures\hello.c`), captured with `bench\profile_startup.py` from a `/DUMBRA_PROFILE` stub build through `OutputDebugStringA` (median of 5 runs, TSC cycles). The extended layer is fixed startup cost: it runs before the payload entry point and dominates short CLI runs.

Baseline `hello.exe` 14.53 ms -> protected 440.04 ms (median of 5 runs). Extended layer total: 688396284 cycles (299874.7 us at 2.30 GHz TSC).

| module | cycles | share | est. us |
|---|---|---|---|
| anti_hook | 477304127 | 69.3% | 207920.1 |
| anti_debug | 120947891 | 17.6% | 52686.5 |
| anti_vm | 75395058 | 11.0% | 32843.1 |
| region_check | 11993538 | 1.7% | 5224.5 |
| integrity | 851 | 0.0% | 0.4 |

