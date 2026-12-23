# Umbra stub startup profile

Per-module cost of the stub's extended layer on a short CLI payload (`tests\fixtures\hello.c`), captured with `bench\profile_startup.py` from a `/DUMBRA_PROFILE` stub build through `OutputDebugStringA` (median of 5 runs, TSC cycles). The extended layer is fixed startup cost: it runs before the payload entry point and dominates short CLI runs.

Baseline `hello.exe` 8.66 ms -> protected 27.76 ms (median of 5 runs). Extended layer total: 62514528 cycles (27232.2 us at 2.30 GHz TSC).

| module | cycles | share | est. us |
|---|---|---|---|
| anti_vm | 59850005 | 95.7% | 26071.5 |
| anti_hook | 1512551 | 2.4% | 658.9 |
| ah_iat | 521090 | 0.8% | 227.0 |
| ah_modules | 162357 | 0.3% | 70.7 |
| ah_ssn | 160218 | 0.3% | 69.8 |
| anti_debug | 156929 | 0.3% | 68.4 |
| integrity | 1610 | 0.0% | 0.7 |
| ah_iat_deep | 0 | 0.0% | 0.0 |
| ah_eat | 0 | 0.0% | 0.0 |
| ah_fresh | 0 | 0.0% | 0.0 |
| ah_space | 0 | 0.0% | 0.0 |

