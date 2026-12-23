# Umbra stub startup profile

Per-module cost of the stub's extended layer on a short CLI payload (`tests\fixtures\hello.c`), captured with `bench\profile_startup.py` from a `/DUMBRA_PROFILE` stub build through `OutputDebugStringA` (median of 5 runs, TSC cycles). The extended layer is fixed startup cost: it runs before the payload entry point and dominates short CLI runs.

Baseline `hello.exe` 9.36 ms -> protected 83.67 ms (median of 5 runs). Extended layer total: 202258465 cycles (88106.3 us at 2.30 GHz TSC).

| module | cycles | share | est. us |
|---|---|---|---|
| anti_debug | 141439900 | 69.9% | 61613.0 |
| anti_vm | 44060704 | 21.8% | 19193.4 |
| region_check | 8412917 | 4.2% | 3664.8 |
| anti_hook | 2692473 | 1.3% | 1172.9 |
| ah_iat | 1500014 | 0.7% | 653.4 |
| ah_modules | 220478 | 0.1% | 96.0 |
| ah_ssn | 129996 | 0.1% | 56.6 |
| integrity | 1311 | 0.0% | 0.6 |
| ah_iat_deep | 0 | 0.0% | 0.0 |
| ah_eat | 0 | 0.0% | 0.0 |
| ah_fresh | 0 | 0.0% | 0.0 |
| ah_space | 0 | 0.0% | 0.0 |

