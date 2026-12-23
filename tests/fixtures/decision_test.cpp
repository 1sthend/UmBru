/* Unit harness for decision_engine.cpp's response policy.
 *
 * Includes the stub source directly.  Checks that a single weak signal can
 * never terminate (family caps limit it, min_families gates the band), that
 * hard signals are floored at degrade, and that hard evidence from several
 * families can still reach terminate.
 *
 * Exit code = number of failed cases.
 */
#include <stdio.h>

#include "decision_engine.cpp"

static int failures;

static void zero_signals(de_signal *sig, de_u32 count)
{
    for (de_u32 i = 0; i < count; i++) {
        sig[i].family = 0;
        sig[i].id = 0;
        sig[i].weight = 0;
        sig[i].flags = 0;
    }
}

static de_u8 last_band;

static de_u8 run(de_engine *e, const de_signal *sig, de_u32 count,
                 de_u32 rounds, de_u16 *total_out)
{
    de_u8 max_applied = DE_RESP_NONE;
    last_band = DE_RESP_NONE;
    for (de_u32 i = 0; i < rounds; i++) {
        de_sample_result r = de_step(e, sig, count);
        if (r.applied > max_applied)
            max_applied = r.applied;
        if (r.band > last_band)
            last_band = r.band;
        if (total_out)
            *total_out = r.total;
    }
    return max_applied;
}

static void fresh(de_engine *e)
{
    de_config cfg;
    de_default_config(&cfg);
    de_init(e, &cfg);
}

static void expect(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

int main(void)
{
    de_signal sig[DE_MAX_IDS_PER_FAMILY];
    de_engine e;
    de_u16 total = 0;

    /* A single weak signal, repeated forever, stays at log level. */
    fresh(&e);
    zero_signals(sig, 1);
    sig[0].family = DE_FAM_ANTI_DEBUG;
    sig[0].weight = 200;
    de_u8 applied = run(&e, sig, 1, 32, &total);
    expect("one weak family never escalates", applied <= DE_RESP_LOG);
    expect("one weak family is capped", total <= 8);

    /* Many ids in one family are still capped by family_cap. */
    fresh(&e);
    zero_signals(sig, DE_MAX_IDS_PER_FAMILY);
    for (de_u32 i = 0; i < DE_MAX_IDS_PER_FAMILY; i++) {
        sig[i].family = DE_FAM_ANTI_DEBUG;
        sig[i].id = (de_u8)i;
        sig[i].weight = 255;
    }
    applied = run(&e, sig, DE_MAX_IDS_PER_FAMILY, 1, &total);
    expect("family cap bounds many ids", total == 8);
    expect("family cap prevents terminate", applied <= DE_RESP_LOG);

    /* Two weak families can degrade, but never terminate without hard
     * evidence. */
    fresh(&e);
    zero_signals(sig, 2);
    sig[0].family = DE_FAM_ANTI_DEBUG;
    sig[0].weight = 8;
    sig[1].family = DE_FAM_ANTI_VM;
    sig[1].weight = 8;
    applied = run(&e, sig, 2, 16, &total);
    expect("two weak families degrade", applied == DE_RESP_DEGRADE);

    /* A single hard signal is floored at degrade, not terminate. */
    fresh(&e);
    zero_signals(sig, 1);
    sig[0].family = DE_FAM_ANTI_DEBUG;
    sig[0].weight = 200;
    sig[0].flags = DE_SIG_HARD;
    applied = run(&e, sig, 1, 32, &total);
    expect("one hard family degrades", applied == DE_RESP_DEGRADE);

    /* Hard evidence from enough families still terminates.  The caps
     * (8 + 8 + 10) still leave more than terminate_score. */
    fresh(&e);
    zero_signals(sig, 3);
    sig[0].family = DE_FAM_ANTI_DEBUG;
    sig[0].weight = 10;
    sig[0].flags = DE_SIG_HARD;
    sig[1].family = DE_FAM_ANTI_VM;
    sig[1].weight = 10;
    sig[1].flags = DE_SIG_HARD;
    sig[2].family = DE_FAM_INTEGRITY;
    sig[2].weight = 10;
    sig[2].flags = DE_SIG_HARD;
    applied = run(&e, sig, 3, 16, &total);
    expect("hard multi-family terminates", applied == DE_RESP_TERMINATE);

    /* Same score without hard evidence is held at degrade. */
    fresh(&e);
    zero_signals(sig, 2);
    sig[0].family = DE_FAM_ANTI_DEBUG;
    sig[0].weight = 8;
    sig[1].family = DE_FAM_ANTI_VM;
    sig[1].weight = 8;
    applied = run(&e, sig, 2, 16, &total);
    expect("weak multi-family does not terminate",
           applied == DE_RESP_DEGRADE);

    /* The enforcement checkpoint raises hard_floor to terminate, but a
     * single heuristic family must still never terminate. */
    de_config cfg;
    de_default_config(&cfg);
    cfg.hard_floor = DE_RESP_TERMINATE;
    de_init(&e, &cfg);
    zero_signals(sig, 1);
    sig[0].family = DE_FAM_ANTI_DEBUG;
    sig[0].weight = 200;
    sig[0].flags = DE_SIG_HARD;
    applied = run(&e, sig, 1, 32, &total);
    expect("checkpoint one hard family degrades",
           applied == DE_RESP_DEGRADE);

    /* Integrity evidence is authoritative even when it is alone. */
    de_default_config(&cfg);
    cfg.hard_floor = DE_RESP_TERMINATE;
    de_init(&e, &cfg);
    zero_signals(sig, 1);
    sig[0].family = DE_FAM_INTEGRITY;
    sig[0].weight = 10;
    sig[0].flags = DE_SIG_HARD;
    applied = run(&e, sig, 1, 32, &total);
    expect("checkpoint integrity terminates",
           applied == DE_RESP_TERMINATE);

    /* Scenario matrix: clean PC, VDI-like (VM + EDR-ish hooks), debugger. */
    fresh(&e);
    zero_signals(sig, 4);
    applied = run(&e, sig, 4, 8, &total);
    expect("scenario clean PC -> NONE", last_band == DE_RESP_NONE &&
                                             applied == DE_RESP_NONE);

    fresh(&e);
    zero_signals(sig, 3);
    sig[0].family = DE_FAM_ANTI_VM; /* whitelisted VDI: weight 0 */
    sig[0].weight = 0;
    sig[1].family = DE_FAM_ANTI_HOOK;
    sig[1].weight = 6;
    sig[2].family = DE_FAM_ANTI_DEBUG;
    sig[2].weight = 4; /* lowered handle + hidden-thread weights */
    applied = run(&e, sig, 3, 32, &total);
    expect("scenario VDI-like -> LOG/DEGRADE max",
           last_band >= DE_RESP_LOG && last_band <= DE_RESP_DEGRADE &&
               applied <= DE_RESP_DEGRADE);

    de_default_config(&cfg);
    cfg.hard_floor = DE_RESP_TERMINATE;
    de_init(&e, &cfg);
    zero_signals(sig, 2);
    sig[0].family = DE_FAM_ANTI_DEBUG;
    sig[0].weight = 8;
    sig[0].flags = DE_SIG_HARD;
    sig[1].family = DE_FAM_ANTI_HOOK;
    sig[1].weight = 4;
    applied = run(&e, sig, 2, 32, &total);
    expect("scenario debugger -> DEGRADE/TERMINATE",
           last_band >= DE_RESP_DEGRADE && applied >= DE_RESP_DEGRADE);

    return failures;
}
