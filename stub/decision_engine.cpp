 
 
 
 
 
 

#include "decision_engine.h"

static void de_zero(void *dst, de_u32 n)
{
     
     
    volatile de_u8 *p = (volatile de_u8 *)dst;
    for (de_u32 i = 0; i < n; i++)
        p[i] = 0;
}

void de_default_config(de_config *cfg)
{
    de_zero(cfg, (de_u32)sizeof(*cfg));

     
     
     
     
    cfg->family_cap[DE_FAM_ANTI_DEBUG] = 8;
     
     
    cfg->family_cap[DE_FAM_ANTI_VM] = 8;
     
     
    cfg->family_cap[DE_FAM_ANTI_HOOK] = 3;
    cfg->family_cap[DE_FAM_INTEGRITY] = 10;

    cfg->min_families = 2;
    cfg->log_score = 4;
    cfg->degrade_score = 12;
    cfg->terminate_score = 20;

    cfg->exit_degrade = 6;
    cfg->exit_terminate = 10;

    cfg->enter_degrade_samples = 2;
    cfg->enter_terminate_samples = 4;
    cfg->exit_samples = 3;

    cfg->degrade_delay = 1;
    cfg->terminate_delay = 2;

    cfg->hard_floor = DE_RESP_DEGRADE;
    cfg->log_only = 0;
}

void de_init(de_engine *e, const de_config *cfg)
{
    de_zero(e, (de_u32)sizeof(*e));
    e->cfg = *cfg;
    e->level = DE_RESP_NONE;
}

de_sample_result de_step(de_engine *e, const de_signal *signals, de_u32 count)
{
    de_sample_result r;
    de_zero(&r, (de_u32)sizeof(r));

     
     
     
    de_u8 hostile = 0;

    if (count > DE_MAX_SIGNALS_PER_SAMPLE)
        count = DE_MAX_SIGNALS_PER_SAMPLE;

     
     
    de_u8 best[DE_FAM_COUNT][DE_MAX_IDS_PER_FAMILY];
    de_zero(best, (de_u32)sizeof(best));
    for (de_u32 i = 0; i < count; i++) {
        const de_signal *s = &signals[i];
        if (s->family >= DE_FAM_COUNT || s->id >= DE_MAX_IDS_PER_FAMILY)
            continue;
        if (s->weight > best[s->family][s->id])
            best[s->family][s->id] = s->weight;
        if (s->flags & DE_SIG_HARD)
            r.hard = 1;
        if (s->flags & 0x02)
            hostile = 1;
    }

     
    for (de_u8 f = 0; f < DE_FAM_COUNT; f++) {
        de_u16 sum = 0;
        for (de_u8 id = 0; id < DE_MAX_IDS_PER_FAMILY; id++)
            sum = (de_u16)(sum + best[f][id]);
        if (sum > e->cfg.family_cap[f])
            sum = e->cfg.family_cap[f];
        r.family_score[f] = sum;
        if (sum)
            r.families++;
        r.total = (de_u16)(r.total + sum);
    }

     
    de_u8 band = DE_RESP_NONE;
    if (r.total >= e->cfg.log_score)
        band = DE_RESP_LOG;
    if (r.families >= e->cfg.min_families) {
        if (r.total >= e->cfg.degrade_score)
            band = DE_RESP_DEGRADE;
        if (r.total >= e->cfg.terminate_score)
            band = DE_RESP_TERMINATE;
    }
     
     
     
    if (band == DE_RESP_TERMINATE && !r.hard && !hostile &&
        r.family_score[DE_FAM_INTEGRITY] == 0)
        band = DE_RESP_DEGRADE;
    if (r.hard && band < e->cfg.hard_floor) {
        de_u8 floor = e->cfg.hard_floor;
         
         
         
        if (floor > DE_RESP_DEGRADE && r.families < e->cfg.min_families &&
            r.family_score[DE_FAM_INTEGRITY] == 0)
            floor = DE_RESP_DEGRADE;
        band = floor;
    }
    r.band = band;

     
     
     
     
    for (de_u8 b = DE_RESP_DEGRADE; b <= DE_RESP_TERMINATE; b++) {
        if (band >= b)
            e->esc_streak[b]++;
        else
            e->esc_streak[b] = 0;
    }
    de_u8 target = DE_RESP_NONE;
    if (band >= DE_RESP_TERMINATE)
        target = DE_RESP_TERMINATE;
    else if (band >= DE_RESP_DEGRADE)
        target = DE_RESP_DEGRADE;
    if (target > e->level) {
        de_u8 need = (target == DE_RESP_TERMINATE)
                         ? e->cfg.enter_terminate_samples
                         : e->cfg.enter_degrade_samples;
        if (e->esc_streak[target] >= need) {
            e->pending = target;
            e->countdown = (target == DE_RESP_TERMINATE)
                               ? e->cfg.terminate_delay
                               : e->cfg.degrade_delay;
            e->esc_streak[target] = 0;
        }
    }

    de_u16 exit_line = (e->level >= DE_RESP_TERMINATE)
                           ? e->cfg.exit_terminate
                           : e->cfg.exit_degrade;
    if (e->level > DE_RESP_NONE && r.total < exit_line) {
        e->rel_streak++;
        if (e->rel_streak >= e->cfg.exit_samples &&
            e->pending <= (de_u8)(e->level - 1)) {
            e->pending = (de_u8)(e->level - 1);
            e->countdown = 0;
            e->rel_streak = 0;
        }
    } else {
        e->rel_streak = 0;
    }

     
     
    r.queued = e->pending;
    r.countdown = e->countdown;
    if (e->pending && e->countdown == 0) {
        e->level = e->pending;
        e->pending = DE_RESP_NONE;
        r.queued = DE_RESP_NONE;
        r.applied = e->level;
    } else if (e->pending) {
        e->countdown--;
    }

    r.held = e->level;
    if (e->cfg.log_only && r.applied > DE_RESP_LOG)
        r.applied = DE_RESP_LOG;

    e->samples++;
    return r;
}
