 
#include "pcs.h"

namespace pcs {

void Rng::seed(u64 v) {
    state = v ? v : 0x9E3779B97F4A7C15ull;
}

u64 Rng::next() {
    u64 z = (state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

u32 Rng::below(u32 n) {
    if (n < 2) return 0;
    u32 threshold = (u32)(0u - n) % n;
    for (;;) {
        u32 r = (u32)(next() >> 32);
        if (r >= threshold) return r % n;
    }
}

u64 mix64(u64 x) {
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCDull;
    x ^= x >> 33;
    x *= 0xC4CEB9FE1A85EC53ull;
    x ^= x >> 33;
    return x;
}

 
static u32 ln_q16(u32 m_q) {
     
     
    u32 z = ((u32)(m_q - 65536) << 16) / (m_q + 65536);
    u32 z2 = (u32)(((u64)z * z) >> 16);
    u32 term = z;
    u32 sum = z;
    for (u32 d = 3; d <= 17; d += 2) {
        term = (u32)(((u64)term * z2) >> 16);
        sum += term / d;
    }
    return 2 * sum;
}

 
u32 exp_sample_ticks(Rng& r, u32 mean) {
    u64 v = (u64)(u32)(r.next() >> 32) + 1;      
    u32 k = 63;
    while (!((v >> k) & 1)) --k;                 
    u32 m_q = (k <= 16) ? (u32)(v << (16 - k)) : (u32)(v >> (k - 16));
    if (m_q < 65536) m_q = 65536;
    if (m_q > 131072) m_q = 131072;
    u32 ln2_q16 = 45426;                        
    u32 neg_ln = (u32)(32 - k) * ln2_q16 - ln_q16(m_q);
    u64 d = ((u64)mean * neg_ln) >> 16;
    u64 hi = (u64)mean * 16;
    if (d > hi) d = hi;
    return (u32)d;
}

static void copy_item(ScheduledItem& dst, const ScheduledItem& src) {
    dst.arrival  = src.arrival;
    dst.source   = src.source;
    dst.is_decoy = src.is_decoy;
    dst.shape    = src.shape;
    dst.cost     = src.cost;
}

static void swap_item(ScheduledItem& a, ScheduledItem& b) {
    ScheduledItem t;
    copy_item(t, a);
    copy_item(a, b);
    copy_item(b, t);
}

bool build_schedule(const CheckDef* defs, u8 real_count,
                    const ScheduleConfig& cfg, u64 build_seed,
                    Schedule* out) {
    if (!defs || !out || real_count == 0 || real_count > PCS_MAX_CHECKS)
        return false;

    u32 decoys = cfg.decoy_count;
    if ((u32)real_count + decoys > PCS_MAX_ITEMS)
        decoys = (u32)PCS_MAX_ITEMS - real_count;

    Rng rng;
    rng.seed(build_seed);

    ScheduledItem items[PCS_MAX_ITEMS];
    u8 n = 0;

    for (u8 i = 0; i < real_count; ++i) {
        items[n].arrival  = 0;
        items[n].source   = i;
        items[n].is_decoy = 0;
        items[n].shape    = defs[i].shape;
        items[n].cost     = defs[i].cost;
        ++n;
    }

     
     
    for (u32 d = 0; d < decoys; ++d) {
        u32 mirror = rng.below(real_count);
        items[n].arrival  = 0;
        items[n].source   = (u16)mirror;
        items[n].is_decoy = 1;
        items[n].shape    = defs[mirror].shape;
        items[n].cost     = defs[mirror].cost;
        ++n;
    }

     
    for (u8 i = (u8)(n - 1); i > 0; --i) {
        u8 j = (u8)rng.below((u32)i + 1);
        swap_item(items[i], items[j]);
    }

     
    u32 mean = cfg.mean_interval ? cfg.mean_interval : 1;
    u32 t = cfg.start_offset;
    for (u8 i = 0; i < n; ++i) {
        u32 d = exp_sample_ticks(rng, mean);
        if (d == 0) d = 1;
        t += d;
        items[i].arrival = t;
    }

    for (u8 i = 0; i < n; ++i) copy_item(out->items[i], items[i]);
    out->count = n;
    out->seed  = build_seed;
    return true;
}

static void accumulate_scores(u16* family_score, u16* score_out,
                              const DecisionConfig& cfg,
                              const CheckResult* outcomes, u8 count) {
    u8 decay = cfg.decay ? cfg.decay : 1;
    for (u8 f = 0; f < PCS_MAX_FAMILIES; ++f) {
        u16 v = family_score[f];
        family_score[f] = (v > decay) ? (u16)(v - decay) : (u16)0;
    }
    for (u8 i = 0; i < count; ++i) {
        u8 f = outcomes[i].family;
        if (f >= PCS_MAX_FAMILIES) continue;
        u32 sum = (u32)family_score[f] + outcomes[i].signal;
        if (sum > cfg.family_cap) sum = cfg.family_cap;
        family_score[f] = (u16)sum;
    }
    u32 total = 0;
    for (u8 f = 0; f < PCS_MAX_FAMILIES; ++f) total += family_score[f];
    if (total > cfg.score_cap) total = cfg.score_cap;
    *score_out = (u16)total;
}

void decision_init(Decision* d) {
    d->state = DS_CLEAN;
    d->score = 0;
    for (u8 f = 0; f < PCS_MAX_FAMILIES; ++f) d->family_score[f] = 0;
    d->above_run = 0;
    d->below_run = 0;
    d->transitions = 0;
    d->rounds = 0;
}

u8 decision_active_families(const Decision* d) {
    u8 n = 0;
    for (u8 f = 0; f < PCS_MAX_FAMILIES; ++f)
        if (d->family_score[f]) ++n;
    return n;
}

void decision_round(Decision* d, const DecisionConfig& cfg,
                    const CheckResult* outcomes, u8 count) {
    accumulate_scores(d->family_score, &d->score, cfg, outcomes, count);

    u8 fams = decision_active_families(d);
     
     
    u8 need = cfg.min_families < 2 ? 2 : cfg.min_families;
    u8 enter_confirm = cfg.enter_confirm ? cfg.enter_confirm : 1;
    u8 exit_confirm  = cfg.exit_confirm  ? cfg.exit_confirm  : 1;

    u8 before = d->state;
    if (d->state != DS_ALERT) {
        if (d->score >= cfg.enter_score && fams >= need) {
            if (d->above_run < 255) ++d->above_run;
        } else {
            d->above_run = 0;
        }
        if (d->above_run >= enter_confirm) {
            d->state = DS_ALERT;
            d->above_run = 0;
            d->below_run = 0;
        } else if (d->state == DS_CLEAN && d->score > 0) {
            d->state = DS_SUSPECT;
        } else if (d->state == DS_SUSPECT && d->score == 0) {
            d->state = DS_CLEAN;
        }
    } else {
        if (d->score <= cfg.exit_score) {
            if (d->below_run < 255) ++d->below_run;
        } else {
            d->below_run = 0;
        }
        if (d->below_run >= exit_confirm) {
            d->state = DS_SUSPECT;
            d->below_run = 0;
        }
    }
    ++d->rounds;
    if (d->state != before) ++d->transitions;
}

void naive_init(NaiveDecision* d) {
    d->state = 0;
    d->score = 0;
    for (u8 f = 0; f < PCS_MAX_FAMILIES; ++f) d->family_score[f] = 0;
    d->transitions = 0;
}

void naive_round(NaiveDecision* d, const DecisionConfig& cfg,
                 const CheckResult* outcomes, u8 count) {
    accumulate_scores(d->family_score, &d->score, cfg, outcomes, count);
    u8 next = (d->score >= cfg.enter_score) ? 1 : 0;
    if (next != d->state) ++d->transitions;
    d->state = next;
}

}  

 
 
#if defined(PCS_FREESTANDING)
extern "C" int _fltused = 0;
#endif
