 
 
 
 
 
 
 
 
 
 
#ifndef PCS_H
#define PCS_H

namespace pcs {

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

enum {
    PCS_MAX_CHECKS   = 24,
    PCS_MAX_ITEMS    = 32,
    PCS_MAX_FAMILIES = 8,
    PCS_MAX_OUTCOMES = 16
};

 
struct Rng {
    u64 state;
    void seed(u64 v);
    u64  next();
    u32  below(u32 n);
};

struct CheckResult {
    u16 signal;              
    u8  family;              
    u8  flags;               
    u32 aux;                 
};

typedef CheckResult (*CheckFn)(u32 ctx);

struct CheckDef {
    CheckFn fn;
    u8 family;
    u8 weight;
    u8 shape;                
    u8 cost;                 
};

struct ScheduleConfig {
    u32 mean_interval;       
    u32 start_offset;
    u8  decoy_count;
};

struct ScheduledItem {
    u32 arrival;             
    u16 source;              
    u8  is_decoy;            
    u8  shape;
    u8  cost;
};

struct Schedule {
    ScheduledItem items[PCS_MAX_ITEMS];
    u8  count;
    u64 seed;
};

 
 
bool build_schedule(const CheckDef* defs, u8 real_count,
                    const ScheduleConfig& cfg, u64 build_seed,
                    Schedule* out);

struct DecisionConfig {
    u16 enter_score;
    u16 exit_score;
    u8  enter_confirm;       
    u8  exit_confirm;        
    u8  min_families;        
    u8  family_cap;          
    u16 score_cap;
    u8  decay;               
};

enum {
    DS_CLEAN   = 0,
    DS_SUSPECT = 1,
    DS_ALERT   = 2
};

struct Decision {
    u8  state;
    u16 score;
    u16 family_score[PCS_MAX_FAMILIES];
    u8  above_run;
    u8  below_run;
    u32 transitions;
    u32 rounds;
};

void decision_init(Decision* d);
void decision_round(Decision* d, const DecisionConfig& cfg,
                    const CheckResult* outcomes, u8 count);
u8   decision_active_families(const Decision* d);

 
 
struct NaiveDecision {
    u8  state;
    u16 score;
    u16 family_score[PCS_MAX_FAMILIES];
    u32 transitions;
};

void naive_init(NaiveDecision* d);
void naive_round(NaiveDecision* d, const DecisionConfig& cfg,
                 const CheckResult* outcomes, u8 count);

u64    mix64(u64 x);
 
u32    exp_sample_ticks(Rng& r, u32 mean);

}  

#endif  
