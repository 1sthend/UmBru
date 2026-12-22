 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#ifndef DECISION_ENGINE_H
#define DECISION_ENGINE_H

typedef unsigned char de_u8;
typedef unsigned short de_u16;
typedef unsigned int de_u32;

enum de_family {
    DE_FAM_ANTI_DEBUG = 0,
    DE_FAM_ANTI_VM,
    DE_FAM_ANTI_HOOK,
    DE_FAM_INTEGRITY,
    DE_FAM_COUNT
};

enum de_response {
    DE_RESP_NONE = 0,
    DE_RESP_LOG = 1,
    DE_RESP_DEGRADE = 2,
    DE_RESP_TERMINATE = 3
};

enum de_signal_flags {
    DE_SIG_HARD = 0x01  
};

 
 
struct de_signal {
    de_u8 family;
    de_u8 id;
    de_u8 weight;
    de_u8 flags;
};

#define DE_MAX_SIGNALS_PER_SAMPLE 32
#define DE_MAX_IDS_PER_FAMILY 16

struct de_config {
    de_u16 family_cap[DE_FAM_COUNT];
    de_u8 min_families;
    de_u16 log_score;
    de_u16 degrade_score;
    de_u16 terminate_score;
    de_u16 exit_degrade;    
    de_u16 exit_terminate;  
    de_u8 enter_degrade_samples;
    de_u8 enter_terminate_samples;
    de_u8 exit_samples;
    de_u8 degrade_delay;    
    de_u8 terminate_delay;  
    de_u8 hard_floor;       
    de_u8 log_only;
};

struct de_sample_result {
    de_u16 total;                     
    de_u16 family_score[DE_FAM_COUNT];
    de_u8 families;                   
    de_u8 hard;                       
    de_u8 band;                       
    de_u8 held;                       
    de_u8 queued;                     
    de_u8 applied;                    
    de_u8 countdown;                  
};

struct de_engine {
    de_config cfg;
    de_u8 level;       
    de_u8 pending;     
    de_u8 countdown;   
    de_u8 esc_streak[DE_RESP_TERMINATE + 1];  
    de_u8 rel_streak;  
    de_u32 samples;
};

void de_default_config(de_config *cfg);
void de_init(de_engine *e, const de_config *cfg);
de_sample_result de_step(de_engine *e, const de_signal *signals, de_u32 count);

#endif  
