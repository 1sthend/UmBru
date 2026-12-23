 
 
 
 
 
 
 
 
 
 
 

#ifndef ANTI_SIGNALS_H
#define ANTI_SIGNALS_H

 
 
 

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

 
 
 

#define AD_FNV_OFFSET 0x811C9DC5u
#define AD_FNV_PRIME 0x01000193u

static __forceinline u32 as_fnv1a(const char *s)
{
	u32 h = AD_FNV_OFFSET;
	while (*s) {
		u8 c = (u8)*s++;
		if (c >= 'A' && c <= 'Z')
			c = (u8)(c + 32);
		h = (h ^ c) * AD_FNV_PRIME;
	}
	return h;
}

 
 
 
 
 
 
 
 
 
 
 
 

extern "C" void *as_find_export(void *module, u32 name_hash);
extern "C" void *as_find_module(u32 dll_hash);

 
 
 

#define AD_W_DEBUG_REGS    4  
#define AD_W_TIMING        2  
#define AD_W_WINDOW        3  
#define AD_W_WINDOW_WEAK   1  
#define AD_W_PROCESS       3  
  
#define AD_W_HIDDEN_THREAD 2  
#define AD_W_HANDLE        2  
#define AD_W_HANDLE_READ   1  

 
 
#define AD_THRESHOLD 6

 
#define AD_F_DEBUG_REGS    0x0001u
#define AD_F_TIMING        0x0002u
#define AD_F_WINDOW        0x0004u
#define AD_F_PROCESS       0x0008u
#define AD_F_HIDDEN_THREAD 0x0010u
#define AD_F_HANDLE        0x0020u

 
 
typedef struct {
	int debug_regs;     
	int timing;         
	int window;         
	int process;        
	int hidden_thread;  
	int handle;         
	int total;          
	u32 fired;          
} AD_SCORE;

static __forceinline int ad_decide(int score)
{
	return score >= AD_THRESHOLD;
}

 
 
 

  
  
  
/* Persistent scratch for the checkpoint thread: the system handle table
 * buffer is sized once and reused across ticks, and the object type indexes
 * learned from the first query let later ticks skip non process/thread
 * handles before DuplicateHandle. */
typedef struct {
	void *buf;
	u32 cap;
	u32 process_type;
	u32 thread_type;
	u32 types_known;
} AD_SCRATCH;

/* The startup phase only runs the cheap in-process checks (DRx, timing);
 * the deferred phase runs the window/process/thread/handle scans plus the
 * fast ones. */
#define AD_PHASE_STARTUP 1u
#define AD_PHASE_CHECKPOINT 2u

int run_antidebug_checks(void *kernel32, void *ntdll, u32 phase,
                         AD_SCRATCH *scratch);

#endif  
