 
 
 
 
 
 
 
 
 
 
 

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
#define AD_W_HIDDEN_THREAD 3  
#define AD_W_HANDLE        4  
#define AD_W_HANDLE_READ   2  

 
 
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

 
 
 

 
 
 
int run_antidebug_checks(void *kernel32, void *ntdll);

#endif  
