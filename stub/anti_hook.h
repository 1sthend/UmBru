 
 
 
 
 
 
 

#ifndef ANTI_HOOK_H
#define ANTI_HOOK_H

typedef unsigned int ah_u32;

#define AH_WEIGHT_IAT 2
#define AH_WEIGHT_SSN 2
#define AH_WEIGHT_PROLOGUE 1
#define AH_WEIGHT_PRIVATE_MODULE 1
#define AH_SIGNAL_CAP 16

/* Scan stages.  The cheap stages run synchronously at startup; the deep
 * ones (full EAT walk, fresh ntdll mapping + full compare, whole address
 * space walk) are left to the periodic checkpoint thread. */
#define AH_MASK_IAT 0x01u
#define AH_MASK_EAT 0x02u
#define AH_MASK_SSN 0x04u
#define AH_MASK_FRESH 0x08u
#define AH_MASK_MODULES 0x10u
#define AH_MASK_SPACE 0x20u
#define AH_MASK_IAT_DEEP 0x40u

#define AH_MASK_FAST (AH_MASK_IAT | AH_MASK_SSN | AH_MASK_MODULES)
#define AH_MASK_DEFERRED \
	(AH_MASK_IAT_DEEP | AH_MASK_EAT | AH_MASK_FRESH | AH_MASK_SPACE)
#define AH_MASK_ALL (AH_MASK_FAST | AH_MASK_DEFERRED)

 
#define AH_NOTE_FRESH_NTDLL 0x0001u     
#define AH_NOTE_MULTI_NTDLL 0x0002u     
#define AH_NOTE_NO_VIRTUALQUERY 0x0004u
#define AH_NOTE_EXPORT_ORDER 0x0008u    

typedef struct {
	ah_u32 iat_checked;      
	ah_u32 iat_mismatch;     
	ah_u32 ssn_checked;      
	ah_u32 ssn_mismatch;     
	ah_u32 prologue_checked; 
	ah_u32 prologue_diff;    
	ah_u32 modules_checked; 
	ah_u32 private_module;  
	ah_u32 trusted_edr;     
	ah_u32 notes;           
	ah_u32 score;           
#ifdef UMBRA_PROFILE
	unsigned long long prof_iat;
	unsigned long long prof_iat_deep;
	unsigned long long prof_eat;
	unsigned long long prof_ssn;
	unsigned long long prof_fresh;
	unsigned long long prof_modules;
	unsigned long long prof_space;
#endif
} AH_SIGNALS;

#ifdef __cplusplus
extern "C" {
#endif

ah_u32 ah_check_iat(AH_SIGNALS *signals);
ah_u32 ah_check_ntdll(AH_SIGNALS *signals);
ah_u32 ah_check_modules(AH_SIGNALS *signals);
ah_u32 anti_hook_scan(AH_SIGNALS *signals);
ah_u32 anti_hook_scan_mask(AH_SIGNALS *signals, ah_u32 mask);

#ifdef __cplusplus
}
#endif

#endif
