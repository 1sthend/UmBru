 
 
 
 
 
 
 

#ifndef ANTI_HOOK_H
#define ANTI_HOOK_H

typedef unsigned int ah_u32;

#define AH_WEIGHT_IAT 2
#define AH_WEIGHT_SSN 2
#define AH_WEIGHT_PROLOGUE 1
#define AH_WEIGHT_PRIVATE_MODULE 1
#define AH_SIGNAL_CAP 16  

 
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
	ah_u32 notes;           
	ah_u32 score;           
} AH_SIGNALS;

#ifdef __cplusplus
extern "C" {
#endif

ah_u32 ah_check_iat(AH_SIGNALS *signals);
ah_u32 ah_check_ntdll(AH_SIGNALS *signals);
ah_u32 ah_check_modules(AH_SIGNALS *signals);
ah_u32 anti_hook_scan(AH_SIGNALS *signals);

#ifdef __cplusplus
}
#endif

#endif
