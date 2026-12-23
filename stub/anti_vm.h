 
 
 
 
 
 

#pragma once

 
#define ANTI_VM_THRESHOLD 10
#define ANTI_VM_MIN_FAMILIES 2

typedef unsigned int anti_vm_u32;

 
 
enum {
	ANTI_VM_FAM_CPUID = 0,
	ANTI_VM_FAM_FIRMWARE,
	ANTI_VM_FAM_REGISTRY,
	ANTI_VM_FAM_SERVICE,
	ANTI_VM_FAM_SANDBOX_DLL,
	ANTI_VM_FAM_MAC,
	ANTI_VM_FAM_DISK_GPU,
	ANTI_VM_FAM_HW_SIZE,
	ANTI_VM_FAM_UPTIME,
	ANTI_VM_FAM_INTERACTION,
	ANTI_VM_FAM_SCREEN,
	ANTI_VM_FAM_COUNT
};

 
enum {
	ANTI_VM_HV_NONE = 0,
	ANTI_VM_HV_VMWARE = 1u << 0,
	ANTI_VM_HV_VBOX = 1u << 1,
	ANTI_VM_HV_KVM = 1u << 2,
	ANTI_VM_HV_TCG = 1u << 3,
	ANTI_VM_HV_MICROSOFT = 1u << 4,
	ANTI_VM_HV_XEN = 1u << 5,
	ANTI_VM_HV_PARALLELS = 1u << 6,
	ANTI_VM_HV_CITRIX = 1u << 7,
	ANTI_VM_HV_VDI = 1u << 8
};

 
enum {
	ANTI_VM_FLAG_HYPERVISOR = 1u << 0,  
	ANTI_VM_FLAG_HV_GUEST_KEY = 1u << 1,  
	ANTI_VM_FLAG_FIRMWARE_VM = 1u << 2,  
	ANTI_VM_FLAG_HV_INTERFACE = 1u << 3,
	ANTI_VM_FLAG_LOG_ONLY = 1u << 4,
	ANTI_VM_FLAG_VDI = 1u << 5
};

typedef struct {
	anti_vm_u32 score;                     
	anti_vm_u32 families;                  
	anti_vm_u32 family[ANTI_VM_FAM_COUNT];  
	anti_vm_u32 hard;                      
	anti_vm_u32 whitelisted;               
	anti_vm_u32 hv_vendor;                 
	anti_vm_u32 flags;                     
} ANTI_VM_RESULT;

 
typedef int (*ANTI_VM_WHITELIST_HOOK)(const ANTI_VM_RESULT *result);
 
typedef void (*ANTI_VM_LOG_HOOK)(const ANTI_VM_RESULT *result);

 
anti_vm_u32 anti_vm_score(ANTI_VM_RESULT *out);

 
 
int anti_vm_should_act(void);

void anti_vm_set_log_only(int on);
int anti_vm_get_log_only(void);

void anti_vm_set_whitelist_hook(ANTI_VM_WHITELIST_HOOK hook);
void anti_vm_set_log_hook(ANTI_VM_LOG_HOOK hook);
