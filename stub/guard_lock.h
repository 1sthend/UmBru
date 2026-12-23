 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
#ifndef GUARD_LOCK_H
#define GUARD_LOCK_H

#include <intrin.h>

#define GP_GUARDED 0
#define GP_DECRYPTING 1
#define GP_READY 2

typedef void (*GP_YIELD)(void);

typedef struct {
	volatile long state;      
	volatile long users;      
	volatile long waiters;    
	volatile long faults;     
	volatile long shared;     
	volatile long exec_seen;  
	volatile long rwx;        
	volatile long linger;     
} GUARD_PAGE;

 
static __inline void gp_pause(void)
{
#if defined(_M_IX86) || defined(_M_X64)
	_mm_pause();
#endif
}

static __inline long gp_cas(volatile long *slot, long value, long compare)
{
	return _InterlockedCompareExchange(slot, value, compare);
}

 
  
static __inline void gp_enter(GUARD_PAGE *p)
{
	if (_InterlockedIncrement(&p->users) > 1)
		p->shared = 1;
	_InterlockedIncrement(&p->faults);
}

/* W^X: a page is either writable or executable, never both.  Write faults
 * decrypt to RW and are re-encrypted after the single step; execute faults
 * decrypt to RX.  A page that was executed before is not promoted to RWX
 * just because it is written afterwards. */
#define GP_PROT_RW 0x04u
#define GP_PROT_RX 0x20u
static __inline unsigned long gp_want_prot(int exec)
{
	return exec ? GP_PROT_RX : GP_PROT_RW;
}

static __inline void gp_leave(GUARD_PAGE *p)
{
	_InterlockedDecrement(&p->users);
}

static __inline void gp_mark_exec(GUARD_PAGE *p)
{
	p->exec_seen = 1;
}

 
 
static __inline int gp_claim_decrypt(GUARD_PAGE *p, GP_YIELD yield)
{
	for (;;) {
		long s = p->state;
		if (s == GP_READY)
			return 1;
		if (s == GP_GUARDED) {
			if (gp_cas(&p->state, GP_DECRYPTING, GP_GUARDED) == GP_GUARDED)
				return 0;
			continue;
		}
		 
		 
		_InterlockedIncrement(&p->waiters);
		long spin = 0;
		while (p->state == GP_DECRYPTING) {
			gp_pause();
			if ((++spin & 0x3F) == 0)
				yield();
			if (spin > 0x400000) {
				_InterlockedDecrement(&p->waiters);
				return -1;
			}
		}
		_InterlockedDecrement(&p->waiters);
	}
}

 
 
static __inline void gp_publish_decrypted(GUARD_PAGE *p, int exec, int rwx)
{
	if (exec)
		p->exec_seen = 1;
	p->rwx = rwx ? 1 : 0;
	p->linger = 0;
	p->state = GP_READY;
}

 
static __inline void gp_abort_decrypt(GUARD_PAGE *p)
{
	p->state = GP_GUARDED;
}

 
 
static __inline int gp_claim_rearm(GUARD_PAGE *p)
{
	if (p->shared)
		return 0;
	if (p->state != GP_READY)
		return 0;
	if (p->users != 0)
		return 0;
	if (gp_cas(&p->state, GP_DECRYPTING, GP_READY) != GP_READY)
		return 0;
	 
	 
	 
	if (p->users != 0 || p->shared) {
		p->state = GP_READY;
		return 0;
	}
	return 1;
}

static __inline void gp_finish_rearm(GUARD_PAGE *p)
{
	p->faults = 0;
	p->linger = 0;
	p->state = GP_GUARDED;
}

static __inline void gp_abort_rearm(GUARD_PAGE *p)
{
	p->state = GP_READY;
}

#endif
