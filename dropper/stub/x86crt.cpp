 
 
 
 
 
#if defined(_M_X64) || defined(_M_AMD64)
#error x86-only helper object
#endif

 
extern "C" __declspec(naked) void _aullshr()
{
	__asm {
		cmp cl, 64
		jae zero
		cmp cl, 32
		jb small
		mov eax, edx
		xor edx, edx
		sub cl, 32
	small:
		shrd eax, edx, cl
		shr edx, cl
		ret
	zero:
		xor eax, eax
		xor edx, edx
		ret
	}
}

 
 
 
extern "C" __declspec(naked) void _allmul()
{
	__asm {
		mov  eax, [esp + 8]    ; a_lo
		mov  ecx, [esp + 16]   ; b_hi
		or   ecx, eax
		mov  ecx, [esp + 12]   ; b_lo
		jne  general
		mov  eax, [esp + 4]    ; a_hi
		mul  ecx
		ret  16
	general:
		push ebx
		mul  ecx         ; a_lo * b_lo
		mov  ebx, eax
		mov  eax, [esp + 8]    ; a_hi
		mul  dword ptr [esp + 20]   ; b_hi
		add  ebx, eax
		mov  eax, [esp + 8]    ; a_hi
		mul  ecx         ; a_hi * b_lo
		add  edx, ebx
		pop  ebx
		ret  16
	}
}

 
extern "C" __declspec(naked) void _allshl()
{
	__asm {
		cmp cl, 64
		jae zero
		cmp cl, 32
		jb small
		mov edx, eax
		xor eax, eax
		sub cl, 32
	small:
		shld edx, eax, cl
		shl eax, cl
		ret
	zero:
		xor eax, eax
		xor edx, edx
		ret
	}
}

 
 
 
extern "C" __declspec(naked) void _chkstk()
{
	__asm {
		push ecx
		lea  ecx, [esp + 4]
		sub  ecx, eax
		sbb  eax, eax
		not  eax
		and  ecx, eax
		mov  eax, esp
		and  eax, 0FFFFF000h
	cmp_loop:
		cmp  ecx, eax
		jb   probe
		mov  eax, ecx
		pop  ecx
		xchg eax, esp
		mov  eax, [eax]
		mov  [esp], eax
		ret
	probe:
		sub  eax, 1000h
		test dword ptr [eax], eax
		jmp  cmp_loop
	}
}

 
 
extern "C" unsigned __int64 aulldiv_impl(unsigned __int64 a, unsigned __int64 b)
{
	unsigned int al = (unsigned int)a;
	unsigned int ah = (unsigned int)(a >> 32);
	unsigned int bl = (unsigned int)b;
	unsigned int bh = (unsigned int)(b >> 32);
	if (!bh && !bl)
		return 0xFFFFFFFFFFFFFFFFull;
	unsigned int ql = 0, qh = 0, rl = 0, rh = 0;
	for (int i = 63; i >= 0; i--) {
		unsigned int bit = (i >= 32) ? ((ah >> (i - 32)) & 1u)
		                            : ((al >> i) & 1u);
		rh = (rh << 1) | (rl >> 31);
		rl = (rl << 1) | bit;
		if (rh > bh || (rh == bh && rl >= bl)) {
			unsigned int borrow = rl < bl;
			rl -= bl;
			rh = rh - bh - borrow;
			if (i >= 32)
				qh |= 1u << (i - 32);
			else
				ql |= 1u << i;
		}
	}
	return ((unsigned __int64)qh << 32) | ql;
}

 
 
 
extern "C" __declspec(naked) void _aulldiv()
{
	__asm {
		push dword ptr [esp + 16] ; b_hi
		push dword ptr [esp + 16] ; b_lo
		push dword ptr [esp + 16] ; a_hi
		push dword ptr [esp + 16] ; a_lo
		call aulldiv_impl
		add  esp, 16
		ret  16
	}
}
