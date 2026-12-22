 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#ifndef UMBRA_INTEGRITY_H
#define UMBRA_INTEGRITY_H

 
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define NXIC_VERSION 1

 
#define NXIC_M0 'N'
#define NXIC_M1 'X'
#define NXIC_M2 'I'
#define NXIC_M3 'C'

typedef struct {
	char magic[4];  
	u16 version;    
	u16 reserved;   
	u32 count;      
	u32 seed;       
} NXIC_HEADER;      

typedef struct {
	u32 rva;            
	u32 size;           
	u32 expected_hash;  
} NXIC_RECORD;          

#define NXIC_HEADER_SIZE 16
#define NXIC_RECORD_SIZE 12

#ifdef __cplusplus
extern "C" {
#endif

 
 
u32 integrity_crc32(const u8 *data, u32 size, u32 seed);

 
u32 integrity_xxh32(const u8 *data, u32 size, u32 seed);

 
 
u32 integrity_hash_region(const u8 *data, u32 size, u32 seed);

 
 
typedef struct {
	const u8 *table;
	u32 table_size;
} NXIC_CTX;

 
 
 
void integrity_arm(NXIC_CTX *ctx, const u8 *table, u32 table_size);

 
 
int integrity_check(NXIC_CTX *ctx);

#ifdef __cplusplus
}
#endif

#endif  
