#ifndef UMBRA_INTEGRITY_H
#define UMBRA_INTEGRITY_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define NXIC_VERSION 2
#define NXIC_KEY_SIZE 32
#define NXIC_TAG_SIZE 32

typedef struct {
	char magic[4];  
	u16 version;    
	u16 reserved;   
	u32 count;      
	u8 key[32];     
} NXIC_HEADER;     

typedef struct {
	u32 rva;            
	u32 size;           
	u8 tag[32];         
} NXIC_RECORD;          

#define NXIC_HEADER_SIZE 44
#define NXIC_RECORD_SIZE 40

/* High bit of NXIC_RECORD.size: the expected hash is not baked into the
 * table.  integrity_arm() snapshots the region as it is at arm time (the
 * IAT has just been resolved by the stub) and integrity_check() compares
 * against that snapshot.  Region sizes are far below the flag. */
#define NXIC_REC_DYNAMIC 0x80000000u
#define NXIC_SIZE_MASK 0x7FFFFFFFu
#define NXIC_MAX_DYNAMIC 8

#ifdef __cplusplus
extern "C" {
#endif

  
u32 integrity_tag(const u8 *data, u32 size, const u8 key[32], u8 out[32]);

  
typedef struct {
	const u8 *table;
	u32 table_size;
	u32 dynamic[NXIC_MAX_DYNAMIC]; /* snapshots of NXIC_REC_DYNAMIC records */
} NXIC_CTX;

  
  
  
void integrity_arm(NXIC_CTX *ctx, const u8 *table, u32 table_size);

  
  
int integrity_check(NXIC_CTX *ctx);

#ifdef __cplusplus
}
#endif

#endif  
