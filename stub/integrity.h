#ifndef UMBRA_INTEGRITY_H
#define UMBRA_INTEGRITY_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define NXIC_VERSION 3
#define NXIC_KEY_SIZE 32
#define NXIC_TAG_SIZE 32

typedef struct {
	char magic[4];  
	u16 version;    
	u16 reserved;   
	u32 count;      
	u8 key[32];     
	u8 tag[32];     /* header self-hash (HMAC over magic..count, keyed) */
} NXIC_HEADER;     

typedef struct {
	u32 rva;            
	u32 size;           
	u8 tag[32];         
} NXIC_RECORD;          

#define NXIC_HEADER_SIZE 76
#define NXIC_RECORD_SIZE 40

#ifdef __cplusplus
extern "C" {
#endif

  
u32 integrity_tag(const u8 *data, u32 size, const u8 key[32], u8 out[32]);

  
typedef struct {
	const u8 *table;
	u32 table_size;
	u8 required;  /* NXIC belongs to this build: absent/invalid is fatal */
} NXIC_CTX;

  
  
  
int integrity_arm(NXIC_CTX *ctx, const u8 *table, u32 table_size);

  
  
int integrity_check(NXIC_CTX *ctx);

#ifdef __cplusplus
}
#endif

#endif  
