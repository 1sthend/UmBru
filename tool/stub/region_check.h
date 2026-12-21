 
 
 
 
 
 
 
 
 
 
 
 
 
 
 

#ifndef REGION_CHECK_H
#define REGION_CHECK_H

#define REGION_THRESHOLD 15
#define REGION_MAX_SCORE 41

#define REGION_REC_RAW(v) ((v) & 0xFFu)
#define REGION_REC_EFFECTIVE(v) (((v) >> 8) & 0xFFu)
#define REGION_REC_USER_HITS(v) (((v) >> 16) & 0xFu)
#define REGION_REC_INSTALL_LANG (1u << 20)
#define REGION_REC_CAPPED (1u << 21)
#define REGION_REC_VALID (1u << 22)
#define REGION_REC_KOREA (1u << 23)

#ifdef __cplusplus
extern "C" {
#endif
unsigned region_check(void);
#ifdef __cplusplus
}
#endif

#endif  
