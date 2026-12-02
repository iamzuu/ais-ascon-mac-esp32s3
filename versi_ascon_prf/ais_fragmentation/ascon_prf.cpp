#include <stdint.h>
#include "ascon_prf.h"

typedef struct { uint64_t x[5]; } ascon_state_t;

#define GETBYTE(x,i) ((uint8_t)((uint64_t)(x)>>(8*(i))))
#define SETBYTE(b,i) ((uint64_t)(b)<<(8*(i)))
#define PAD(i)       SETBYTE(0x01,i)
#define DSEP()       SETBYTE(0x80,7)
#define ROR(x,n)     (((x)>>(n))|((x)<<(64-(n))))

static inline uint64_t LOADBYTES(const uint8_t* b, int n) {
  uint64_t x = 0;
  for (int i = 0; i < n; i++) x |= SETBYTE(b[i], i);
  return x;
}
static inline void STOREBYTES(uint8_t* b, uint64_t x, int n) {
  for (int i = 0; i < n; i++) b[i] = GETBYTE(x, i);
}

static inline void ROUND(ascon_state_t* s, uint8_t C) {
  s->x[2] ^= C;
  s->x[0] ^= s->x[4]; s->x[4] ^= s->x[3]; s->x[2] ^= s->x[1];
  uint64_t t0=s->x[0],t1=s->x[1],t2=s->x[2],t3=s->x[3],t4=s->x[4];
  s->x[0]=t0^(~t1&t2); s->x[1]=t1^(~t2&t3);
  s->x[2]=t2^(~t3&t4); s->x[3]=t3^(~t4&t0); s->x[4]=t4^(~t0&t1);
  s->x[1]^=s->x[0]; s->x[0]^=s->x[4];
  s->x[3]^=s->x[2]; s->x[2]=~s->x[2];
  s->x[0]^=ROR(s->x[0],19)^ROR(s->x[0],28);
  s->x[1]^=ROR(s->x[1],61)^ROR(s->x[1],39);
  s->x[2]^=ROR(s->x[2], 1)^ROR(s->x[2], 6);
  s->x[3]^=ROR(s->x[3],10)^ROR(s->x[3],17);
  s->x[4]^=ROR(s->x[4], 7)^ROR(s->x[4],41);
}

static inline void P12(ascon_state_t* s) {
  ROUND(s,0xf0); ROUND(s,0xe1); ROUND(s,0xd2); ROUND(s,0xc3);
  ROUND(s,0xb4); ROUND(s,0xa5); ROUND(s,0x96); ROUND(s,0x87);
  ROUND(s,0x78); ROUND(s,0x69); ROUND(s,0x5a); ROUND(s,0x4b);
}

#define ASCON_PRF_IV ((uint64_t)0x80808c0000000000ULL)

int crypto_prf(unsigned char* out, unsigned long long outlen,
               const unsigned char* in, unsigned long long inlen,
               const unsigned char* k) {
  ascon_state_t s;
  s.x[0]=ASCON_PRF_IV;
  s.x[1]=LOADBYTES(k,8);
  s.x[2]=LOADBYTES(k+8,8);
  s.x[3]=0; s.x[4]=0;
  P12(&s);

  int i=0;
  while (inlen>=8) {
    ((uint64_t*)s.x)[i]^=LOADBYTES(in,8);
    if(++i==4){i=0;P12(&s);}
    in+=8; inlen-=8;
  }
  ((uint64_t*)s.x)[i]^=LOADBYTES(in,inlen);
  ((uint64_t*)s.x)[i]^=PAD(inlen);
  s.x[4]^=DSEP();

  P12(&s);
  i=0;
  while (outlen>8) {
    STOREBYTES(out,((uint64_t*)s.x)[i],8);
    if(++i==2){i=0;P12(&s);}
    out+=8; outlen-=8;
  }
  STOREBYTES(out,((uint64_t*)s.x)[i],outlen);
  return 0;
}
