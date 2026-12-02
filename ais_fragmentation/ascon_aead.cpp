/*
 * ASCON-AEAD128 — NIST SP 800-232 (Agustus 2025)
 * Mode: tag-only untuk autentikasi pesan AIS
 * Sumber: ascon/ascon-c main, crypto_aead/asconaead128/ref/
 * IV   : 0x00001000008C0001 (variant=1, PA=12, PB=8, rate=16)
 */

#include <stdint.h>
#include <string.h>
#include "ascon_aead.h"

typedef struct { uint64_t x[5]; } ascon_state_t;

// IV dari constants.h resmi: variant=1, PA=12, PB=8, rate=16
#define ASCON_128A_IV 0x00001000008C0001ULL

#define GETBYTE(x,i) ((uint8_t)((uint64_t)(x)>>(8*(i))))
#define SETBYTE(b,i) ((uint64_t)(b)<<(8*(i)))
#define PAD(i)       SETBYTE(0x01,i)
#define DSEP()       SETBYTE(0x80,7)

static inline uint64_t LOADBYTES(const uint8_t* b, int n) {
  uint64_t x = 0;
  for (int i = 0; i < n; i++) x |= SETBYTE(b[i], i);
  return x;
}
static inline void STOREBYTES(uint8_t* b, uint64_t x, int n) {
  for (int i = 0; i < n; i++) b[i] = GETBYTE(x, i);
}
static inline uint64_t CLEARBYTES(uint64_t x, int n) {
  for (int i = 0; i < n; i++) x &= ~SETBYTE(0xff, i);
  return x;
}
static inline uint64_t ROR(uint64_t x, int n) {
  return (x >> n) | (x << ((-n) & 63));
}

static inline void ROUND(ascon_state_t* s, uint8_t C) {
  ascon_state_t t;
  s->x[2] ^= C;
  s->x[0] ^= s->x[4]; s->x[4] ^= s->x[3]; s->x[2] ^= s->x[1];
  t.x[0]=s->x[0]^(~s->x[1]&s->x[2]);
  t.x[1]=s->x[1]^(~s->x[2]&s->x[3]);
  t.x[2]=s->x[2]^(~s->x[3]&s->x[4]);
  t.x[3]=s->x[3]^(~s->x[4]&s->x[0]);
  t.x[4]=s->x[4]^(~s->x[0]&s->x[1]);
  t.x[1]^=t.x[0]; t.x[0]^=t.x[4];
  t.x[3]^=t.x[2]; t.x[2]=~t.x[2];
  s->x[0]=t.x[0]^ROR(t.x[0],19)^ROR(t.x[0],28);
  s->x[1]=t.x[1]^ROR(t.x[1],61)^ROR(t.x[1],39);
  s->x[2]=t.x[2]^ROR(t.x[2], 1)^ROR(t.x[2], 6);
  s->x[3]=t.x[3]^ROR(t.x[3],10)^ROR(t.x[3],17);
  s->x[4]=t.x[4]^ROR(t.x[4], 7)^ROR(t.x[4],41);
}

static inline void P12(ascon_state_t* s) {
  ROUND(s,0xf0); ROUND(s,0xe1); ROUND(s,0xd2); ROUND(s,0xc3);
  ROUND(s,0xb4); ROUND(s,0xa5); ROUND(s,0x96); ROUND(s,0x87);
  ROUND(s,0x78); ROUND(s,0x69); ROUND(s,0x5a); ROUND(s,0x4b);
}
static inline void P8(ascon_state_t* s) {
  ROUND(s,0xb4); ROUND(s,0xa5); ROUND(s,0x96); ROUND(s,0x87);
  ROUND(s,0x78); ROUND(s,0x69); ROUND(s,0x5a); ROUND(s,0x4b);
}

void ascon_aead_tag(uint8_t*       tag_out,
                    const uint8_t* msg,
                    uint32_t       msg_len,
                    const uint8_t* key,
                    const uint8_t* nonce) {
  const uint64_t K0 = LOADBYTES(key,       8);
  const uint64_t K1 = LOADBYTES(key + 8,   8);
  const uint64_t N0 = LOADBYTES(nonce,     8);
  const uint64_t N1 = LOADBYTES(nonce + 8, 8);

  // Initialize
  ascon_state_t s;
  s.x[0]=ASCON_128A_IV;
  s.x[1]=K0; s.x[2]=K1;
  s.x[3]=N0; s.x[4]=N1;
  P12(&s);
  s.x[3]^=K0;
  s.x[4]^=K1;

  // Associated data kosong — domain separation langsung
  s.x[4]^=DSEP();

  // Absorb plaintext (rate=16 byte), ciphertext dibuang
  uint32_t mlen = msg_len;
  while (mlen >= 16) {
    s.x[0]^=LOADBYTES(msg,     8);
    s.x[1]^=LOADBYTES(msg + 8, 8);
    P8(&s);
    msg  += 16;
    mlen -= 16;
  }
  // Final block
  if (mlen >= 8) {
    s.x[0]^=LOADBYTES(msg,     8);
    s.x[1]^=LOADBYTES(msg + 8, mlen - 8);
    s.x[1]^=PAD(mlen - 8);
  } else {
    s.x[0]^=LOADBYTES(msg, mlen);
    s.x[0]^=PAD(mlen);
  }

  // Finalize
  s.x[2]^=K0; s.x[3]^=K1;
  P12(&s);
  s.x[3]^=K0; s.x[4]^=K1;

  // Tag = x[3] || x[4] (16 byte)
  STOREBYTES(tag_out,     s.x[3], 8);
  STOREBYTES(tag_out + 8, s.x[4], 8);
}

int ascon_aead_verify(const uint8_t* tag_expected,
                      const uint8_t* msg,
                      uint32_t       msg_len,
                      const uint8_t* key,
                      const uint8_t* nonce,
                      uint32_t       tag_len) {
  uint8_t tag_computed[ASCON_TAG_LEN];
  ascon_aead_tag(tag_computed, msg, msg_len, key, nonce);
  uint8_t diff = 0;
  for (uint32_t i = 0; i < tag_len; i++)
    diff |= tag_expected[i] ^ tag_computed[i];
  return (diff == 0) ? 1 : 0;
}
