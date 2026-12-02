#ifndef ASCON_PRF_H
#define ASCON_PRF_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int crypto_prf(unsigned char* out, unsigned long long outlen,
               const unsigned char* in, unsigned long long inlen,
               const unsigned char* k);

#ifdef __cplusplus
}
#endif

#endif
