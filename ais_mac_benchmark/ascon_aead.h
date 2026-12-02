#ifndef ASCON_AEAD_H
#define ASCON_AEAD_H

#include <stdint.h>

// ASCON-AEAD128 — NIST SP 800-232 (Agustus 2025)
// Mode: tag-only untuk autentikasi pesan AIS
#define ASCON_KEY_LEN    16
#define ASCON_NONCE_LEN  16
#define ASCON_TAG_LEN    16
#define ASCON_TAG_TRUNC   8

#ifdef __cplusplus
extern "C" {
#endif

void ascon_aead_tag(uint8_t*       tag_out,
                    const uint8_t* msg,
                    uint32_t       msg_len,
                    const uint8_t* key,
                    const uint8_t* nonce);

int ascon_aead_verify(const uint8_t* tag_expected,
                      const uint8_t* msg,
                      uint32_t       msg_len,
                      const uint8_t* key,
                      const uint8_t* nonce,
                      uint32_t       tag_len);

#ifdef __cplusplus
}
#endif
#endif
