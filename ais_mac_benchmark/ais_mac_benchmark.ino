/*
 * EKSPERIMEN 1 — AIS MAC Benchmark
 * Algoritma: ASCON-AEAD128 (NIST SP 800-232) vs HMAC-SHA256 vs AES-CMAC
 * Platform : ESP32-S3
 *
 * Struktur folder:
 *   ais_mac_benchmark/
 *   ├── ais_mac_benchmark.ino
 *   ├── ascon_aead.h
 *   └── ascon_aead.cpp
 */

#include <Arduino.h>
#include "mbedtls/md.h"
#include "mbedtls/cmac.h"
#include "ascon_aead.h"

#define N_SAMPLES      200
#define AIS_MSG_LEN    21     // 168 bit = 21 byte (AIS Type 1)
#define MAC_OUTPUT_LEN 8      // 64 bit — 8 byte pertama dari tag 16 byte
#define KEY_LEN        16

// Kunci 128-bit (dari KDC berbasis MMSI)
const uint8_t key[KEY_LEN] = {
  0x2B,0x7E,0x15,0x16,0x28,0xAE,0xD2,0xA6,
  0xAB,0xF7,0x15,0x88,0x09,0xCF,0x4F,0x3C
};

// Payload AIS Type 1 — simulasi kapal di Tg. Priok
uint8_t ais_payload[AIS_MSG_LEN] = {
  0x01,0x00,
  0x00,0x12,0x3D,0x87,  // MMSI: 1228679
  0x00,
  0x00,0x72,            // SOG: 11.4 knot
  0x07,0x5B,0xCA,0x80,  // Longitude: 106.827E
  0x04,0xA3,0x7E,0x40,  // Latitude: 6.104S
  0x00,0xF0,            // COG
  0x00,0x5A             // Heading
};

// Nonce: MMSI (4 byte) + timestamp AIS (1 byte) + padding
// Unik per epoch, tidak perlu rahasia
uint8_t nonce[ASCON_NONCE_LEN];

uint8_t mac_out[ASCON_TAG_LEN];   // 16 byte tag penuh
uint8_t mac_ver[ASCON_TAG_LEN];

struct BenchResult {
  const char* name;
  float gen_avg_us, gen_min_us, gen_max_us, ver_avg_us;
  uint32_t ram_bytes;
};
BenchResult results[3];

// Buat nonce dari MMSI + iterasi
void make_nonce(uint8_t* n, int iter) {
  memcpy(n, &ais_payload[2], 4);   // MMSI
  n[4] = iter & 0xFF;              // variasi per epoch
  memset(n + 5, 0, 11);
}

void print_sep() { Serial.println("------------------------------------------------------------"); }

void print_hex(const char* lbl, const uint8_t* d, size_t n) {
  Serial.print(lbl); Serial.print(": ");
  for (size_t i=0;i<n;i++){if(d[i]<0x10)Serial.print("0");Serial.print(d[i],HEX);Serial.print(" ");}
  Serial.println();
}

// ── ASCON-AEAD128 (tag-only) ─────────────────────────────────
BenchResult bench_ascon_aead() {
  BenchResult r; r.name = "ASCON-AEAD128";
  uint64_t tg=0,tv=0; uint32_t mn=UINT32_MAX,mx=0; int ok=0;
  Serial.println("[ASCON-AEAD128] Mengukur...");

  for (int i=0;i<N_SAMPLES;i++) {
    ais_payload[AIS_MSG_LEN-1] = i & 0xFF;
    make_nonce(nonce, i);

    // Generate tag
    uint32_t t0 = micros();
    ascon_aead_tag(mac_out, ais_payload, AIS_MSG_LEN, key, nonce);
    uint32_t t1 = micros();
    uint32_t el = t1-t0; tg+=el; if(el<mn)mn=el; if(el>mx)mx=el;

    // Verify (generate ulang lalu bandingkan 8 byte pertama)
    uint32_t t2 = micros();
    int v = ascon_aead_verify(mac_out, ais_payload, AIS_MSG_LEN, key, nonce, MAC_OUTPUT_LEN);
    uint32_t t3 = micros();
    tv += (t3-t2);
    if(v) ok++;
  }

  r.gen_avg_us=(float)tg/N_SAMPLES; r.gen_min_us=mn;
  r.gen_max_us=mx; r.ver_avg_us=(float)tv/N_SAMPLES;
  r.ram_bytes = sizeof(ascon_state_t) + KEY_LEN + ASCON_TAG_LEN;
  Serial.printf("  Verify OK: %d/%d\n", ok, N_SAMPLES);
  print_hex("  Tag (8 byte trunc)", mac_out, MAC_OUTPUT_LEN);
  return r;
}

// ── HMAC-SHA256 ──────────────────────────────────────────────
BenchResult bench_hmac_sha256() {
  BenchResult r; r.name="HMAC-SHA256";
  uint64_t tg=0,tv=0; uint32_t mn=UINT32_MAX,mx=0; int ok=0;
  Serial.println("[HMAC-SHA256] Mengukur...");
  uint8_t h1[32],h2[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx,mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),1);
  for (int i=0;i<N_SAMPLES;i++) {
    ais_payload[AIS_MSG_LEN-1]=i&0xFF;
    uint32_t t0=micros();
    mbedtls_md_hmac_starts(&ctx,key,KEY_LEN);
    mbedtls_md_hmac_update(&ctx,ais_payload,AIS_MSG_LEN);
    mbedtls_md_hmac_finish(&ctx,h1);
    uint32_t t1=micros();
    uint32_t el=t1-t0; tg+=el; if(el<mn)mn=el; if(el>mx)mx=el;
    uint32_t t2=micros();
    mbedtls_md_hmac_starts(&ctx,key,KEY_LEN);
    mbedtls_md_hmac_update(&ctx,ais_payload,AIS_MSG_LEN);
    mbedtls_md_hmac_finish(&ctx,h2);
    uint32_t t3=micros(); tv+=(t3-t2);
    if(memcmp(h1,h2,MAC_OUTPUT_LEN)==0)ok++;
  }
  mbedtls_md_free(&ctx);
  r.gen_avg_us=(float)tg/N_SAMPLES; r.gen_min_us=mn;
  r.gen_max_us=mx; r.ver_avg_us=(float)tv/N_SAMPLES;
  r.ram_bytes=sizeof(mbedtls_md_context_t)+KEY_LEN+32;
  Serial.printf("  Verify OK: %d/%d\n",ok,N_SAMPLES);
  memcpy(mac_out,h1,MAC_OUTPUT_LEN);
  print_hex("  MAC (trunc)",mac_out,MAC_OUTPUT_LEN);
  return r;
}

// ── AES-CMAC ─────────────────────────────────────────────────
BenchResult bench_aes_cmac() {
  BenchResult r; r.name="AES-CMAC";
  uint64_t tg=0,tv=0; uint32_t mn=UINT32_MAX,mx=0; int ok=0;
  Serial.println("[AES-CMAC] Mengukur...");
  uint8_t c1[16],c2[16];
  mbedtls_cipher_context_t ctx;
  const mbedtls_cipher_info_t* ci =
    mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
  mbedtls_cipher_init(&ctx);
  mbedtls_cipher_setup(&ctx,ci);
  mbedtls_cipher_cmac_starts(&ctx,key,128);
  for (int i=0;i<N_SAMPLES;i++) {
    ais_payload[AIS_MSG_LEN-1]=i&0xFF;
    uint32_t t0=micros();
    mbedtls_cipher_cmac_reset(&ctx);
    mbedtls_cipher_cmac_update(&ctx,ais_payload,AIS_MSG_LEN);
    mbedtls_cipher_cmac_finish(&ctx,c1);
    uint32_t t1=micros();
    uint32_t el=t1-t0; tg+=el; if(el<mn)mn=el; if(el>mx)mx=el;
    uint32_t t2=micros();
    mbedtls_cipher_cmac_reset(&ctx);
    mbedtls_cipher_cmac_update(&ctx,ais_payload,AIS_MSG_LEN);
    mbedtls_cipher_cmac_finish(&ctx,c2);
    uint32_t t3=micros(); tv+=(t3-t2);
    if(memcmp(c1,c2,MAC_OUTPUT_LEN)==0)ok++;
  }
  mbedtls_cipher_free(&ctx);
  r.gen_avg_us=(float)tg/N_SAMPLES; r.gen_min_us=mn;
  r.gen_max_us=mx; r.ver_avg_us=(float)tv/N_SAMPLES;
  r.ram_bytes=sizeof(mbedtls_cipher_context_t)+KEY_LEN+16;
  Serial.printf("  Verify OK: %d/%d\n",ok,N_SAMPLES);
  memcpy(mac_out,c1,MAC_OUTPUT_LEN);
  print_hex("  MAC (trunc)",mac_out,MAC_OUTPUT_LEN);
  return r;
}

// ── Tabel hasil ──────────────────────────────────────────────
void print_table() {
  Serial.println();
  Serial.println("============================================================");
  Serial.println("  HASIL BENCHMARK — AIS MAC AUTHENTICATION");
  Serial.printf ("  Platform  : ESP32-S3 @ %d MHz\n", getCpuFrequencyMhz());
  Serial.printf ("  Sampel    : %d | Input: %d byte | Tag: %d byte\n",
                  N_SAMPLES, AIS_MSG_LEN, MAC_OUTPUT_LEN);
  Serial.println("  Catatan   : ASCON-AEAD128 menggunakan 8 byte pertama dari");
  Serial.println("              tag 16 byte (tag-only mode, ciphertext dibuang)");
  Serial.println("============================================================");
  Serial.println("Algoritma      | Gen avg(us) |  Min  |  Max  | Ver avg | RAM(B)");
  Serial.println("---------------|-------------|-------|-------|---------|-------");
  for (int i=0;i<3;i++) {
    BenchResult& r=results[i];
    Serial.printf("%-14s | %11.1f | %5.1f | %5.1f | %7.1f | %6lu\n",
      r.name,r.gen_avg_us,r.gen_min_us,r.gen_max_us,r.ver_avg_us,r.ram_bytes);
  }

  int bits = MAC_OUTPUT_LEN * 8;  // 64 bit
  int bpm  = 5;                    // spare 3b + maneuver 2b
  int nm   = (bits + bpm - 1) / bpm;
  Serial.println();
  Serial.println("  FRAGMENTASI (spare 3b + maneuver 2b = 5 bit/pesan)");
  Serial.printf ("  %d bit / %d bpm = %d pesan/epoch | overhead %.2f%%\n",
    bits, bpm, nm, (float)bpm/168.0f*100.0f);
  float iv[]={2.0f,10.0f,180.0f};
  const char* cl[]={"Class A >23kn","Class A normal","Class B"};
  for (int i=0;i<3;i++){
    float t=iv[i]*nm;
    Serial.printf("  %-14s: %dx%.0fs = %.0fs (%.1f mnt) [%s]\n",
      cl[i],nm,iv[i],t,t/60.0f,t<120?"FEASIBLE":"TIDAK FEASIBLE");
  }
  Serial.println("============================================================");
}

void setup() {
  Serial.begin(115200);
  delay(2000);
  Serial.printf("\nESP32-S3 | CPU:%dMHz | Flash:%dMB | PSRAM:%s\n\n",
    getCpuFrequencyMhz(),
    (int)(ESP.getFlashChipSize()/(1024*1024)),
    psramFound()?"Ada":"Tidak");

  print_sep(); results[0] = bench_ascon_aead();
  print_sep(); results[1] = bench_hmac_sha256();
  print_sep(); results[2] = bench_aes_cmac();
  print_sep(); print_table();
  Serial.println("\nEksperimen 1 selesai.");
}

void loop() { delay(10000); }
