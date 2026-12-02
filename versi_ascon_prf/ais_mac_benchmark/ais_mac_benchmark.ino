/*
 * ============================================================
 * EKSPERIMEN 1 — AIS MAC Benchmark
 * Mengukur latensi ASCON-PRF vs HMAC-SHA256 vs AES-CMAC
 * Platform: ESP32-S3
 * ============================================================
 * Struktur folder:
 *   ais_mac_benchmark/
 *   ├── ais_mac_benchmark.ino
 *   ├── ascon_prf.h
 *   └── ascon_prf.cpp
 * ============================================================
 */

#include <Arduino.h>
#include "mbedtls/md.h"
#include "mbedtls/cmac.h"
#include "ascon_prf.h"

#define N_SAMPLES      200
#define AIS_MSG_LEN    21
#define MAC_OUTPUT_LEN 8
#define KEY_LEN        16

const uint8_t key[KEY_LEN] = {
  0x2B,0x7E,0x15,0x16,0x28,0xAE,0xD2,0xA6,
  0xAB,0xF7,0x15,0x88,0x09,0xCF,0x4F,0x3C
};

uint8_t ais_payload[AIS_MSG_LEN] = {
  0x01,0x00,
  0x00,0x12,0x3D,0x87,
  0x00,
  0x00,0x72,
  0x07,0x5B,0xCA,0x80,
  0x04,0xA3,0x7E,0x40,
  0x00,0xF0,
  0x00,0x5A
};

uint8_t mac_out[64];
uint8_t mac_ver[64];

struct BenchResult {
  const char* name;
  float gen_avg_us, gen_min_us, gen_max_us, ver_avg_us;
  uint32_t ram_bytes;
};
BenchResult results[3];

void print_sep() { Serial.println("------------------------------------------------------------"); }

void print_hex(const char* lbl, const uint8_t* d, size_t n) {
  Serial.print(lbl); Serial.print(": ");
  for (size_t i=0;i<n;i++){if(d[i]<0x10)Serial.print("0");Serial.print(d[i],HEX);Serial.print(" ");}
  Serial.println();
}

// ── ASCON-PRF ────────────────────────────────────────────────
BenchResult bench_ascon_prf() {
  BenchResult r; r.name="ASCON-PRF";
  uint64_t tg=0,tv=0; uint32_t mn=UINT32_MAX,mx=0; int ok=0;
  Serial.println("[ASCON-PRF] Mengukur...");
  for (int i=0;i<N_SAMPLES;i++) {
    ais_payload[AIS_MSG_LEN-1]=i&0xFF;
    uint32_t t0=micros();
    crypto_prf(mac_out,MAC_OUTPUT_LEN,ais_payload,AIS_MSG_LEN,key);
    uint32_t t1=micros();
    uint32_t el=t1-t0; tg+=el; if(el<mn)mn=el; if(el>mx)mx=el;
    uint32_t t2=micros();
    crypto_prf(mac_ver,MAC_OUTPUT_LEN,ais_payload,AIS_MSG_LEN,key);
    uint32_t t3=micros(); tv+=(t3-t2);
    bool m=true;
    for(int j=0;j<(int)MAC_OUTPUT_LEN;j++) if(mac_out[j]!=mac_ver[j]){m=false;break;}
    if(m)ok++;
  }
  r.gen_avg_us=(float)tg/N_SAMPLES; r.gen_min_us=mn;
  r.gen_max_us=mx; r.ver_avg_us=(float)tv/N_SAMPLES;
  r.ram_bytes=40+KEY_LEN+MAC_OUTPUT_LEN;
  Serial.printf("  Verify OK: %d/%d\n",ok,N_SAMPLES);
  print_hex("  MAC",mac_out,MAC_OUTPUT_LEN);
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
  print_hex("  MAC(trunc)",mac_out,MAC_OUTPUT_LEN);
  return r;
}

// ── AES-CMAC ─────────────────────────────────────────────────
BenchResult bench_aes_cmac() {
  BenchResult r; r.name="AES-CMAC";
  uint64_t tg=0,tv=0; uint32_t mn=UINT32_MAX,mx=0; int ok=0;
  Serial.println("[AES-CMAC] Mengukur...");
  uint8_t c1[16],c2[16];
  mbedtls_cipher_context_t ctx;
  const mbedtls_cipher_info_t* ci=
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
  print_hex("  MAC(trunc)",mac_out,MAC_OUTPUT_LEN);
  return r;
}

// ── Tabel hasil ──────────────────────────────────────────────
void print_table() {
  Serial.println();
  Serial.println("============================================================");
  Serial.println("  HASIL BENCHMARK — AIS MAC AUTHENTICATION");
  Serial.printf ("  Platform  : ESP32-S3 @ %d MHz\n", getCpuFrequencyMhz());
  Serial.printf ("  Sampel    : %d  |  Input: %d byte  |  MAC: %d byte\n",
                  N_SAMPLES, AIS_MSG_LEN, MAC_OUTPUT_LEN);
  Serial.println("============================================================");
  Serial.println("Algoritma      | Gen avg(us) |  Min  |  Max  | Ver avg | RAM(B)");
  Serial.println("---------------|-------------|-------|-------|---------|-------");
  for (int i=0;i<3;i++) {
    BenchResult& r=results[i];
    Serial.printf("%-14s | %11.1f | %5.1f | %5.1f | %7.1f | %6lu\n",
      r.name,r.gen_avg_us,r.gen_min_us,r.gen_max_us,r.ver_avg_us,r.ram_bytes);
  }
  int bits=MAC_OUTPUT_LEN*8, bpm=5;
  int nm=(bits+bpm-1)/bpm;
  Serial.println();
  Serial.println("  FRAGMENTASI (spare 3b + maneuver 2b = 5 bit/pesan)");
  Serial.printf ("  %d bit / %d bpm = %d pesan/epoch | overhead %.2f%%\n",
    bits,bpm,nm,(float)bpm/168.0f*100.0f);
  float iv[]={2.0f,10.0f,180.0f};
  const char* cl[]={"Class A >23kn","Class A normal","Class B"};
  for (int i=0;i<3;i++){
    float t=iv[i]*nm;
    Serial.printf("  %-14s: %dx%.0fs=%.0fs(%.1fmn) [%s]\n",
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
  print_sep(); results[0]=bench_ascon_prf();
  print_sep(); results[1]=bench_hmac_sha256();
  print_sep(); results[2]=bench_aes_cmac();
  print_sep(); print_table();
  Serial.println("\nEksperimen 1 selesai.");
}

void loop() { delay(10000); }
