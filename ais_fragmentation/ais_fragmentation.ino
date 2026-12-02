/*
 * EKSPERIMEN 2 — AIS MAC Fragmentation
 * Algoritma: ASCON-AEAD128 (NIST SP 800-232, tag-only)
 * Platform : ESP32-S3
 *
 * Struktur folder:
 *   ais_fragmentation/
 *   ├── ais_fragmentation.ino
 *   ├── ascon_aead.h
 *   └── ascon_aead.cpp
 */

#include <Arduino.h>
#include "ascon_aead.h"

#define N_SAMPLES     200
#define AIS_MSG_LEN   21
#define MAC_BITS      64     // 8 byte pertama dari tag 16 byte
#define BITS_PER_MSG  5      // spare 3b + maneuver 2b
#define N_MSGS        13     // ceil(64/5)
#define KEY_LEN       16

// Posisi field dalam byte 17 pesan AIS Type 1
#define FIELD_BYTE      17
#define SPARE_MASK      0x70   // bit 6,5,4
#define SPARE_SHIFT     4
#define MANEUVER_MASK   0x0C   // bit 3,2
#define MANEUVER_SHIFT  2

const uint8_t key[KEY_LEN] = {
  0x2B,0x7E,0x15,0x16,0x28,0xAE,0xD2,0xA6,
  0xAB,0xF7,0x15,0x88,0x09,0xCF,0x4F,0x3C
};

const uint8_t ais_template[AIS_MSG_LEN] = {
  0x01,0x00,
  0x00,0x12,0x3D,0x87,
  0x00,
  0x00,0x72,
  0x07,0x5B,0xCA,0x80,
  0x04,0xA3,0x7E,0x40,
  0x00,0xF0,
  0x00,0x5A
};

uint8_t tag_full[ASCON_TAG_LEN];   // tag 16 byte dari AEAD
uint8_t mac_8[8];                   // 8 byte pertama (yang difragmentasi)
uint8_t tx_msgs[N_MSGS][AIS_MSG_LEN];
uint8_t rx_msgs[N_MSGS][AIS_MSG_LEN];
uint8_t mac_reconstructed[8];

// Buat nonce dari MMSI + epoch
void make_nonce(uint8_t* n, const uint8_t* payload, int epoch) {
  memcpy(n, &payload[2], 4);
  n[4] = epoch & 0xFF;
  memset(n + 5, 0, 11);
}

// Sisipkan 5-bit chunk ke byte 17
void insert_chunk(uint8_t* msg, uint8_t chunk) {
  msg[FIELD_BYTE] &= ~(SPARE_MASK | MANEUVER_MASK);
  msg[FIELD_BYTE] |= ((chunk >> 2) & 0x07) << SPARE_SHIFT;
  msg[FIELD_BYTE] |= (chunk & 0x03) << MANEUVER_SHIFT;
}

// Ekstrak 5-bit chunk dari byte 17
uint8_t extract_chunk(const uint8_t* msg) {
  uint8_t sp = (msg[FIELD_BYTE] & SPARE_MASK)    >> SPARE_SHIFT;
  uint8_t mn = (msg[FIELD_BYTE] & MANEUVER_MASK) >> MANEUVER_SHIFT;
  return (sp << 2) | mn;
}

// Fragmentasi 8 byte MAC → 13 pesan
void fragment_and_insert(const uint8_t* mac8,
                          uint8_t msgs[][AIS_MSG_LEN],
                          const uint8_t* tmpl) {
  for (int i = 0; i < N_MSGS; i++) {
    memcpy(msgs[i], tmpl, AIS_MSG_LEN);
    uint8_t chunk = 0;
    for (int b = 0; b < BITS_PER_MSG; b++) {
      int abs_bit = i * BITS_PER_MSG + b;
      if (abs_bit < MAC_BITS) {
        int byte_idx = abs_bit / 8;
        int bit_pos  = 7 - (abs_bit % 8);
        uint8_t bit  = (mac8[byte_idx] >> bit_pos) & 0x01;
        chunk |= (bit << (BITS_PER_MSG - 1 - b));
      }
    }
    insert_chunk(msgs[i], chunk);
  }
}

// Rekonstruksi 8 byte MAC dari 13 pesan
void reconstruct_mac(const uint8_t msgs[][AIS_MSG_LEN], uint8_t* mac_out) {
  memset(mac_out, 0, 8);
  for (int i = 0; i < N_MSGS; i++) {
    uint8_t chunk = extract_chunk(msgs[i]);
    for (int b = 0; b < BITS_PER_MSG; b++) {
      int abs_bit = i * BITS_PER_MSG + b;
      if (abs_bit < MAC_BITS) {
        int byte_idx = abs_bit / 8;
        int bit_pos  = 7 - (abs_bit % 8);
        uint8_t bit  = (chunk >> (BITS_PER_MSG - 1 - b)) & 0x01;
        if (bit) mac_out[byte_idx] |=  (1 << bit_pos);
        else     mac_out[byte_idx] &= ~(1 << bit_pos);
      }
    }
  }
}

// Cek backward compatibility
bool check_compat(const uint8_t* orig, const uint8_t* mod) {
  for (int i = 0; i < AIS_MSG_LEN; i++) {
    if (i == FIELD_BYTE) continue;
    if (orig[i] != mod[i]) return false;
  }
  return true;
}

void print_sep() { Serial.println("------------------------------------------------------------"); }
void print_hex(const char* lbl, const uint8_t* d, size_t n) {
  Serial.print(lbl); Serial.print(": ");
  for (size_t i=0;i<n;i++){if(d[i]<0x10)Serial.print("0");Serial.print(d[i],HEX);Serial.print(" ");}
  Serial.println();
}

void run_experiment() {
  uint64_t t_insert=0, t_recon=0, t_verify=0;
  uint32_t t_ins_min=UINT32_MAX, t_ins_max=0;
  uint32_t t_rec_min=UINT32_MAX, t_rec_max=0;
  int recon_ok=0, compat_ok=0, spoof_detected=0;

  Serial.printf("[EKS 2] %d epoch x %d pesan/epoch\n\n", N_SAMPLES, N_MSGS);

  for (int s = 0; s < N_SAMPLES; s++) {
    uint8_t payload[AIS_MSG_LEN];
    memcpy(payload, ais_template, AIS_MSG_LEN);
    payload[8]  = s & 0xFF;
    payload[12] = (s >> 2) & 0xFF;

    uint8_t nonce[ASCON_NONCE_LEN];
    make_nonce(nonce, payload, s);

    // ── PENGIRIM ──────────────────────────────────────────
    // Step 1: Generate tag ASCON-AEAD128
    ascon_aead_tag(tag_full, payload, AIS_MSG_LEN, key, nonce);
    memcpy(mac_8, tag_full, 8);  // pakai 8 byte pertama

    // Step 2: Fragmentasi + sisipan (ukur waktu)
    uint32_t t0 = micros();
    fragment_and_insert(mac_8, tx_msgs, payload);
    uint32_t t1 = micros();
    uint32_t el_i = t1-t0; t_insert+=el_i;
    if(el_i<t_ins_min)t_ins_min=el_i;
    if(el_i>t_ins_max)t_ins_max=el_i;

    // ── TRANSMISI ─────────────────────────────────────────
    memcpy(rx_msgs, tx_msgs, sizeof(tx_msgs));

    // ── PENERIMA ──────────────────────────────────────────
    // Step 3: Rekonstruksi (ukur waktu)
    uint32_t t2 = micros();
    reconstruct_mac(rx_msgs, mac_reconstructed);
    uint32_t t3 = micros();
    uint32_t el_r = t3-t2; t_recon+=el_r;
    if(el_r<t_rec_min)t_rec_min=el_r;
    if(el_r>t_rec_max)t_rec_max=el_r;

    // Step 4: Verifikasi (ukur waktu)
    uint32_t t4 = micros();
    int mac_ok = ascon_aead_verify(mac_reconstructed, payload, AIS_MSG_LEN,
                                    key, nonce, 8);
    uint32_t t5 = micros();
    t_verify += (t5-t4);
    if(mac_ok) recon_ok++;

    // Step 5: Backward compatibility
    if(check_compat(payload, tx_msgs[0])) compat_ok++;

    // Step 6: Deteksi spoofing
    uint8_t fake[N_MSGS][AIS_MSG_LEN];
    memcpy(fake, rx_msgs, sizeof(rx_msgs));
    fake[0][9]  ^= 0xFF;
    fake[0][10] ^= 0xAB;
    uint8_t fake_payload[AIS_MSG_LEN];
    memcpy(fake_payload, fake[0], AIS_MSG_LEN);
    fake_payload[FIELD_BYTE] &= ~(SPARE_MASK | MANEUVER_MASK);
    uint8_t fake_mac_recon[8];
    reconstruct_mac(fake, fake_mac_recon);
    if(!ascon_aead_verify(fake_mac_recon, fake_payload, AIS_MSG_LEN,
                           key, nonce, 8))
      spoof_detected++;
  }

  // ── HASIL ─────────────────────────────────────────────────
  float ins_avg = (float)t_insert / N_SAMPLES;
  float rec_avg = (float)t_recon  / N_SAMPLES;
  float ver_avg = (float)t_verify / N_SAMPLES;

  // Ambil gen_avg dari eksperimen sebelumnya (benchmark ASCON-AEAD128)
  // Jika dijalankan terpisah, gunakan estimasi ~25us
  float mac_gen_us = 25.0f;

  Serial.println();
  Serial.println("============================================================");
  Serial.println("  HASIL EKSPERIMEN 2 — FRAGMENTASI & PENYISIPAN MAC");
  Serial.printf ("  Platform: ESP32-S3 @ %d MHz | %d epoch\n",
                  getCpuFrequencyMhz(), N_SAMPLES);
  Serial.println("  Algoritma: ASCON-AEAD128 (NIST SP 800-232), tag-only");
  Serial.println("============================================================");

  Serial.println();
  Serial.println("  [A] LATENSI OPERASI BIT MANIPULATION");
  Serial.println("  ------------------------------------------------");
  Serial.printf ("  Insert 13 pesan  avg : %.1f us\n", ins_avg);
  Serial.printf ("  Insert           min : %lu us\n",  t_ins_min);
  Serial.printf ("  Insert           max : %lu us\n",  t_ins_max);
  Serial.printf ("  Reconstruct      avg : %.1f us\n", rec_avg);
  Serial.printf ("  Reconstruct      min : %lu us\n",  t_rec_min);
  Serial.printf ("  Reconstruct      max : %lu us\n",  t_rec_max);
  Serial.printf ("  Verify tag       avg : %.1f us\n", ver_avg);

  Serial.println();
  Serial.println("  [B] KEBENARAN & KEAMANAN");
  Serial.println("  ------------------------------------------------");
  Serial.printf ("  Rekonstruksi MAC benar  : %d/%d (%.1f%%)\n",
                  recon_ok, N_SAMPLES, (float)recon_ok/N_SAMPLES*100.0f);
  Serial.printf ("  Backward compatible     : %d/%d (%.1f%%)\n",
                  compat_ok, N_SAMPLES, (float)compat_ok/N_SAMPLES*100.0f);
  Serial.printf ("  Spoofing terdeteksi     : %d/%d (%.1f%%)\n",
                  spoof_detected, N_SAMPLES, (float)spoof_detected/N_SAMPLES*100.0f);

  Serial.println();
  Serial.println("  [C] TOTAL OVERHEAD END-TO-END PER EPOCH");
  Serial.println("  ------------------------------------------------");
  float tx_total = mac_gen_us + ins_avg;
  float rx_total = rec_avg + ver_avg;
  float total    = tx_total + rx_total;
  Serial.printf ("  Pengirim: tag gen(%.1fus) + insert(%.1fus)  = %.1f us\n",
                  mac_gen_us, ins_avg, tx_total);
  Serial.printf ("  Penerima: rekon(%.1fus)  + verify(%.1fus)  = %.1f us\n",
                  rec_avg, ver_avg, rx_total);
  Serial.printf ("  Total overhead         : %.1f us (%.4f ms)\n",
                  total, total/1000.0f);
  Serial.printf ("  Vs 1 slot AIS (26.67ms): %.3f%%\n",
                  total/26667.0f*100.0f);

  Serial.println();
  Serial.println("  [D] CONTOH PENYISIPAN BIT (epoch ke-0)");
  Serial.println("  ------------------------------------------------");
  uint8_t demo_nonce[ASCON_NONCE_LEN];
  make_nonce(demo_nonce, ais_template, 0);
  uint8_t demo_tag[ASCON_TAG_LEN];
  ascon_aead_tag(demo_tag, ais_template, AIS_MSG_LEN, key, demo_nonce);
  uint8_t demo_mac8[8];
  memcpy(demo_mac8, demo_tag, 8);
  uint8_t demo_msgs[N_MSGS][AIS_MSG_LEN];
  fragment_and_insert(demo_mac8, demo_msgs, ais_template);

  print_hex("  Payload asli  ", ais_template, AIS_MSG_LEN);
  print_hex("  Tag 16 byte   ", demo_tag, ASCON_TAG_LEN);
  print_hex("  Pakai 8 byte  ", demo_mac8, 8);
  Serial.printf("  Byte 17 asli  : 0x%02X\n", ais_template[FIELD_BYTE]);
  Serial.printf("  Byte 17 sisip : 0x%02X (chunk-0)\n", demo_msgs[0][FIELD_BYTE]);

  Serial.println("  13 chunk MAC:");
  Serial.print("  ");
  for (int i=0;i<N_MSGS;i++){
    uint8_t ck = extract_chunk(demo_msgs[i]);
    Serial.printf("[%02d:%d%d%d%d%d]",i,
      (ck>>4)&1,(ck>>3)&1,(ck>>2)&1,(ck>>1)&1,ck&1);
    if((i+1)%5==0){Serial.println();Serial.print("  ");}
  }
  Serial.println();

  uint8_t demo_recon[8];
  reconstruct_mac(demo_msgs, demo_recon);
  bool demo_ok = (memcmp(demo_mac8, demo_recon, 8) == 0);
  Serial.printf("  Rekonstruksi demo: %s\n", demo_ok?"BERHASIL":"GAGAL");
  print_hex("  MAC rekon     ", demo_recon, 8);

  Serial.println("============================================================");
}

void setup() {
  Serial.begin(115200);
  delay(2000);
  Serial.println("\n============================================================");
  Serial.println("  AIS FRAGMENTATION — ASCON-AEAD128 (NIST SP 800-232)");
  Serial.printf ("  CPU: %d MHz | Flash: %dMB\n",
    getCpuFrequencyMhz(),
    (int)(ESP.getFlashChipSize()/(1024*1024)));
  Serial.println("============================================================\n");
  print_sep();
  run_experiment();
  print_sep();
  Serial.println("\nEksperimen 2 selesai.");
}

void loop() { delay(10000); }
