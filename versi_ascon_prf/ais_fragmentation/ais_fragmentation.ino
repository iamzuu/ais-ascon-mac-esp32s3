/*
 * ============================================================
 * EKSPERIMEN 2 — AIS MAC Fragmentation
 * Penyisipan + Rekonstruksi + Verifikasi + Deteksi Spoofing
 * Platform: ESP32-S3
 * ============================================================
 * Struktur folder:
 *   ais_fragmentation/
 *   ├── ais_fragmentation.ino
 *   ├── ascon_prf.h
 *   └── ascon_prf.cpp
 * ============================================================
 */

#include <Arduino.h>
#include "ascon_prf.h"

// ── Konfigurasi ──────────────────────────────────────────────
#define N_SAMPLES    200
#define AIS_MSG_LEN  21
#define MAC_BITS     64
#define BITS_PER_MSG 5
#define N_MSGS       13    // ceil(64/5)
#define KEY_LEN      16

// Posisi field dalam byte 17 pesan AIS Type 1
// Byte 17 = COG MSB — berisi spare (3b) dan maneuver indicator (2b)
// Spare bits       : bit 4,5,6 dari byte 17 (mask 0x70)
// Maneuver indicator: bit 2,3 dari byte 17 (mask 0x0C)
#define FIELD_BYTE     17
#define SPARE_MASK     0x70   // bit 6,5,4
#define SPARE_SHIFT    4
#define MANEUVER_MASK  0x0C   // bit 3,2
#define MANEUVER_SHIFT 2

// ── Kunci ────────────────────────────────────────────────────
const uint8_t key[KEY_LEN] = {
  0x2B,0x7E,0x15,0x16,0x28,0xAE,0xD2,0xA6,
  0xAB,0xF7,0x15,0x88,0x09,0xCF,0x4F,0x3C
};

// ── Template pesan AIS (simulasi kapal di Tg. Priok) ─────────
const uint8_t ais_template[AIS_MSG_LEN] = {
  0x01, 0x00,
  0x00, 0x12, 0x3D, 0x87,  // MMSI: 1228679
  0x00,
  0x00, 0x72,               // SOG: 11.4 knot
  0x07, 0x5B, 0xCA, 0x80,  // Longitude: 106.827E
  0x04, 0xA3, 0x7E, 0x40,  // Latitude: 6.104S
  0x00, 0xF0,               // COG — byte 17 di sini
  0x00, 0x5A                // Heading
};

// ── Buffer ───────────────────────────────────────────────────
uint8_t mac_full[8];
uint8_t tx_msgs[N_MSGS][AIS_MSG_LEN];
uint8_t rx_msgs[N_MSGS][AIS_MSG_LEN];
uint8_t mac_reconstructed[8];

// ============================================================
// SISIPKAN 5-bit chunk ke byte 17 pesan AIS
// chunk: nilai 5 bit (bit 4..0 dipakai)
//   bit 4,3,2 → spare field   (bit 6,5,4 byte 17)
//   bit 1,0   → maneuver field (bit 3,2 byte 17)
// ============================================================
void insert_chunk(uint8_t* msg, uint8_t chunk) {
  msg[FIELD_BYTE] &= ~(SPARE_MASK | MANEUVER_MASK);
  msg[FIELD_BYTE] |= ((chunk >> 2) & 0x07) << SPARE_SHIFT;
  msg[FIELD_BYTE] |= (chunk & 0x03) << MANEUVER_SHIFT;
}

// ============================================================
// EKSTRAK 5-bit chunk dari byte 17 pesan AIS
// ============================================================
uint8_t extract_chunk(const uint8_t* msg) {
  uint8_t spare    = (msg[FIELD_BYTE] & SPARE_MASK)    >> SPARE_SHIFT;
  uint8_t maneuver = (msg[FIELD_BYTE] & MANEUVER_MASK) >> MANEUVER_SHIFT;
  return (spare << 2) | maneuver;
}

// ============================================================
// FRAGMENTASI: pecah MAC 64bit → 13 pesan AIS
// ============================================================
void fragment_and_insert(const uint8_t* mac,
                         uint8_t msgs[][AIS_MSG_LEN],
                         const uint8_t* tmpl) {
  for (int i = 0; i < N_MSGS; i++) {
    memcpy(msgs[i], tmpl, AIS_MSG_LEN);

    // Kumpulkan 5 bit dari posisi bit (i*5) dalam mac
    uint8_t chunk = 0;
    for (int b = 0; b < BITS_PER_MSG; b++) {
      int abs_bit = i * BITS_PER_MSG + b;
      if (abs_bit < MAC_BITS) {
        int byte_idx = abs_bit / 8;
        int bit_pos  = 7 - (abs_bit % 8);
        uint8_t bit  = (mac[byte_idx] >> bit_pos) & 0x01;
        chunk |= (bit << (BITS_PER_MSG - 1 - b));
      }
    }
    insert_chunk(msgs[i], chunk);
  }
}

// ============================================================
// REKONSTRUKSI: kumpulkan chunk dari 13 pesan → MAC 64bit
// ============================================================
void reconstruct_mac(const uint8_t msgs[][AIS_MSG_LEN],
                     uint8_t* mac_out) {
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

// ============================================================
// CEK BACKWARD COMPATIBILITY
// Field navigasi wajib tidak boleh berubah
// ============================================================
bool check_compat(const uint8_t* orig, const uint8_t* mod) {
  // Protected: msg type, repeat, MMSI, SOG, lon, lat, COG(MSB), heading
  // Hanya byte 17 boleh berubah (spare+maneuver)
  for (int i = 0; i < AIS_MSG_LEN; i++) {
    if (i == FIELD_BYTE) continue;  // byte ini memang dimodifikasi
    if (orig[i] != mod[i]) return false;
  }
  return true;
}

// ── Utilitas ─────────────────────────────────────────────────
void print_sep() { Serial.println("------------------------------------------------------------"); }

void print_hex(const char* lbl, const uint8_t* d, size_t n) {
  Serial.print(lbl); Serial.print(": ");
  for (size_t i=0;i<n;i++){if(d[i]<0x10)Serial.print("0");Serial.print(d[i],HEX);Serial.print(" ");}
  Serial.println();
}

// ============================================================
// EKSPERIMEN UTAMA
// ============================================================
void run_experiment() {
  uint64_t t_insert_total = 0, t_recon_total = 0, t_verify_total = 0;
  uint32_t t_insert_min = UINT32_MAX, t_insert_max = 0;
  uint32_t t_recon_min  = UINT32_MAX, t_recon_max  = 0;

  int recon_ok       = 0;
  int compat_ok      = 0;
  int spoof_detected = 0;

  Serial.printf("[EKS 2] %d epoch x %d pesan/epoch\n\n", N_SAMPLES, N_MSGS);

  for (int s = 0; s < N_SAMPLES; s++) {
    // Variasi payload per epoch (simulasi update posisi kapal)
    uint8_t payload[AIS_MSG_LEN];
    memcpy(payload, ais_template, AIS_MSG_LEN);
    payload[8]  = s & 0xFF;
    payload[12] = (s >> 2) & 0xFF;

    // ── SISI PENGIRIM ─────────────────────────────────────
    // Step 1: Generate MAC
    crypto_prf(mac_full, 8, payload, AIS_MSG_LEN, key);

    // Step 2: Fragmentasi + sisipkan (ukur waktu)
    uint32_t t0 = micros();
    fragment_and_insert(mac_full, tx_msgs, payload);
    uint32_t t1 = micros();
    uint32_t el_insert = t1 - t0;
    t_insert_total += el_insert;
    if (el_insert < t_insert_min) t_insert_min = el_insert;
    if (el_insert > t_insert_max) t_insert_max = el_insert;

    // ── TRANSMISI (simulasi tanpa packet loss) ────────────
    memcpy(rx_msgs, tx_msgs, sizeof(tx_msgs));

    // ── SISI RECEIVER ─────────────────────────────────────
    // Step 3: Rekonstruksi MAC (ukur waktu)
    uint32_t t2 = micros();
    reconstruct_mac(rx_msgs, mac_reconstructed);
    uint32_t t3 = micros();
    uint32_t el_recon = t3 - t2;
    t_recon_total += el_recon;
    if (el_recon < t_recon_min) t_recon_min = el_recon;
    if (el_recon > t_recon_max) t_recon_max = el_recon;

    // Step 4: Verifikasi MAC (ukur waktu)
    uint32_t t4 = micros();
    uint8_t mac_check[8];
    crypto_prf(mac_check, 8, payload, AIS_MSG_LEN, key);
    bool mac_ok = (memcmp(mac_reconstructed, mac_check, 8) == 0);
    uint32_t t5 = micros();
    t_verify_total += (t5 - t4);

    if (mac_ok) recon_ok++;

    // Step 5: Backward compatibility (pesan pertama)
    if (check_compat(payload, tx_msgs[0])) compat_ok++;

    // Step 6: Simulasi deteksi spoofing
    // Buat pesan palsu — ubah koordinat, MAC tidak valid
    uint8_t fake[N_MSGS][AIS_MSG_LEN];
    memcpy(fake, rx_msgs, sizeof(rx_msgs));
    fake[0][9] ^= 0xFF;   // manipulasi longitude
    fake[0][10] ^= 0xAB;
    uint8_t fake_mac[8];
    reconstruct_mac(fake, fake_mac);
    if (memcmp(fake_mac, mac_check, 8) != 0) spoof_detected++;
  }

  // ── CETAK HASIL ───────────────────────────────────────────
  float mac_gen_us = 23.6f;  // dari eksperimen 1
  float ins_avg    = (float)t_insert_total / N_SAMPLES;
  float rec_avg    = (float)t_recon_total  / N_SAMPLES;
  float ver_avg    = (float)t_verify_total / N_SAMPLES;

  Serial.println();
  Serial.println("============================================================");
  Serial.println("  HASIL EKSPERIMEN 2 — FRAGMENTASI & PENYISIPAN MAC");
  Serial.printf ("  Platform: ESP32-S3 @ %d MHz | %d epoch\n",
                  getCpuFrequencyMhz(), N_SAMPLES);
  Serial.println("============================================================");

  Serial.println();
  Serial.println("  [A] LATENSI OPERASI BIT MANIPULATION");
  Serial.println("  ------------------------------------------------");
  Serial.printf ("  Insert 13 pesan  avg : %.1f us\n", ins_avg);
  Serial.printf ("  Insert           min : %lu us\n",  t_insert_min);
  Serial.printf ("  Insert           max : %lu us\n",  t_insert_max);
  Serial.printf ("  Reconstruct      avg : %.1f us\n", rec_avg);
  Serial.printf ("  Reconstruct      min : %lu us\n",  t_recon_min);
  Serial.printf ("  Reconstruct      max : %lu us\n",  t_recon_max);
  Serial.printf ("  Verify MAC       avg : %.1f us\n", ver_avg);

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
  Serial.printf ("  Pengirim : MAC gen(%.1fus) + insert(%.1fus) = %.1f us\n",
                  mac_gen_us, ins_avg, tx_total);
  Serial.printf ("  Penerima : rekon(%.1fus) + verify(%.1fus)  = %.1f us\n",
                  rec_avg, ver_avg, rx_total);
  Serial.printf ("  Total overhead         : %.1f us (%.4f ms)\n",
                  total, total/1000.0f);
  Serial.printf ("  Vs 1 slot AIS (26.67ms): %.3f%%\n",
                  total/26667.0f*100.0f);

  Serial.println();
  Serial.println("  [D] CONTOH BIT-LEVEL PENYISIPAN (epoch ke-0)");
  Serial.println("  ------------------------------------------------");
  uint8_t demo_mac[8];
  crypto_prf(demo_mac, 8, ais_template, AIS_MSG_LEN, key);
  uint8_t demo_msgs[N_MSGS][AIS_MSG_LEN];
  fragment_and_insert(demo_mac, demo_msgs, ais_template);

  print_hex("  Payload asli", ais_template, AIS_MSG_LEN);
  print_hex("  MAC 64-bit  ", demo_mac, 8);
  Serial.printf("  Byte 17 asli : 0x%02X\n", ais_template[FIELD_BYTE]);
  Serial.println("  13 chunk MAC yang disisipkan:");
  Serial.print("  ");
  for (int i=0;i<N_MSGS;i++){
    uint8_t ck = extract_chunk(demo_msgs[i]);
    Serial.printf("[%02d:%d%d%d%d%d]",
      i,(ck>>4)&1,(ck>>3)&1,(ck>>2)&1,(ck>>1)&1,ck&1);
    if((i+1)%5==0) { Serial.println(); Serial.print("  "); }
  }
  Serial.println();
  Serial.printf("  Byte 17 msg-0 setelah sisip: 0x%02X\n",
                 demo_msgs[0][FIELD_BYTE]);

  // Verifikasi rekonstruksi demo
  uint8_t demo_recon[8];
  reconstruct_mac(demo_msgs, demo_recon);
  bool demo_ok = (memcmp(demo_mac, demo_recon, 8) == 0);
  Serial.printf("  Rekonstruksi demo: %s\n", demo_ok ? "BERHASIL" : "GAGAL");
  print_hex("  MAC rekon   ", demo_recon, 8);

  Serial.println("============================================================");
}

void setup() {
  Serial.begin(115200);
  delay(2000);
  Serial.println("\n============================================================");
  Serial.println("  AIS FRAGMENTATION EXPERIMENT — ESP32-S3");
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
