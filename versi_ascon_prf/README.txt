AIS MAC Authentication — Kode Eksperimen
=========================================

EKSPERIMEN 1: ais_mac_benchmark/
  File: ais_mac_benchmark.ino
  Mengukur latensi ASCON-PRF vs HMAC-SHA256 vs AES-CMAC
  Output: tabel benchmark + analisis fragmentasi

EKSPERIMEN 2: ais_fragmentation/
  File: ais_fragmentation.ino
  Simulasi penyisipan + rekonstruksi + verifikasi + deteksi spoofing
  Output: latensi insert/recon, sukses rate, overhead end-to-end

CARA PAKAI:
  1. Buka Arduino IDE
  2. Buka file .ino dari salah satu folder
  3. Board: ESP32S3 Dev Module
  4. Upload, buka Serial Monitor 115200 baud

CATATAN:
  - ascon_prf.h dan ascon_prf.cpp sudah ada di masing-masing folder
  - Tidak perlu install library tambahan (mbedTLS sudah built-in ESP32)
  - Kedua eksperimen berdiri sendiri, tidak bergantung satu sama lain
