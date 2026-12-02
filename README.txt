AIS MAC Authentication — ASCON-AEAD128 (NIST SP 800-232)
=========================================================

PERUBAHAN DARI VERSI SEBELUMNYA:
  - Algoritma: ASCON-PRF → ASCON-AEAD128 (standar final NIST SP 800-232, Agustus 2025)
  - Mode     : Tag-only (ciphertext dibuang, hanya authentication tag yang dipakai)
  - Nonce    : MMSI (4 byte) + epoch counter (1 byte) + padding
  - Tag      : 16 byte penuh, 8 byte pertama difragmentasi ke spare bit AIS
  - Backward compatibility dan skema fragmentasi TIDAK berubah

EKSPERIMEN 1: ais_mac_benchmark/
  Ukur latensi ASCON-AEAD128 vs HMAC-SHA256 vs AES-CMAC
  Board: ESP32S3 Dev Module | 115200 baud

EKSPERIMEN 2: ais_fragmentation/
  Fragmentasi + penyisipan + rekonstruksi + verifikasi + deteksi spoofing
  Board: ESP32S3 Dev Module | 115200 baud

TIDAK PERLU INSTALL LIBRARY TAMBAHAN.
mbedTLS sudah built-in di ESP32 Arduino core.
