# ais-ascon-mac-esp32s3

Autentikasi pesan AIS (Automatic Identification System) dengan Ascon-AEAD128 di ESP32-S3,
dengan syarat tidak menambah slot dan tetap kompatibel dengan receiver lama.

AIS tidak punya autentikasi, jadi posisi dan identitas kapal bisa dipalsukan (spoofing).
Di sini tag Ascon-AEAD128 (mode tag saja, plaintext kosong) dihitung per epoch,
lalu 8 byte pertama tag (64 bit) dipecah ke beberapa pesan AIS Type 1/2/3, 5 bit per pesan:
3 bit spare + 2 bit maneuver indicator. Satu tag butuh 13 pesan.

## Sketch

Board: ESP32S3 Dev Module, Serial 115200. Tidak butuh library tambahan
(HMAC-SHA256 dan AES-CMAC memakai mbedTLS bawaan core ESP32).

| folder | isi |
|---|---|
| `ais_mac_benchmark/` | latensi generate dan verify (200 sampel) untuk Ascon-AEAD128, HMAC-SHA256, AES-CMAC pada pesan AIS 21 byte |
| `ais_fragmentation/` | pecah tag ke spare bit, susun ulang, verifikasi, dan simulasi spoofing |
| `versi_ascon_prf/` | versi sebelumnya yang memakai Ascon-PRF |

Perubahan dari versi Ascon-PRF dijelaskan di `README.txt`.

Nonce: MMSI (4 byte) + epoch counter (1 byte) + padding.

## Keterbatasan

- Kunci di sketch adalah kunci uji (contoh FIPS-197). Distribusi kunci per kapal belum diimplementasikan.
- Tag dipotong jadi 64 bit supaya muat di spare bit, keamanannya ikut turun dibanding tag 128 bit.
- Field maneuver indicator ikut dipakai. Receiver lama akan membaca nilai acak di field itu, jadi
  kompatibilitasnya tidak sebersih kalau hanya memakai spare bit.
- Tidak ada koreksi error. Kalau satu dari 13 pesan hilang, tag epoch itu tidak bisa disusun.
- Epoch counter cuma 1 byte, jadi berulang setelah 256 epoch.
- Payload AIS di sketch masih data contoh, belum dari receiver AIS sungguhan.
