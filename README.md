# USB Lock Management

Aplikasi pengunci akses perangkat dan port USB untuk Windows 10 dan Windows 11. Memblokir flashdisk, HDD/SSD eksternal, kartu SD, transfer file HP, tethering USB, dan drive CD/DVD dari satu file `dist\USB Lock Management.exe` (~1,4 MB, v4.5.0).

## Fitur

### Proteksi USB & Perangkat
- **Paket Cepat & Saklar Manual**: 3 paket siap pakai (`Mode Ketat`, `Mode Kantor / Ujian`, `Mode Tempat Print`) dan 6 saklar terpisah per jenis perangkat.
- **Baca Saja Langsung**: Mengubah flashdisk yang sedang terpasang menjadi Read-Only lewat `IOCTL_DISK_SET_DISK_ATTRIBUTES` tanpa cabut-colok.
- **Whitelist & Blacklist**: Izinkan perangkat resmi berdasarkan `Serial Unik` atau `Semua Tipe` (`Permanen`, `1 Jam`, `1 Hari`, atau `7 Hari`). Perangkat yang baru diizinkan otomatis dipulihkan dan terpasang ulang tanpa perlu uninstall manual di Device Manager. Entri `Blacklist` tetap diblokir meski mode umum `Terbuka` atau saat `Buka Sementara`.
- **Flashdisk Kunci Admin**: Daftarkan flashdisk admin lewat nomor seri perangkat keras untuk membuka kunci otomatis saat dicolokkan (melewati PIN) dan mengunci lagi begitu dicabut.
- **Perangkat Aman**: Keyboard, mouse, perangkat di Whitelist, dan flashdisk tempat `.exe` dijalankan tidak ikut dimatikan.

### Keamanan Sistem & Audit
- **PIN Pengaman & Pemulihan**: PIN disimpan dengan hash PBKDF2-HMAC-SHA1 (60.000 iterasi) dan jeda otomatis (`30 / 60 / 120 detik`) setelah 3x salah beruntun. Dilengkapi kode pemulihan `XXXX-XXXX-XXXX` serta `PIN Sementara` 6 digit (berganti tiap 5 menit, sekali pakai untuk buka USB 15 menit).
- **Perisai Virus & Karantina**: Mematikan `AutoRun/AutoPlay` Windows, mengarantina `autorun.inf`, shortcut `.lnk`, dan script berbahaya, memulihkan folder tersembunyi, serta menyediakan menu pulihkan (`Restore`) atau hapus permanen.
- **Smart Anti-BadUSB & Anti-Cabut Periferal**: Menahan injeksi ketikan cepat ala USB Rubber Ducky / Flipper Zero lewat `Windows Service` + Session Helper (tetap meloloskan scanner barcode/QR POS), serta membunyikan alarm dan mengunci ke `Mode Ketat` jika mouse, keyboard, atau webcam resmi dicabut tanpa izin.
- **Windows Service & Anti-Bypass**: Berjalan sebagai `DaysprojectUSBLockService` (`LocalSystem`) sejak Windows menyala sebelum user login, auto-restart 5 detik jika dimatikan paksa, dan mendeteksi Safe Mode. Pemasangan ke `C:\Program Files\USB Lock Management` dilindungi ACL, Uninstall wajib PIN, dan tersedia blokir mandiri `regedit.exe`, `devmgmt.msc`, `taskmgr.exe`, `cmd.exe`/`powershell.exe`, serta `diskpart.exe`.
- **Riwayat Perangkat, Audit File & Bukti Foto**: Mencatat riwayat perangkat USB yang pernah dicolok, log perubahan file di flashdisk (`FILE+`, `FILE-`, `UBAH`), serta mengambil foto layar dan foto webcam (`Media Foundation`) saat pelanggaran terjadi.

### Jaringan LAN & Bot Telegram
- **Mode Mandiri, Server & Klien**: Satu PC Server mengontrol banyak PC Klien di LAN (HMAC-SHA256, PC Klien tidak menyimpan Token Bot) baik offline lewat menu `Daftar Klien` maupun jarak jauh lewat Bot Telegram (`/menu`, `/pc`, `/kontrol`, `/cari`, `/pin`, `/pesan`, `/wake`, `/restart`, `/shutdown`, `/bataldaya`).
- **Kebijakan Klien & Auto-Update LAN**: Menu `Kebijakan Klien` (`config\client_policy.json`) terpisah dari pengaturan lokal PC Server dan mendukung aturan khusus per grup serta mode awal default klien. Perubahan kebijakan tersinkron terenkripsi AES-256; pembaruan aplikasi LAN diverifikasi tanda tangan digital RSA-2048, SHA-256, dan anti-downgrade. Jika PIN Pengaman aktif di Server, admin tetap bisa menambah atau mencabut Whitelist/Blacklist lokal langsung dari PC Klien tanpa menimpa aturan Server.
- **Notifikasi Telegram & Webhook HTTPS**: Kirim laporan pelanggaran (termasuk perangkat USB tidak diizinkan yang diblokir kebijakan Windows/driver) ke Telegram dengan kontrol grup maupun chat privat dari `ID Admin Bot`, indikator status bot, dan perlindungan rate limit, atau ke Webhook HTTPS (Discord, Slack, maupun URL kustom).

### Jadwal & Kontrol Daya
- **Jadwal USB & Kunci Otomatis**: Ubah mode kunci sesuai hari dan jam kerja (`HH:mm`, termasuk shift lintas tengah malam). Kunci otomatis saat `Win+L`, logout, atau PC diam berjalan 24/7 lewat `Windows Service`.
- **Kontrol & Jadwal Daya PC**: Hidupkan PC klien lewat `Wake-on-LAN`, atau kirim perintah `Shutdown` dan `Restart` satuan maupun per grup. Jadwal daya (`Penjadwalan Otomatis` dan `Kebijakan Klien`) mendukung `Shutdown`, `Restart`, dan `Tidur (Sleep)`. Popup hitung mundur menyediakan tombol `Batalkan Jadwal` dengan alasan wajib yang langsung dicatat di log dan dikirim ke Desktop Server serta Bot Telegram, ditambah bangun otomatis lewat `Windows Wake Timer`.
- **Jadwal Pesan Layar & Balasan 2-Arah**: Jadwalkan pengumuman per hari hingga 6 jam berbeda (`HH:mm`), baik lokal maupun per grup klien lewat `Kebijakan Klien`. Popup tampil di tengah layar dan pengguna bisa membalas langsung ke Desktop Server atau Bot Telegram Admin.

## Cara Pakai

**Persyaratan:** Windows 10 atau Windows 11 (64-bit) dengan .NET Framework 4.x bawaan Windows.

### Aplikasi Desktop
Jalankan `dist\USB Lock Management.exe` atau `Menu.bat`:
- Klik `Buka Sementara` di bagian atas untuk membuka akses USB selama 5, 15, 30, atau 60 menit lalu terkunci lagi otomatis.
- Konfigurasi dan log tersimpan di `C:\ProgramData\Daysproject\USBLock`. Tambahkan argumen `-Portable` jika ingin menyimpannya di folder yang sama dengan `.exe` (ditolak pada PC yang sudah dilindungi PIN atau mode Klien).
- Jalankan `Build-Exe.bat` atau `powershell -File build\build_exe.ps1 -SelfTest` untuk kompilasi ulang (opsi versi: `-Bump Patch|Minor|Major`, `-SetVersion X.Y.Z`, atau `-DryRun`).

### Perintah Terminal (CLI)

```bat
"USB Lock Management.exe" Lock Full -Silent
"USB Lock Management.exe" Lock Safe
"USB Lock Management.exe" Lock ReadOnly
"USB Lock Management.exe" Unlock -Pin 1234 -Silent
"USB Lock Management.exe" Status

"USB Lock Management.exe" -ExportConfig lab.usblock -Pin 1234 -Passphrase SandiKu
"USB Lock Management.exe" -ImportConfig lab.usblock -Pin 1234 -Passphrase SandiKu -Silent
"USB Lock Management.exe" -Uninstall
"USB Lock Management.exe" --help
```

Flag `-Passphrase` wajib diisi saat mengekspor cadangan yang memuat data sensitif (Token Bot, Webhook, Kunci Koneksi, atau PIN). Alias `-Export` / `-Import` tetap didukung, dan file `Menu.bat`, `Lock.bat`, `Unlock.bat`, serta `Check.bat` di folder utama langsung memanggil `dist\USB Lock Management.exe`.

## Perbandingan Paket Cepat

| Komponen | Mode Ketat | Mode Kantor / Ujian | Mode Tempat Print |
|----------|:----------:|:-------------------:|:-----------------:|
| Baca Flashdisk / Kartu SD | Diblokir | Diblokir | Diizinkan |
| Tulis / Salin ke Flashdisk | Diblokir | Diblokir | Diblokir (Read-Only) |
| Drive CD / DVD | Diblokir | Diblokir | Aktif |
| Kabel Data HP (MTP/PTP/ADB) | Diblokir | Diblokir | Diblokir |
| Tethering / Hotspot iPhone / MiFi | Diblokir | Diblokir | Diblokir |
| WiFi & Bluetooth Dongle USB | Diblokir | Diblokir | Diblokir |
| Headset / Webcam / Printer USB | Diblokir | Aktif | Aktif |
| Daya Port USB Kosong | Mati | Aktif | Aktif |
| Keyboard, Mouse & Whitelist | Aktif | Aktif | Aktif |

## Struktur Folder

```text
USB Lock Management/
├── dist/
│   └── USB Lock Management.exe  # File aplikasi utama (~1,4 MB)
├── build/
│   ├── Interop/                 # Win32 P/Invoke, sesi desktop, I/O aman, Disk IOCTL & Media Foundation
│   ├── Fleet/                   # Kriptografi HMAC/AES, Server LAN Hub & Klien Agen
│   ├── Engine/                  # Mesin pengunci USB, GPO/Whitelist, Telegram Bot, Fleet & Sistem
│   ├── Guard/                   # System Tray, Windows Service (--service), Anti-BadUSB, Audit File & Popup
│   ├── UI/                      # Tema antarmuka, komponen dialog & halaman MainWindow
│   ├── Tests/                   # 465 self-test otomatis (#if SELF_TEST, khusus build -SelfTest)
│   ├── Models.cs                # Struktur data & state bersama
│   ├── Program.cs               # Entry point aplikasi, parser CLI & screenshot runner
│   ├── VersionInfo.cs           # Metadata versi build otomatis
│   ├── app.manifest             # Manifest Administrator Windows
│   ├── usblock.ico              # Ikon aplikasi
│   ├── generate_icon.ps1        # Pembuat ikon .ico
│   └── build_exe.ps1            # Script kompilasi csc.exe modular
├── build_exe.ps1                # Wrapper kompilasi di folder utama
├── Build-Exe.bat
├── Menu.bat / Lock.bat / Unlock.bat / Check.bat
└── README.md
```

## Pemulihan PIN
1. Klik `Lupa PIN?` pada jendela login lalu masukkan kode pemulihan `XXXX-XXXX-XXXX`. Pada mode `Mandiri` atau `Server`, PIN lokal akan dihapus. Pada mode `Klien`, kode pemulihan Server membuka `Masuk Darurat` tanpa mengubah PIN maupun kebijakan PC Server.
2. Jika kode pemulihan hilang, masuk ke Windows Safe Mode sebagai Administrator, hapus `HKLM\SOFTWARE\Daysproject\USBLock`, lalu hapus kedua file `security.json` dan `security.json.bak` di `C:\ProgramData\Daysproject\USBLock\config\`. Setelah itu jalankan `"USB Lock Management.exe" Unlock`.

## Pengembang & Lisensi
- Pengembang: Daysproject
- GitHub: https://github.com/iamDays
- Website: https://profile.daysproject.my.id
- WhatsApp: `085811978726`
- Lisensi: [MIT License](LICENSE), Copyright (c) 2026 Daysproject.
