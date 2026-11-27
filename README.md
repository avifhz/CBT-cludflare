# CBT Enterprise — Mode Google Form + Anti-Curang (100% Cloudflare Pages + D1)

Paket ini berjalan **100% di Cloudflare** menggunakan **Cloudflare Pages** (hosting HTML/JS), **Cloudflare Pages Functions** (`/api/*`), dan **Cloudflare D1** (SQLite Serverless) sebagai Master Data & penyimpanan hasil ujian.
- **Tanpa Firebase**
- **Tanpa Google Apps Script / Spreadsheet**
- **Mendukung Penuh Mode Google Form + Anti-Curang** (parser `docs.google.com/forms/...` & forwarding jawaban langsung dari Cloudflare Edge + cache D1).

## Isi File Hasil Ekstrak `CBT-Cloudflare-D1.zip` (11 File)
- `index.html` — Portal Ujian Siswa (Chrome Auto CBT Lockdown + Mode Google Form Anti-Curang)
- `Admin.html` — Dashboard Admin CBT (Master Data D1: Siswa, Bank Soal, Link Google Form, Jadwal, Kartu, Hasil & Analisa)
- `Proktor.html` — Portal Pengawas / Proktor
- `cf-bridge.js` — Penghubung frontend ke `/api/rpc` + autentikasi Admin / Proktor / Siswa
- `functions/api/rpc.js` — Backend utama Cloudflare Pages Functions + Cloudflare D1
- `functions/api/parse-gform.js` — Parser Google Form publik (`docs.google.com/forms` & `forms.gle`) di Cloudflare Edge
- `functions/api/submit-gform.js` — Penerus jawaban siswa ke Google Form (`formResponse`)
- `functions/api/health.js` — Endpoint diagnostik `/api/health` untuk mengecek koneksi D1 (`DB`)
- `schema.sql` — Skema 18 tabel SQLite Cloudflare D1 (termasuk `cbt_gform_cache`)
- `wrangler.toml` — Konfigurasi Cloudflare Pages & template binding D1 `DB`
- `README.md` — Panduan ekstrak, upload dari HP ke GitHub, dan deploy ke Cloudflare Pages

## Cara Ekstrak & Upload Lewat HP ke GitHub
1. **Unduh & Ekstrak** `CBT-Cloudflare-D1.zip` di HP (gunakan ZArchiver / File Manager bawaan) ke folder kosong.
2. Buka **github.com** di browser Chrome HP (disarankan aktifkan **Situs Desktop / Desktop site**), lalu buat repository baru (misal `cbt-cloudflare`).
3. **Upload file root**:
   - Buka **Add file → Upload files** → unggah file di root: `index.html`, `Admin.html`, `Proktor.html`, `cf-bridge.js`, `schema.sql`, `wrangler.toml`, `README.md` → **Commit changes**.
4. **Pastikan folder `functions/api/` ikut terstruktur** *(penting agar `/api/rpc` aktif di Cloudflare)*:
   - Cara termudah lewat HP jika upload folder langsung tidak terbaca: di repository GitHub klik **Add file → Create new file**, ketik nama file `functions/api/rpc.js` (otomatis membuat folder `functions/api/`), lalu salin isi `rpc.js` & Commit. Ulangi untuk `functions/api/parse-gform.js`, `functions/api/submit-gform.js`, dan `functions/api/health.js`.
   - Atau jika memakai browser desktop/aplikasi Git (Termux / Acode / Spck), upload/push seluruh folder hasil ekstrak sekaligus.

## Cara Menghubungkan ke Cloudflare Pages + D1
1. Buka **dash.cloudflare.com** → **Storage & Databases → D1 SQL Database → Create** (misal nama `cbt-db`).
2. Buka **Workers & Pages → Create → Pages → Connect to Git**, pilih repository `cbt-cloudflare`.
3. Pengaturan Build:
   - **Framework preset**: `None`
   - **Build command**: *(kosongkan)*
   - **Build output directory**: `/`
   - Klik **Save and Deploy**.
4. Sambungkan Binding Database D1:
   - Buka project Pages → **Settings → Bindings** (atau **Functions → D1 database bindings**) → **Add → D1 database**.
   - **Variable name**: `DB` *(wajib huruf besar `DB`)*
   - **D1 database**: pilih `cbt-db`.
   - (Opsional disarankan) Tambahkan Environment Variable **Secret** `ADMIN_PASSCODE` untuk mengunci passcode Admin dari dashboard Cloudflare. Jika tidak diisi di dashboard, saat pertama membuka `Admin.html` muncul formulir pembuatan **Passcode Admin Pertama Kali** yang disimpan aman ke D1.
5. Buka tab **Deployments → Retry deployment** agar binding `DB` aktif.
6. Akses aplikasi:
   - Portal Siswa: `https://nama-project.pages.dev/`
   - Panel Admin: `https://nama-project.pages.dev/Admin.html`
   - Panel Proktor: `https://nama-project.pages.dev/Proktor.html` *(login awal: `proktor1` / `123456`)*
