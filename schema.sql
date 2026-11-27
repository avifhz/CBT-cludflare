-- =========================================================================
-- SKEMA DATABASE CLOUDFLARE D1 (SQLite Serverless) UNTUK CBT ENTERPRISE
-- 100% Cloudflare Pages + Pages Functions + D1 (Tanpa Firebase & Tanpa GAS)
-- =========================================================================

CREATE TABLE IF NOT EXISTS cbt_admin_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cbt_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  data TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cbt_students (
  nis TEXT PRIMARY KEY,
  nama TEXT NOT NULL,
  kelas TEXT NOT NULL DEFAULT 'Umum',
  sesi TEXT NOT NULL DEFAULT '1',
  pass_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Offline',
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cbt_student_creds (
  nis TEXT PRIMARY KEY,
  password TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_questions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sort_order INTEGER NOT NULL DEFAULT 0,
  mapel TEXT NOT NULL DEFAULT 'Umum',
  kelas TEXT NOT NULL DEFAULT 'Semua',
  no TEXT NOT NULL DEFAULT '',
  soal TEXT NOT NULL DEFAULT '',
  a TEXT NOT NULL DEFAULT '',
  b TEXT NOT NULL DEFAULT '',
  c TEXT NOT NULL DEFAULT '',
  d TEXT NOT NULL DEFAULT '',
  e TEXT NOT NULL DEFAULT '',
  kunci TEXT NOT NULL DEFAULT 'A',
  tipe_soal TEXT NOT NULL DEFAULT 'PG',
  kesulitan TEXT NOT NULL DEFAULT 'SEDANG',
  data_akm TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cbt_proctors (
  username TEXT PRIMARY KEY,
  nama TEXT NOT NULL DEFAULT '',
  pass_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_proctor_creds (
  username TEXT PRIMARY KEY,
  password TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_schedules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sort_order INTEGER NOT NULL DEFAULT 0,
  tanggal TEXT NOT NULL DEFAULT '',
  mapel TEXT NOT NULL DEFAULT 'Umum',
  kelas TEXT NOT NULL DEFAULT 'Semua',
  ruang TEXT NOT NULL DEFAULT 'Ruang 1',
  sesi TEXT NOT NULL DEFAULT 'Semua',
  jam_mulai TEXT NOT NULL DEFAULT '',
  jam_selesai TEXT NOT NULL DEFAULT '',
  token TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Aktif',
  proktor TEXT NOT NULL DEFAULT '',
  pengawas TEXT NOT NULL DEFAULT '',
  banyak_soal TEXT NOT NULL DEFAULT '',
  jenis_ujian TEXT NOT NULL DEFAULT 'CBT'
);

CREATE TABLE IF NOT EXISTS cbt_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  nis TEXT NOT NULL,
  nama TEXT NOT NULL,
  token TEXT NOT NULL,
  skor TEXT NOT NULL,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_analisa (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nis TEXT NOT NULL,
  nama TEXT NOT NULL,
  token TEXT NOT NULL,
  jawaban TEXT NOT NULL,
  detail_analisa TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_temp_sessions (
  nis TEXT PRIMARY KEY,
  answers TEXT NOT NULL,
  time_left INTEGER NOT NULL DEFAULT 0,
  total_soal INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cbt_ruang_siswa (
  nis TEXT PRIMARY KEY,
  ruang TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_device_bindings (
  nis TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  info TEXT NOT NULL,
  bound_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  nis TEXT NOT NULL,
  nama TEXT NOT NULL,
  aktivitas TEXT NOT NULL,
  detail TEXT NOT NULL,
  ip TEXT NOT NULL,
  browser TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_photos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  nis TEXT NOT NULL,
  nama TEXT NOT NULL,
  foto_base64 TEXT NOT NULL,
  token_sesi TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cbt_gform_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mapel TEXT NOT NULL DEFAULT '',
  kelas TEXT NOT NULL DEFAULT 'Semua',
  form_url TEXT NOT NULL DEFAULT '',
  form_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Aktif',
  judul_form TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cbt_gform_cache (
  form_key TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cbt_archives (
  id TEXT PRIMARY KEY,
  nama_arsip TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT 0
);
