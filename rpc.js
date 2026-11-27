// =========================================================================
// CLOUDFLARE PAGES FUNCTION: POST /api/rpc
// Backend 100% Cloudflare Pages Functions + Cloudflare D1 (SQLite Serverless)
// Mendukung Bank Soal D1 & Mode Google Form + Anti-Curang (Tanpa Firebase & GAS).
// =========================================================================

import {
  parseGoogleFormEdge,
  formatGFormItemsToBankSoalRows,
  extractGFormIdStrict,
} from './parse-gform.js';
import { submitGoogleFormEdge } from './submit-gform.js';

const HEADERS = {
  siswa: ['NIS', 'Nama', 'Kelas', 'Sesi', 'Password', 'Status'],
  soal: ['Mapel', 'Kelas', 'No', 'Soal', 'A', 'B', 'C', 'D', 'E', 'Kunci', 'Tipe_Soal', 'Bobot_Kesulitan', 'Data_AKM'],
  hasil: ['Timestamp', 'NIS', 'Nama', 'Token', 'Skor', 'Status'],
  proktor: ['Username', 'Password', 'Nama'],
  analisa: ['NIS', 'Nama', 'Token', 'Jawaban', 'Detail_Analisa'],
  jadwal: ['Tanggal', 'Mata Pelajaran', 'Kelas', 'Ruang', 'Sesi', 'Jam Mulai', 'Jam Selesai', 'Token', 'Status', 'Proktor', 'Pengawas', 'Banyak Soal', 'Jenis Ujian'],
  foto: ['Timestamp', 'NIS', 'Nama', 'FotoBase64', 'TokenSesi'],
  gformLinks: ['Mapel', 'Kelas', 'FormUrl', 'FormId', 'Status', 'JudulForm', 'Timestamp'],
};

const DEFAULT_SETTINGS = {
  nama_ujian: 'ASESMEN SUMATIF CBT (CLOUDFLARE)',
  nama_instansi: 'DINAS PENDIDIKAN',
  nama_sekolah: 'SATUAN PENDIDIKAN CBT',
  token: 'ABC12',
  durasi: '60',
  status_ujian: 'Aktif',
  acak_soal: 'Ya',
  ujian_ketat: 'Ya',
  audio_monitoring: 'Tidak',
  kiosk_mode: 'Ya',
  exambro_only: 'Tidak',
  device_lock: 'Tidak',
  kalkulator: 'Ya',
  coretan: 'Ya',
  adaptif_cat: 'Tidak',
  ai_face_liveness: 'Tidak',
  kementerian_header: 'KEMENTERIAN PENDIDIKAN, KEBUDAYAAN, RISET, DAN TEKNOLOGI',
  logo_kementerian: '',
  logo_sekolah: '',
  notif_email: 'Tidak',
  email_wali: '',
  audio_limit: '2',
  ai_gaze: 'Tidak',
  kepsek_nama: '',
  kepsek_nip: '',
};

const MAX_BODY_BYTES = 16 * 1024 * 1024;
let schemaInitialized = false;

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const clean = String(hex || '').trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return out;
}

function base64UrlEncode(data) {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecodeToBytes(str) {
  let b64 = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function constantTimeEqualBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256Bytes(str) {
  const enc = new TextEncoder().encode(String(str || ''));
  return new Uint8Array(await crypto.subtle.digest('SHA-256', enc));
}

async function constantTimeEqualStrings(a, b) {
  const [ha, hb] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  return constantTimeEqualBytes(ha, hb);
}

async function hashPassword(rawPassword) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iterations = 100000;
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(rawPassword || '')),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      keyMaterial,
      256
    )
  );
  return `pbkdf2$${iterations}$${bytesToHex(salt)}$${bytesToHex(derived)}`;
}

async function verifyPassword(rawPassword, storedHash) {
  const s = String(storedHash || '');
  const parts = s.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = parseInt(parts[1], 10);
  if (!Number.isFinite(iterations) || iterations < 1000 || iterations > 500000) return false;
  const salt = hexToBytes(parts[2]);
  const expected = hexToBytes(parts[3]);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(rawPassword || '')),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      keyMaterial,
      expected.length * 8
    )
  );
  return constantTimeEqualBytes(derived, expected);
}

async function getSigningSecret(env, db) {
  if (env && env.SESSION_SECRET && String(env.SESSION_SECRET).trim()) {
    return String(env.SESSION_SECRET).trim();
  }
  const existing = await db.prepare('SELECT value FROM cbt_admin_config WHERE key = ?').bind('jwt_secret').first();
  if (existing && existing.value) return existing.value;
  const freshHex = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  await db
    .prepare('INSERT OR IGNORE INTO cbt_admin_config (key, value, updated_at) VALUES (?, ?, ?)')
    .bind('jwt_secret', freshHex, Date.now())
    .run();
  const reread = await db.prepare('SELECT value FROM cbt_admin_config WHERE key = ?').bind('jwt_secret').first();
  return (reread && reread.value) || freshHex;
}

async function signAuthToken(payload, secret, ttlSeconds = 28800) {
  const nowSec = Math.floor(Date.now() / 1000);
  const fullPayload = { ...payload, iat: nowSec, exp: nowSec + ttlSeconds };
  const headerB64 = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const bodyB64 = base64UrlEncode(JSON.stringify(fullPayload));
  const signingInput = `${headerB64}.${bodyB64}`;
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signingInput));
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

async function verifyAuthToken(token, secret) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const signingInput = `${parts[0]}.${parts[1]}`;
  const sigBytes = base64UrlDecodeToBytes(parts[2]);
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const valid = await crypto.subtle.verify('HMAC', key, sigBytes, new TextEncoder().encode(signingInput));
  if (!valid) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeToBytes(parts[1])));
    const nowSec = Math.floor(Date.now() / 1000);
    if (!payload || typeof payload.exp !== 'number' || payload.exp < nowSec) return null;
    return payload;
  } catch {
    return null;
  }
}

async function runBatchChunked(db, statements, chunkSize = 80) {
  for (let i = 0; i < statements.length; i += chunkSize) {
    await db.batch(statements.slice(i, i + chunkSize));
  }
}

async function ensureSchemaAndDefaults(db) {
  if (!schemaInitialized) {
    const ddl = [
      'CREATE TABLE IF NOT EXISTS cbt_admin_config (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0)',
      'CREATE TABLE IF NOT EXISTS cbt_settings (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0)',
      "CREATE TABLE IF NOT EXISTS cbt_students (nis TEXT PRIMARY KEY, nama TEXT NOT NULL, kelas TEXT NOT NULL DEFAULT 'Umum', sesi TEXT NOT NULL DEFAULT '1', pass_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Offline', sort_order INTEGER NOT NULL DEFAULT 0)",
      'CREATE TABLE IF NOT EXISTS cbt_student_creds (nis TEXT PRIMARY KEY, password TEXT NOT NULL)',
      "CREATE TABLE IF NOT EXISTS cbt_questions (id INTEGER PRIMARY KEY AUTOINCREMENT, sort_order INTEGER NOT NULL DEFAULT 0, mapel TEXT NOT NULL DEFAULT 'Umum', kelas TEXT NOT NULL DEFAULT 'Semua', no TEXT NOT NULL DEFAULT '', soal TEXT NOT NULL DEFAULT '', a TEXT NOT NULL DEFAULT '', b TEXT NOT NULL DEFAULT '', c TEXT NOT NULL DEFAULT '', d TEXT NOT NULL DEFAULT '', e TEXT NOT NULL DEFAULT '', kunci TEXT NOT NULL DEFAULT 'A', tipe_soal TEXT NOT NULL DEFAULT 'PG', kesulitan TEXT NOT NULL DEFAULT 'SEDANG', data_akm TEXT NOT NULL DEFAULT '')",
      "CREATE TABLE IF NOT EXISTS cbt_proctors (username TEXT PRIMARY KEY, nama TEXT NOT NULL DEFAULT '', pass_hash TEXT NOT NULL)",
      'CREATE TABLE IF NOT EXISTS cbt_proctor_creds (username TEXT PRIMARY KEY, password TEXT NOT NULL)',
      "CREATE TABLE IF NOT EXISTS cbt_schedules (id INTEGER PRIMARY KEY AUTOINCREMENT, sort_order INTEGER NOT NULL DEFAULT 0, tanggal TEXT NOT NULL DEFAULT '', mapel TEXT NOT NULL DEFAULT 'Umum', kelas TEXT NOT NULL DEFAULT 'Semua', ruang TEXT NOT NULL DEFAULT 'Ruang 1', sesi TEXT NOT NULL DEFAULT 'Semua', jam_mulai TEXT NOT NULL DEFAULT '', jam_selesai TEXT NOT NULL DEFAULT '', token TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Aktif', proktor TEXT NOT NULL DEFAULT '', pengawas TEXT NOT NULL DEFAULT '', banyak_soal TEXT NOT NULL DEFAULT '', jenis_ujian TEXT NOT NULL DEFAULT 'CBT')",
      'CREATE TABLE IF NOT EXISTS cbt_results (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, nis TEXT NOT NULL, nama TEXT NOT NULL, token TEXT NOT NULL, skor TEXT NOT NULL, status TEXT NOT NULL)',
      'CREATE TABLE IF NOT EXISTS cbt_analisa (id INTEGER PRIMARY KEY AUTOINCREMENT, nis TEXT NOT NULL, nama TEXT NOT NULL, token TEXT NOT NULL, jawaban TEXT NOT NULL, detail_analisa TEXT NOT NULL)',
      'CREATE TABLE IF NOT EXISTS cbt_temp_sessions (nis TEXT PRIMARY KEY, answers TEXT NOT NULL, time_left INTEGER NOT NULL DEFAULT 0, total_soal INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)',
      'CREATE TABLE IF NOT EXISTS cbt_ruang_siswa (nis TEXT PRIMARY KEY, ruang TEXT NOT NULL, updated_at TEXT NOT NULL)',
      'CREATE TABLE IF NOT EXISTS cbt_device_bindings (nis TEXT PRIMARY KEY, device_id TEXT NOT NULL, info TEXT NOT NULL, bound_at TEXT NOT NULL)',
      'CREATE TABLE IF NOT EXISTS cbt_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, nis TEXT NOT NULL, nama TEXT NOT NULL, aktivitas TEXT NOT NULL, detail TEXT NOT NULL, ip TEXT NOT NULL, browser TEXT NOT NULL)',
      'CREATE TABLE IF NOT EXISTS cbt_photos (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, nis TEXT NOT NULL, nama TEXT NOT NULL, foto_base64 TEXT NOT NULL, token_sesi TEXT NOT NULL)',
      "CREATE TABLE IF NOT EXISTS cbt_gform_links (id INTEGER PRIMARY KEY AUTOINCREMENT, mapel TEXT NOT NULL DEFAULT '', kelas TEXT NOT NULL DEFAULT 'Semua', form_url TEXT NOT NULL DEFAULT '', form_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Aktif', judul_form TEXT NOT NULL DEFAULT '', ts TEXT NOT NULL DEFAULT '')",
      'CREATE TABLE IF NOT EXISTS cbt_gform_cache (form_key TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0)',
      'CREATE TABLE IF NOT EXISTS cbt_archives (id TEXT PRIMARY KEY, nama_arsip TEXT NOT NULL, payload TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT 0)',
    ];
    await db.batch(ddl.map((q) => db.prepare(q)));
    schemaInitialized = true;
  }

  const settingsRow = await db.prepare('SELECT id FROM cbt_settings WHERE id = 1').first();
  if (!settingsRow) {
    await db
      .prepare('INSERT OR IGNORE INTO cbt_settings (id, data, updated_at) VALUES (1, ?, ?)')
      .bind(JSON.stringify(DEFAULT_SETTINGS), Date.now())
      .run();
  }

  const proctorCount = await db.prepare('SELECT COUNT(*) AS cnt FROM cbt_proctors').first();
  if (!proctorCount || Number(proctorCount.cnt || 0) === 0) {
    const defaultHash = await hashPassword('123456');
    await db.batch([
      db
        .prepare('INSERT OR IGNORE INTO cbt_proctors (username, nama, pass_hash) VALUES (?, ?, ?)')
        .bind('proktor1', 'Proktor Ruang 1', defaultHash),
      db
        .prepare('INSERT OR IGNORE INTO cbt_proctor_creds (username, password) VALUES (?, ?)')
        .bind('proktor1', '123456'),
    ]);
  }
}

// =========================================================================
// HELPERS & NORMALISASI
// =========================================================================
function formatTs(date = new Date()) {
  try {
    return date.toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' });
  } catch {
    return date.toISOString();
  }
}

function normalizeNisKey(val) {
  return String(val || '').trim().replace(/^'+/, '').toLowerCase();
}

function stripLeadingZeroNisKey(val) {
  return String(val || '').trim().replace(/^'+/, '').replace(/^0+(?=\d)/, '').toLowerCase();
}

function isSameNis(a, b) {
  const ka = normalizeNisKey(a);
  const kb = normalizeNisKey(b);
  if (!ka || !kb) return false;
  return ka === kb || stripLeadingZeroNisKey(ka) === stripLeadingZeroNisKey(kb);
}

function normalizeRuangCanonical(val) {
  const raw = String(val || '').trim();
  if (!raw) return '';
  const cleaned = raw.toLowerCase().replace(/[-_.]+/g, ' ').replace(/\s+/g, ' ').replace(/\b0+(\d+)/g, '$1');
  const m = cleaned.match(/^(?:ruang|ruangan|r)?\s*(\d{1,2})$/i);
  if (m) return 'Ruang ' + parseInt(m[1], 10);
  return raw;
}

function normalizeRombel(str) {
  if (!str) return '';
  return String(str)
    .toLowerCase()
    .trim()
    .replace(/^(?:kelas|tingkat|rombel)\s*/i, '')
    .replace(/[\s\-_]/g, '');
}

function matchKelasLevel(kelasSiswa, kelasTarget) {
  const rawTarget = String(kelasTarget || '').trim();
  if (/[,;/|]/.test(rawTarget)) {
    const parts = rawTarget.split(/[,;/|]+/).map((s) => s.trim()).filter(Boolean);
    if (parts.length > 1) return parts.some((p) => matchKelasLevel(kelasSiswa, p));
  }

  const normSiswa = normalizeRombel(kelasSiswa);
  const normTarget = normalizeRombel(rawTarget);
  if (!normTarget || normTarget === 'semua' || normTarget === 'umum' || normTarget === 'all') return true;
  if (!normSiswa) return false;
  if (normSiswa === normTarget) return true;

  const parseParts = (s) => {
    let t = s;
    if (/^xii/i.test(t)) t = t.replace(/^xii/i, '12');
    else if (/^xi/i.test(t)) t = t.replace(/^xi/i, '11');
    else if (/^x/i.test(t)) t = t.replace(/^x/i, '10');
    else if (/^ix/i.test(t)) t = t.replace(/^ix/i, '9');
    else if (/^viii/i.test(t)) t = t.replace(/^viii/i, '8');
    else if (/^vii/i.test(t)) t = t.replace(/^vii/i, '7');
    else if (/^vi/i.test(t)) t = t.replace(/^vi/i, '6');
    else if (/^v/i.test(t)) t = t.replace(/^v/i, '5');
    else if (/^iv/i.test(t)) t = t.replace(/^iv/i, '4');
    else if (/^iii/i.test(t)) t = t.replace(/^iii/i, '3');
    else if (/^ii/i.test(t)) t = t.replace(/^ii/i, '2');
    else if (/^i/i.test(t)) t = t.replace(/^i/i, '1');
    const m = t.match(/^(\d+)(.*)$/);
    return m ? { tingkat: m[1], rombel: m[2] } : { tingkat: '', rombel: t };
  };

  const pSiswa = parseParts(normSiswa);
  const pTarget = parseParts(normTarget);
  if (pSiswa.tingkat && pTarget.tingkat && pSiswa.tingkat !== pTarget.tingkat) return false;

  if (pTarget.rombel) {
    if (pSiswa.rombel === pTarget.rombel) return true;
    if (pTarget.rombel.length >= 2) {
      const esc = pTarget.rombel.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      if (new RegExp('^' + esc + '\\d+$', 'i').test(pSiswa.rombel)) return true;
    }
    return false;
  }

  return Boolean(!pTarget.rombel && pTarget.tingkat && pSiswa.tingkat === pTarget.tingkat);
}

async function readSettings(db) {
  const row = await db.prepare('SELECT data FROM cbt_settings WHERE id = 1').first();
  let parsed = {};
  try {
    parsed = row && row.data ? JSON.parse(row.data) : {};
  } catch {
    parsed = {};
  }
  return { ...DEFAULT_SETTINGS, ...parsed };
}

async function appendLog(db, nis, nama, aktivitas, detail, ip = 'Cloudflare', browser = '') {
  const cleanNis = String(nis || '').trim().replace(/^'+/, '');
  await db
    .prepare('INSERT INTO cbt_logs (ts, nis, nama, aktivitas, detail, ip, browser) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind(formatTs(), cleanNis, String(nama || 'Siswa'), String(aktivitas || ''), String(detail || ''), String(ip || 'Cloudflare'), String(browser || ''))
    .run();
}

async function upsertRuangSiswa(db, nis, ruangSiswa) {
  const cleanNis = String(nis || '').trim().replace(/^'+/, '');
  const cleanRuang = normalizeRuangCanonical(ruangSiswa);
  if (!cleanNis || !cleanRuang) return '';
  await db
    .prepare('INSERT OR REPLACE INTO cbt_ruang_siswa (nis, ruang, updated_at) VALUES (?, ?, ?)')
    .bind(cleanNis, cleanRuang, formatTs())
    .run();
  return cleanRuang;
}

async function findStudentByNis(db, nisInput) {
  const clean = String(nisInput || '').trim().replace(/^'+/, '');
  if (!clean) return null;
  const exact = await db.prepare('SELECT * FROM cbt_students WHERE nis = ?').bind(clean).first();
  if (exact) return exact;
  const all = await db.prepare('SELECT * FROM cbt_students').all();
  return (all.results || []).find((s) => isSameNis(s.nis, clean)) || null;
}

const GFORM_CACHE_TTL_MS = 10 * 60 * 1000;

async function loadCachedOrFetchGForm(db, formUrlOrId, forceRefresh = false) {
  const cleanTarget = String(formUrlOrId || '').trim();
  if (!cleanTarget) {
    return { success: false, message: 'URL atau ID Google Form kosong.' };
  }
  const cacheKey = extractGFormIdStrict(cleanTarget) || cleanTarget;
  if (!forceRefresh && cacheKey) {
    try {
      const cached = await db
        .prepare('SELECT payload, updated_at FROM cbt_gform_cache WHERE form_key = ?')
        .bind(cacheKey)
        .first();
      if (cached && cached.payload && Date.now() - Number(cached.updated_at || 0) < GFORM_CACHE_TTL_MS) {
        const parsedCache = JSON.parse(cached.payload);
        if (parsedCache && parsedCache.success && Array.isArray(parsedCache.items)) {
          return parsedCache;
        }
      }
    } catch {
      // Ignore cache read error & fetch fresh
    }
  }

  const parsed = await parseGoogleFormEdge(cleanTarget);
  if (parsed && parsed.success && cacheKey) {
    try {
      await db
        .prepare('INSERT OR REPLACE INTO cbt_gform_cache (form_key, payload, updated_at) VALUES (?, ?, ?)')
        .bind(cacheKey, JSON.stringify(parsed), Date.now())
        .run();
    } catch {
      // Cache write best-effort
    }
  }
  return parsed;
}

function matchActiveGFormForStudent(gformRows, kelasSiswa, mapelSiswa) {
  const activeRows = (gformRows || []).filter(
    (g) => String(g.status || 'Aktif').trim().toLowerCase() === 'aktif' && (g.form_url || g.form_id)
  );
  if (activeRows.length === 0) return null;

  const classMatches = activeRows.filter((g) => matchKelasLevel(kelasSiswa, g.kelas || 'Semua'));
  if (classMatches.length === 0) return null;

  const normMapel = String(mapelSiswa || '').trim().toLowerCase();
  if (normMapel && normMapel !== 'umum' && normMapel !== 'semua') {
    const exactMapel = classMatches.find((g) => {
      const gm = String(g.mapel || '').trim().toLowerCase();
      return gm === normMapel || gm.includes(normMapel) || normMapel.includes(gm);
    });
    if (exactMapel) return exactMapel;
  }
  return classMatches[0];
}

class AuthError extends Error {
  constructor(code, message, status = 401) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

function requireAdmin(caller) {
  if (!caller || caller.role !== 'admin') {
    throw new AuthError('UNAUTHORIZED_ADMIN', 'Login Admin Cloudflare diperlukan.', 401);
  }
}

function requireProktorOrAdmin(caller) {
  if (!caller || (caller.role !== 'proktor' && caller.role !== 'admin')) {
    throw new AuthError('UNAUTHORIZED_PROKTOR', 'Login Proktor atau Admin diperlukan.', 401);
  }
}

function requireStudentOrAdmin(caller, targetNis) {
  if (!caller) {
    throw new AuthError('UNAUTHORIZED_SISWA', 'Sesi login siswa diperlukan.', 401);
  }
  if (caller.role === 'admin') return;
  if (caller.role === 'siswa' && (!targetNis || isSameNis(caller.sub, targetNis))) return;
  throw new AuthError('FORBIDDEN', 'Akses ditolak untuk NIS ini.', 403);
}

// =========================================================================
// MAIN HANDLER: POST /api/rpc
// =========================================================================
export async function onRequestPost({ request, env }) {
  if (!env || !env.DB) {
    return jsonResponse(
      {
        ok: false,
        errorCode: 'D1_NOT_BOUND',
        error:
          'Database Cloudflare D1 (binding: DB) belum terhubung. Buka Cloudflare Dashboard -> Pages -> Settings -> Functions -> D1 database bindings -> Add binding bernama DB.',
      },
      503
    );
  }

  const db = env.DB;
  try {
    const contentLen = parseInt(request.headers.get('content-length') || '0', 10);
    if (contentLen > MAX_BODY_BYTES) {
      return jsonResponse({ ok: false, error: 'Payload terlalu besar (>16MB).' }, 413);
    }

    const rawBody = await request.text();
    if (rawBody.length > MAX_BODY_BYTES) {
      return jsonResponse({ ok: false, error: 'Payload terlalu besar (>16MB).' }, 413);
    }

    let body;
    try {
      body = rawBody ? JSON.parse(rawBody) : {};
    } catch {
      return jsonResponse({ ok: false, error: 'Body JSON tidak valid.' }, 400);
    }

    const fnName = String(body?.fn || '').trim();
    const args = Array.isArray(body?.args) ? body.args : [];
    if (!fnName) {
      return jsonResponse({ ok: false, error: 'Parameter fn wajib diisi.' }, 400);
    }

    await ensureSchemaAndDefaults(db);
    const signingSecret = await getSigningSecret(env, db);

    const authHeader = request.headers.get('authorization') || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const caller = bearer ? await verifyAuthToken(bearer, signingSecret) : null;
    const clientIp = request.headers.get('cf-connecting-ip') || 'Cloudflare';

    let issuedAuthToken = null;
    let issuedAuthRole = null;

    const handleFn = async () => {
      switch (fnName) {
        case 'getAuthStatus': {
          const envPass = env.ADMIN_PASSCODE && String(env.ADMIN_PASSCODE).trim();
          const row = await db.prepare('SELECT value FROM cbt_admin_config WHERE key = ?').bind('admin_pass_hash').first();
          return {
            success: true,
            hasAdminPasscode: Boolean(envPass || (row && row.value)),
            usingEnvPasscode: Boolean(envPass),
            sessionValid: Boolean(caller),
            sessionRole: caller ? caller.role : null,
          };
        }

        case 'setupAdminPasscode': {
          const envPass = env.ADMIN_PASSCODE && String(env.ADMIN_PASSCODE).trim();
          if (envPass) {
            return { success: false, message: 'Passcode Admin dikelola lewat Environment Variable ADMIN_PASSCODE di Cloudflare.' };
          }
          const passcode = String(args[0] || '').trim();
          if (passcode.length < 6) {
            return { success: false, message: 'Passcode Admin minimal 6 karakter.' };
          }
          const passHash = await hashPassword(passcode);
          const ins = await db
            .prepare('INSERT OR IGNORE INTO cbt_admin_config (key, value, updated_at) VALUES (?, ?, ?)')
            .bind('admin_pass_hash', passHash, Date.now())
            .run();
          if (!ins.meta || ins.meta.changes !== 1) {
            return { success: false, message: 'Passcode Admin sudah pernah diatur sebelumnya.' };
          }
          issuedAuthToken = await signAuthToken({ role: 'admin', sub: 'admin' }, signingSecret, 28800);
          issuedAuthRole = 'admin';
          return { success: true, message: 'Passcode Admin berhasil disimpan ke Cloudflare D1.' };
        }

        case 'loginAdmin': {
          const passcode = String(args[0] || '').trim();
          const envPass = env.ADMIN_PASSCODE && String(env.ADMIN_PASSCODE).trim();
          let ok = false;
          if (envPass) {
            ok = await constantTimeEqualStrings(passcode, envPass);
          } else {
            const row = await db.prepare('SELECT value FROM cbt_admin_config WHERE key = ?').bind('admin_pass_hash').first();
            if (!row || !row.value) {
              return { success: false, needsSetup: true, message: 'Passcode Admin belum diatur.' };
            }
            ok = await verifyPassword(passcode, row.value);
          }
          if (!ok) {
            return { success: false, message: 'Passcode Admin salah!' };
          }
          issuedAuthToken = await signAuthToken({ role: 'admin', sub: 'admin' }, signingSecret, 28800);
          issuedAuthRole = 'admin';
          return { success: true };
        }

        case 'pingGasBridge': {
          return {
            success: true,
            bridgeVersion: '1.0-CLOUDFLARE-D1',
            spreadsheetId: 'CLOUDFLARE-D1',
            spreadsheetName: 'Cloudflare Pages Functions + D1 Database',
            ownerEmail: 'cloudflare-pages',
          };
        }

        case 'getAppSettings': {
          const full = await readSettings(db);
          if (caller && (caller.role === 'admin' || caller.role === 'proktor')) {
            return { success: true, data: full };
          }
          const { email_wali: _ew, token: _tok, ...publicSettings } = full;
          return { success: true, data: { ...publicSettings, token: '' } };
        }

        case 'getAdminDashboardData': {
          requireAdmin(caller);
          const [settings, studentsRes, studCredsRes, questionsRes, proctorsRes, procCredsRes, schedulesRes, gformRes, resultsRes, analisaRes, photosRes] =
            await Promise.all([
              readSettings(db),
              db.prepare('SELECT nis, nama, kelas, sesi, status FROM cbt_students ORDER BY sort_order ASC, nis ASC').all(),
              db.prepare('SELECT nis, password FROM cbt_student_creds').all(),
              db.prepare('SELECT mapel, kelas, no, soal, a, b, c, d, e, kunci, tipe_soal, kesulitan, data_akm FROM cbt_questions ORDER BY sort_order ASC, id ASC').all(),
              db.prepare('SELECT username, nama FROM cbt_proctors ORDER BY username ASC').all(),
              db.prepare('SELECT username, password FROM cbt_proctor_creds').all(),
              db.prepare('SELECT tanggal, mapel, kelas, ruang, sesi, jam_mulai, jam_selesai, token, status, proktor, pengawas, banyak_soal, jenis_ujian FROM cbt_schedules ORDER BY sort_order ASC, id ASC').all(),
              db.prepare('SELECT mapel, kelas, form_url, form_id, status, judul_form, ts FROM cbt_gform_links ORDER BY id ASC').all(),
              db.prepare('SELECT ts, nis, nama, token, skor, status FROM cbt_results ORDER BY id ASC').all(),
              db.prepare('SELECT nis, nama, token, jawaban, detail_analisa FROM cbt_analisa ORDER BY id ASC').all(),
              db.prepare('SELECT ts, nis, nama, foto_base64, token_sesi FROM cbt_photos ORDER BY id ASC').all(),
            ]);

          const studPass = {};
          for (const c of studCredsRes.results || []) studPass[c.nis] = c.password;
          const procPass = {};
          for (const p of procCredsRes.results || []) procPass[p.username] = p.password;

          const siswaRows = (studentsRes.results || []).map((s) => [s.nis, s.nama, s.kelas, s.sesi, studPass[s.nis] || '123456', s.status]);
          const soalRows = (questionsRes.results || []).map((q) => [
            q.mapel, q.kelas, q.no, q.soal, q.a, q.b, q.c, q.d, q.e, q.kunci, q.tipe_soal, q.kesulitan, q.data_akm,
          ]);
          const proktorRows = (proctorsRes.results || []).map((p) => [p.username, procPass[p.username] || '123456', p.nama]);
          const jadwalRows = (schedulesRes.results || []).map((j) => [
            j.tanggal, j.mapel, j.kelas, j.ruang, j.sesi, j.jam_mulai, j.jam_selesai, j.token || settings.token, j.status, j.proktor, j.pengawas, j.banyak_soal, j.jenis_ujian,
          ]);
          const gformRows = (gformRes.results || []).map((g) => [g.mapel, g.kelas, g.form_url, g.form_id, g.status, g.judul_form, g.ts]);
          const hasilRows = (resultsRes.results || []).map((r) => [r.ts, r.nis, r.nama, r.token, r.skor, r.status]);
          const analisaRows = (analisaRes.results || []).map((a) => [a.nis, a.nama, a.token, a.jawaban, a.detail_analisa]);
          const fotoRows = (photosRes.results || []).map((f) => [f.ts, f.nis, f.nama, f.foto_base64, f.token_sesi]);

          return {
            success: true,
            data: {
              siswa: [HEADERS.siswa, ...siswaRows],
              soal: [HEADERS.soal, ...soalRows],
              hasil: [HEADERS.hasil, ...hasilRows],
              proktor: [HEADERS.proktor, ...proktorRows],
              analisa: [HEADERS.analisa, ...analisaRows],
              jadwal: [HEADERS.jadwal, ...jadwalRows],
              settings,
              foto: [HEADERS.foto, ...fotoRows],
              gformLinks: [HEADERS.gformLinks, ...gformRows],
            },
          };
        }

        case 'saveSiswaMasal': {
          requireAdmin(caller);
          let rows = args[0];
          if (typeof rows === 'string') {
            try { rows = JSON.parse(rows); } catch { rows = []; }
          }
          const stmts = [
            db.prepare('DELETE FROM cbt_students'),
            db.prepare('DELETE FROM cbt_student_creds'),
          ];
          if (Array.isArray(rows)) {
            for (let i = 0; i < rows.length; i++) {
              const row = rows[i];
              if (!row || !String(row[0] || '').trim()) continue;
              const nis = String(row[0]).trim().replace(/^'+/, '');
              const nama = String(row[1] || 'Siswa').trim();
              const kelas = String(row[2] || 'Umum').trim();
              const sesi = String(row[3] || '1').trim();
              const pass = String(row[4] || '123456').trim();
              const status = String(row[5] || 'Offline').trim();
              const passHash = await hashPassword(pass);
              stmts.push(
                db
                  .prepare('INSERT OR REPLACE INTO cbt_students (nis, nama, kelas, sesi, pass_hash, status, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?)')
                  .bind(nis, nama, kelas, sesi, passHash, status, i + 1)
              );
              stmts.push(
                db.prepare('INSERT OR REPLACE INTO cbt_student_creds (nis, password) VALUES (?, ?)').bind(nis, pass)
              );
            }
          }
          await runBatchChunked(db, stmts);
          return { success: true };
        }

        case 'saveSoalMasal': {
          requireAdmin(caller);
          let rows = args[0];
          if (typeof rows === 'string') {
            try { rows = JSON.parse(rows); } catch { rows = []; }
          }
          const stmts = [db.prepare('DELETE FROM cbt_questions')];
          if (Array.isArray(rows) && rows.length > 0) {
            let runMapel = 'Umum';
            let runKelas = 'Semua';
            for (let i = 0; i < rows.length; i++) {
              const r = Array.isArray(rows[i]) ? rows[i] : [];
              if (r.every((c) => !String(c || '').trim())) continue;
              if (String(r[0] || '').trim()) runMapel = String(r[0]).trim();
              if (String(r[1] || '').trim()) runKelas = String(r[1]).trim();
              const noStr = String(r[2] || i + 1).trim();
              stmts.push(
                db
                  .prepare(
                    'INSERT INTO cbt_questions (sort_order, mapel, kelas, no, soal, a, b, c, d, e, kunci, tipe_soal, kesulitan, data_akm) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
                  )
                  .bind(
                    i + 1,
                    runMapel,
                    runKelas,
                    noStr,
                    String(r[3] || ''),
                    String(r[4] || ''),
                    String(r[5] || ''),
                    String(r[6] || ''),
                    String(r[7] || ''),
                    String(r[8] || ''),
                    String(r[9] || 'A'),
                    String(r[10] || 'PG'),
                    String(r[11] || 'SEDANG'),
                    String(r[12] || '')
                  )
              );
            }
          }
          await runBatchChunked(db, stmts);
          return { success: true };
        }

        case 'saveProktorMasal': {
          requireAdmin(caller);
          let rows = args[0];
          if (typeof rows === 'string') {
            try { rows = JSON.parse(rows); } catch { rows = []; }
          }
          const stmts = [
            db.prepare('DELETE FROM cbt_proctors'),
            db.prepare('DELETE FROM cbt_proctor_creds'),
          ];
          if (Array.isArray(rows)) {
            for (const row of rows) {
              if (!row || !String(row[0] || '').trim()) continue;
              const uname = String(row[0]).trim().toLowerCase();
              const pass = String(row[1] || '123456').trim();
              const nama = String(row[2] || uname).trim();
              const passHash = await hashPassword(pass);
              stmts.push(
                db.prepare('INSERT OR REPLACE INTO cbt_proctors (username, nama, pass_hash) VALUES (?, ?, ?)').bind(uname, nama, passHash)
              );
              stmts.push(
                db.prepare('INSERT OR REPLACE INTO cbt_proctor_creds (username, password) VALUES (?, ?)').bind(uname, pass)
              );
            }
          }
          await runBatchChunked(db, stmts);
          return { success: true };
        }

        case 'saveJadwalMasal': {
          requireAdmin(caller);
          let rows = args[0];
          if (typeof rows === 'string') {
            try { rows = JSON.parse(rows); } catch { rows = []; }
          }
          const stmts = [db.prepare('DELETE FROM cbt_schedules')];
          if (Array.isArray(rows)) {
            for (let i = 0; i < rows.length; i++) {
              const r = Array.isArray(rows[i]) ? rows[i] : [];
              if (r.every((c) => !String(c || '').trim())) continue;
              stmts.push(
                db
                  .prepare(
                    'INSERT INTO cbt_schedules (sort_order, tanggal, mapel, kelas, ruang, sesi, jam_mulai, jam_selesai, token, status, proktor, pengawas, banyak_soal, jenis_ujian) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
                  )
                  .bind(
                    i + 1,
                    String(r[0] || ''),
                    String(r[1] || 'Umum'),
                    String(r[2] || 'Semua'),
                    String(r[3] || 'Ruang 1'),
                    String(r[4] || 'Semua'),
                    String(r[5] || ''),
                    String(r[6] || ''),
                    String(r[7] || ''),
                    String(r[8] || 'Aktif'),
                    String(r[9] || ''),
                    String(r[10] || ''),
                    String(r[11] || ''),
                    String(r[12] || 'CBT')
                  )
              );
            }
          }
          await runBatchChunked(db, stmts);
          return { success: true };
        }

        case 'saveSettingUjian': {
          requireAdmin(caller);
          const settingsObj = args[0];
          if (settingsObj && typeof settingsObj === 'object') {
            const cur = await readSettings(db);
            const sanitized = {};
            for (const [k, v] of Object.entries(settingsObj)) {
              sanitized[k] = v === undefined || v === null ? '' : String(v);
            }
            const next = { ...cur, ...sanitized };
            await db
              .prepare('INSERT OR REPLACE INTO cbt_settings (id, data, updated_at) VALUES (1, ?, ?)')
              .bind(JSON.stringify(next), Date.now())
              .run();
          }
          return { success: true };
        }

        case 'saveGoogleFormLinks': {
          requireAdmin(caller);
          let rows = args[0];
          if (typeof rows === 'string') {
            try { rows = JSON.parse(rows); } catch { rows = []; }
          }
          const stmts = [db.prepare('DELETE FROM cbt_gform_links')];
          if (Array.isArray(rows)) {
            for (const r of rows) {
              if (!Array.isArray(r) || r.every((c) => !String(c || '').trim())) continue;
              stmts.push(
                db
                  .prepare('INSERT INTO cbt_gform_links (mapel, kelas, form_url, form_id, status, judul_form, ts) VALUES (?, ?, ?, ?, ?, ?, ?)')
                  .bind(String(r[0] || ''), String(r[1] || 'Semua'), String(r[2] || ''), String(r[3] || ''), String(r[4] || 'Aktif'), String(r[5] || ''), String(r[6] || ''))
              );
            }
          }
          await runBatchChunked(db, stmts);
          return { success: true };
        }

        case 'clearHasilUjian': {
          requireAdmin(caller);
          await db.batch([
            db.prepare('DELETE FROM cbt_results'),
            db.prepare('DELETE FROM cbt_analisa'),
            db.prepare('DELETE FROM cbt_temp_sessions'),
            db.prepare('DELETE FROM cbt_device_bindings'),
            db.prepare('DELETE FROM cbt_photos'),
            db.prepare('DELETE FROM cbt_ruang_siswa'),
            db.prepare('DELETE FROM cbt_logs'),
            db.prepare("UPDATE cbt_students SET status = 'Offline'"),
          ]);
          return { success: true };
        }

        case 'arsipDanResetSemester': {
          requireAdmin(caller);
          const namaArsip = String(args[0] || `Arsip_${new Date().getFullYear()}`).slice(0, 100);
          const [resRows, anaRows, stuRows] = await Promise.all([
            db.prepare('SELECT ts, nis, nama, token, skor, status FROM cbt_results').all(),
            db.prepare('SELECT nis, nama, token, jawaban, detail_analisa FROM cbt_analisa').all(),
            db.prepare('SELECT nis, nama, kelas, sesi, status FROM cbt_students').all(),
          ]);
          const hasilList = resRows.results || [];
          const archiveId = `arsip_${Date.now()}_${namaArsip.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32)}`;
          const totalHasil = hasilList.length;
          let sum = 0;
          for (const h of hasilList) sum += Number(h.skor) || 0;
          const rataRata = totalHasil > 0 ? Math.round((sum / totalHasil) * 10) / 10 : 0;

          const payload = {
            id: archiveId,
            namaArsip,
            totalHasil,
            rataRata,
            hasilList,
            analisaList: anaRows.results || [],
            siswaCount: (stuRows.results || []).length,
          };

          await db.batch([
            db
              .prepare('INSERT INTO cbt_archives (id, nama_arsip, payload, created_at) VALUES (?, ?, ?, ?)')
              .bind(archiveId, namaArsip, JSON.stringify(payload), Date.now()),
            db.prepare('DELETE FROM cbt_results'),
            db.prepare('DELETE FROM cbt_analisa'),
            db.prepare('DELETE FROM cbt_temp_sessions'),
            db.prepare('DELETE FROM cbt_device_bindings'),
            db.prepare('DELETE FROM cbt_photos'),
            db.prepare('DELETE FROM cbt_ruang_siswa'),
            db.prepare('DELETE FROM cbt_logs'),
            db.prepare("UPDATE cbt_students SET status = 'Offline'"),
          ]);
          return {
            success: true,
            message: `Arsip "${namaArsip}" (${totalHasil} hasil) tersimpan di Cloudflare D1 & semester aktif berhasil di-reset.`,
          };
        }

        case 'getDaftarArsip': {
          requireAdmin(caller);
          const rows = await db.prepare('SELECT id, nama_arsip, payload, created_at FROM cbt_archives ORDER BY created_at DESC').all();
          const data = (rows.results || []).map((r) => {
            let p = {};
            try { p = JSON.parse(r.payload); } catch {}
            return { id: r.id, nama: r.nama_arsip, totalHasil: p.totalHasil || 0, rataRata: p.rataRata || 0 };
          });
          return { success: true, data };
        }

        case 'loadDataArsip': {
          requireAdmin(caller);
          const id = String(args[0] || '').trim();
          const row = await db.prepare('SELECT payload FROM cbt_archives WHERE id = ?').bind(id).first();
          if (!row) return { success: false, message: 'Arsip tidak ditemukan.' };
          return { success: true, data: JSON.parse(row.payload) };
        }

        case 'hapusArsip': {
          requireAdmin(caller);
          const id = String(args[0] || '').trim();
          await db.prepare('DELETE FROM cbt_archives WHERE id = ?').bind(id).run();
          return { success: true, message: 'Arsip berhasil dihapus dari D1.' };
        }

        case 'saveFotoSiswaAdmin': {
          requireAdmin(caller);
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          const nama = String(args[1] || 'Siswa').slice(0, 160);
          const fotoBase64 = String(args[2] || '').slice(0, 350000);
          await db.prepare('DELETE FROM cbt_photos WHERE nis = ? AND token_sesi = ?').bind(nis, 'ADMIN_REG').run();
          await db
            .prepare('INSERT INTO cbt_photos (ts, nis, nama, foto_base64, token_sesi) VALUES (?, ?, ?, ?, ?)')
            .bind(formatTs(), nis, nama, fotoBase64, 'ADMIN_REG')
            .run();
          return { success: true, message: `Pasfoto NIS ${nis} berhasil disimpan ke Cloudflare D1.` };
        }

        case 'autoAlokasiRuangSesi': {
          requireAdmin(caller);
          const cap = Math.max(1, parseInt(args[0], 10) || 20);
          const maxSesi = Math.max(1, parseInt(args[1], 10) || 2);
          const stuRes = await db.prepare('SELECT nis FROM cbt_students ORDER BY sort_order ASC, nis ASC').all();
          const list = stuRes.results || [];
          if (list.length === 0) return { success: false, message: 'Data Siswa masih kosong.' };

          let ruangNum = 1;
          let sesiNum = 1;
          let inRoom = 0;
          const stmts = [];
          const ts = formatTs();

          for (const s of list) {
            const ruangName = 'Ruang ' + ruangNum;
            stmts.push(db.prepare('UPDATE cbt_students SET sesi = ? WHERE nis = ?').bind(String(sesiNum), s.nis));
            stmts.push(
              db.prepare('INSERT OR REPLACE INTO cbt_ruang_siswa (nis, ruang, updated_at) VALUES (?, ?, ?)').bind(s.nis, ruangName, ts)
            );
            inRoom++;
            if (inRoom >= cap) {
              inRoom = 0;
              sesiNum++;
              if (sesiNum > maxSesi) {
                sesiNum = 1;
                ruangNum++;
              }
            }
          }
          await runBatchChunked(db, stmts);
          return {
            success: true,
            message: `Berhasil mengalokasikan ${list.length} siswa ke Ruang 1 s/d Ruang ${ruangNum} (${maxSesi} sesi/ruang) di D1.`,
          };
        }

        case 'loginSiswa': {
          const cleanNis = String(args[0] || '').trim().replace(/^'+/, '');
          const cleanPwd = String(args[1] || '').trim();
          const token = String(args[2] || '').trim();
          const deviceId = String(args[3] || '').trim();
          const deviceDesc = String(args[4] || '').trim();

          const stu = await findStudentByNis(db, cleanNis);
          if (!stu || !(await verifyPassword(cleanPwd, stu.pass_hash))) {
            return { success: false, message: 'NIS atau Password salah!' };
          }

          const resultsRes = await db.prepare('SELECT ts, token, skor, status FROM cbt_results WHERE nis = ?').bind(stu.nis).all();
          const riwayat = (resultsRes.results || []).map((r) => ({
            tanggal: r.ts,
            token: r.token,
            skor: r.skor,
            status: r.status,
          }));

          if (token) {
            const upperTok = token.toUpperCase();
            if (riwayat.some((r) => String(r.token || '').trim().toUpperCase() === upperTok)) {
              return { success: false, message: 'Anda sudah menyelesaikan ujian untuk Sesi / Mata Pelajaran ini.' };
            }
          }

          if (deviceId) {
            const settings = await readSettings(db);
            const binding = await db.prepare('SELECT device_id FROM cbt_device_bindings WHERE nis = ?').bind(stu.nis).first();
            if (binding && binding.device_id !== deviceId && settings.device_lock === 'Ya') {
              return {
                success: false,
                message: 'Kunci Perangkat Aktif! Akun ini terikat pada perangkat lain. Minta Proktor untuk reset akun Anda.',
              };
            }
            if (!binding) {
              await db
                .prepare('INSERT OR REPLACE INTO cbt_device_bindings (nis, device_id, info, bound_at) VALUES (?, ?, ?, ?)')
                .bind(stu.nis, deviceId, deviceDesc.slice(0, 120) || 'Cloudflare Browser', formatTs())
                .run();
            }
          }

          if (stu.status === 'Sedang Ujian') {
            return {
              success: false,
              message: 'Akun sedang aktif di perangkat lain. Lapor ke proktor untuk mereset akun.',
            };
          }

          const tempRow = await db.prepare('SELECT answers, time_left FROM cbt_temp_sessions WHERE nis = ?').bind(stu.nis).first();
          const tempState = tempRow
            ? { answers: tempRow.answers || '{}', timeLeft: parseInt(tempRow.time_left, 10) || 0 }
            : null;

          const schedRes = await db.prepare('SELECT mapel, kelas, ruang, sesi, status, jenis_ujian FROM cbt_schedules ORDER BY sort_order ASC, id ASC').all();
          let activeMapel = '';
          let activeRuang = 'Ruang 1';
          let activeJenis = 'CBT';
          for (const j of schedRes.results || []) {
            const st = String(j.status || 'Aktif').trim().toLowerCase();
            if (st === 'aktif' || !st) {
              const sesiOk = !j.sesi || j.sesi.toLowerCase() === 'semua' || j.sesi === stu.sesi;
              const kelasOk = matchKelasLevel(stu.kelas, j.kelas);
              if (sesiOk && kelasOk && j.mapel) {
                activeMapel = j.mapel;
                activeRuang = j.ruang || 'Ruang 1';
                activeJenis = j.jenis_ujian || 'CBT';
                break;
              }
            }
          }

          const gformRes = await db
            .prepare('SELECT mapel, kelas, form_url, form_id, status, judul_form FROM cbt_gform_links ORDER BY id ASC')
            .all();
          const matchedGform = matchActiveGFormForStudent(gformRes.results || [], stu.kelas, activeMapel);
          if (matchedGform) {
            if (!activeMapel) activeMapel = matchedGform.mapel || 'Umum';
            activeJenis = 'Google Form CBT';
          }

          const ruangRow = await db.prepare('SELECT ruang FROM cbt_ruang_siswa WHERE nis = ?').bind(stu.nis).first();
          await db.prepare("UPDATE cbt_students SET status = 'Sedang Ujian' WHERE nis = ?").bind(stu.nis).run();
          await appendLog(db, stu.nis, stu.nama, 'Login', 'Siswa login sesi baru (Cloudflare D1)', clientIp, deviceDesc.slice(0, 120));

          issuedAuthToken = await signAuthToken({ role: 'siswa', sub: stu.nis }, signingSecret, 43200);
          issuedAuthRole = 'siswa';

          return {
            success: true,
            data: {
              nis: stu.nis,
              nama: stu.nama,
              kelas: stu.kelas,
              sesi: stu.sesi,
              statusLogin: stu.status,
              riwayat,
              tempState,
              mapel: activeMapel || 'Umum',
              ruang: activeRuang,
              jenis_ujian: activeJenis,
              selectedRuang: ruangRow && ruangRow.ruang ? normalizeRuangCanonical(ruangRow.ruang) : undefined,
              ...(matchedGform
                ? {
                    gformLink: {
                      mapel: matchedGform.mapel || activeMapel || 'Umum',
                      kelas: matchedGform.kelas || 'Semua',
                      formUrl: matchedGform.form_url || '',
                      formId: matchedGform.form_id || '',
                      judulForm: matchedGform.judul_form || '',
                    },
                  }
                : {}),
            },
          };
        }

        case 'reauthSiswa': {
          const cleanNis = String(args[0] || '').trim().replace(/^'+/, '');
          const cleanPwd = String(args[1] || '').trim();
          const stu = await findStudentByNis(db, cleanNis);
          if (!stu || !(await verifyPassword(cleanPwd, stu.pass_hash))) {
            return { success: false, message: 'NIS atau Password tidak cocok.' };
          }
          issuedAuthToken = await signAuthToken({ role: 'siswa', sub: stu.nis }, signingSecret, 43200);
          issuedAuthRole = 'siswa';
          return { success: true };
        }

        case 'getSoalUjian': {
          if (!caller) {
            throw new AuthError('UNAUTHORIZED_SISWA', 'Silakan login siswa terlebih dahulu.', 401);
          }
          const kelasSiswa = String(args[0] || '').toLowerCase().trim();
          let targetMapel = String(args[1] || '').toLowerCase().trim();
          let gformOverrideUrl = String(args[2] || '').trim();

          if (!gformOverrideUrl) {
            const gfRows = await db
              .prepare('SELECT mapel, kelas, form_url, form_id, status FROM cbt_gform_links ORDER BY id ASC')
              .all();
            const activeGf = matchActiveGFormForStudent(gfRows.results || [], kelasSiswa, targetMapel);
            if (activeGf) {
              gformOverrideUrl = activeGf.form_url || activeGf.form_id || '';
            }
          }

          if (gformOverrideUrl) {
            const parsedGf = await loadCachedOrFetchGForm(db, gformOverrideUrl, false);
            if (!parsedGf || !parsedGf.success || !Array.isArray(parsedGf.items) || parsedGf.items.length === 0) {
              return {
                success: false,
                source: 'GOOGLE_FORM',
                message: (parsedGf && parsedGf.message) || 'Gagal memuat Google Form. Pastikan link form aktif & publik.',
              };
            }
            return {
              success: true,
              source: 'GOOGLE_FORM',
              mapel: parsedGf.formTitle || args[1] || 'Ujian Google Form',
              gformMeta: {
                submitMode: parsedGf.submitMode || 'HTTP_POST',
                formId: parsedGf.formId || '',
                formUrl: parsedGf.formUrl || '',
                formResponseUrl: parsedGf.formResponseUrl || '',
                fbzx: parsedGf.fbzx || '',
                formTitle: parsedGf.formTitle || '',
                formDescription: parsedGf.formDescription || '',
                sections: parsedGf.sections || [],
              },
              items: parsedGf.items,
            };
          }

          const qRes = await db
            .prepare('SELECT mapel, kelas, no, soal, a, b, c, d, e, kunci, tipe_soal, kesulitan, data_akm FROM cbt_questions ORDER BY sort_order ASC, id ASC')
            .all();
          const allSoal = (qRes.results || []).filter((q) => q.soal || q.a);
          if (allSoal.length === 0) {
            return { success: true, source: 'BANK_SOAL', data: [] };
          }

          if (!targetMapel || targetMapel === 'umum' || targetMapel === 'semua') {
            const schedRes = await db.prepare('SELECT mapel, kelas, status FROM cbt_schedules ORDER BY sort_order ASC, id ASC').all();
            for (const j of schedRes.results || []) {
              const st = String(j.status || '').toLowerCase().trim();
              if ((st === 'aktif' || !st) && matchKelasLevel(kelasSiswa, j.kelas)) {
                targetMapel = String(j.mapel || '').toLowerCase().trim();
                break;
              }
            }
          }

          if (!targetMapel || targetMapel === 'umum' || targetMapel === 'semua') {
            const matchBank = allSoal.find((q) => matchKelasLevel(kelasSiswa, q.kelas) && q.mapel);
            if (matchBank) targetMapel = String(matchBank.mapel || '').toLowerCase().trim();
          }

          let mapelFiltered = [];
          if (targetMapel && targetMapel !== 'semua' && targetMapel !== 'umum') {
            mapelFiltered = allSoal.filter((q) => {
              const m = String(q.mapel || '').toLowerCase().trim();
              return m === targetMapel || m.includes(targetMapel) || targetMapel.includes(m);
            });
          }
          if (mapelFiltered.length === 0) {
            const firstMapel = String(allSoal[0].mapel || '').toLowerCase().trim();
            mapelFiltered = allSoal.filter((q) => String(q.mapel || '').toLowerCase().trim() === firstMapel);
            targetMapel = firstMapel;
          }

          let classFiltered = [];
          if (kelasSiswa && kelasSiswa !== 'semua' && kelasSiswa !== 'umum') {
            classFiltered = mapelFiltered.filter((q) => matchKelasLevel(kelasSiswa, q.kelas));
          }
          let finalSoal = classFiltered;
          if (finalSoal.length === 0) {
            const gen = mapelFiltered.filter((q) => {
              const k = String(q.kelas || '').toLowerCase().trim();
              return k === 'semua' || k === 'umum' || !k;
            });
            finalSoal = gen.length > 0 ? gen : mapelFiltered;
          }

          const formatted = finalSoal.map((q) => [
            q.no || '', q.soal || '', q.a || '', q.b || '', q.c || '', q.d || '', q.e || '', q.kunci || 'A', q.tipe_soal || 'PG', q.kesulitan || 'SEDANG', q.data_akm || '',
          ]);
          return { success: true, source: 'BANK_SOAL', data: formatted, mapel: targetMapel };
        }

        case 'saveRuangSiswa': {
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          requireStudentOrAdmin(caller, nis);
          const cleanRuang = await upsertRuangSiswa(db, nis, args[1]);
          if (!nis || !cleanRuang) return { success: false };
          return { success: true, ruang: cleanRuang };
        }

        case 'saveJawabanSementara': {
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          requireStudentOrAdmin(caller, nis);
          const answersStr = String(args[1] || '{}');
          const timeLeft = parseInt(args[2], 10) || 0;
          const ruangSiswa = args[3];
          const totalSoal = parseInt(args[4], 10) || 0;

          if (ruangSiswa && String(ruangSiswa).trim()) {
            await upsertRuangSiswa(db, nis, ruangSiswa);
          }

          const stu = await findStudentByNis(db, nis);
          if (stu && stu.status === 'Selesai') {
            await db.prepare('DELETE FROM cbt_temp_sessions WHERE nis = ?').bind(stu.nis).run();
            return { success: true, forceStop: true };
          }
          const canonicalNis = stu ? stu.nis : nis;
          await db
            .prepare('INSERT OR REPLACE INTO cbt_temp_sessions (nis, answers, time_left, total_soal, updated_at) VALUES (?, ?, ?, ?, ?)')
            .bind(canonicalNis, answersStr, timeLeft, totalSoal, Date.now())
            .run();
          return { success: true, forceStop: false };
        }

        case 'uploadWebcamLog': {
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          requireStudentOrAdmin(caller, nis);
          const nama = String(args[1] || 'Siswa').slice(0, 160);
          const foto = String(args[2] || '').slice(0, 350000);
          const token = String(args[3] || '').slice(0, 64);
          await db
            .prepare('INSERT INTO cbt_photos (ts, nis, nama, foto_base64, token_sesi) VALUES (?, ?, ?, ?, ?)')
            .bind(formatTs(), nis, nama, foto, token)
            .run();
          return { success: true };
        }

        case 'laporKecurangan': {
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          requireStudentOrAdmin(caller, nis);
          const nama = String(args[1] || 'Siswa').slice(0, 160);
          const alasan = String(args[2] || 'Siswa terdeteksi membuka tab lain / keluar layar ujian').slice(0, 500);
          await appendLog(db, nis, nama, 'Pelanggaran', alasan, clientIp, 'Lockdown Mode');
          return { success: true };
        }

        case 'laporSuaraMencurigakan': {
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          requireStudentOrAdmin(caller, nis);
          const nama = String(args[1] || 'Siswa').slice(0, 160);
          await appendLog(db, nis, nama, 'Pelanggaran Suara', 'Terdeteksi suara di atas ambang batas', clientIp, 'AI Audio');
          return { success: true };
        }

        case 'submitUjian': {
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          requireStudentOrAdmin(caller, nis);
          const nama = String(args[1] || '');
          const token = String(args[2] || '');
          const score = args[3] ?? 0;
          const status = String(args[4] || 'Selesai');
          const answersStr = String(args[5] || '{}');
          const detailAnalisaStr = String(args[6] || '');
          const hashSig = String(args[7] || '');
          const gformPayloadRaw = String(args[8] || '').trim();
          const ruangSiswa = args[9];

          if (ruangSiswa && String(ruangSiswa).trim()) {
            await upsertRuangSiswa(db, nis, ruangSiswa);
          }

          let gformSubmitted = false;
          let gformNote = '';
          if (gformPayloadRaw) {
            try {
              const gfPayload = JSON.parse(gformPayloadRaw);
              if (gfPayload && (gfPayload.formResponseUrl || gfPayload.formUrl)) {
                const gfRes = await submitGoogleFormEdge(gfPayload);
                gformSubmitted = Boolean(gfRes && gfRes.gformSubmitted);
                gformNote = (gfRes && gfRes.note) || '';
              }
            } catch {
              gformNote = 'Payload Google Form tidak valid';
            }
          }

          const finalStatus = hashSig ? `${status} [SHA256:${hashSig.substring(0, 8)}]` : status;
          const stu = await findStudentByNis(db, nis);
          const canonicalNis = stu ? stu.nis : nis;

          await db.batch([
            db
              .prepare('INSERT INTO cbt_results (ts, nis, nama, token, skor, status) VALUES (?, ?, ?, ?, ?, ?)')
              .bind(formatTs(), canonicalNis, nama, token, String(score), finalStatus),
            db
              .prepare('INSERT INTO cbt_analisa (nis, nama, token, jawaban, detail_analisa) VALUES (?, ?, ?, ?, ?)')
              .bind(canonicalNis, nama, token, answersStr, hashSig ? `${detailAnalisaStr}|HASH:${hashSig}` : detailAnalisaStr),
            db.prepare("UPDATE cbt_students SET status = 'Selesai' WHERE nis = ?").bind(canonicalNis),
            db.prepare('DELETE FROM cbt_temp_sessions WHERE nis = ?').bind(canonicalNis),
          ]);
          const logDetail = gformPayloadRaw
            ? `Ujian Selesai (Skor: ${score}, Google Form: ${gformSubmitted ? 'Terkirim' : gformNote || 'Tersimpan D1'})`
            : `Ujian Selesai (Skor: ${score})`;
          await appendLog(db, canonicalNis, nama, 'Selesai', logDetail, clientIp, 'Cloudflare D1');
          return { success: true, score, gformSubmitted, gformNote };
        }

        case 'loginProktor': {
          const uname = String(args[0] || '').trim().toLowerCase();
          const pwd = String(args[1] || '').trim();
          const proc = await db.prepare('SELECT username, nama, pass_hash FROM cbt_proctors WHERE username = ?').bind(uname).first();
          if (!proc || !(await verifyPassword(pwd, proc.pass_hash))) {
            return { success: false, message: 'Username atau Password Proktor salah!' };
          }
          issuedAuthToken = await signAuthToken({ role: 'proktor', sub: proc.username }, signingSecret, 28800);
          issuedAuthRole = 'proktor';
          return { success: true, nama: proc.nama || proc.username };
        }

        case 'getProktorDashboardData': {
          requireProktorOrAdmin(caller);
          const [settings, stuRes, logRes, schedRes, photoRes, ruangRes, tempRes] = await Promise.all([
            readSettings(db),
            db.prepare('SELECT nis, nama, kelas, sesi, status FROM cbt_students ORDER BY sort_order ASC, nis ASC').all(),
            db.prepare('SELECT ts, nis, nama, aktivitas, detail, ip, browser FROM cbt_logs ORDER BY id DESC LIMIT 500').all(),
            db.prepare('SELECT tanggal, mapel, kelas, ruang, sesi, jam_mulai, jam_selesai, token, status, proktor, pengawas, banyak_soal, jenis_ujian FROM cbt_schedules ORDER BY sort_order ASC, id ASC').all(),
            db.prepare('SELECT ts, nis, nama, foto_base64, token_sesi FROM cbt_photos ORDER BY id DESC LIMIT 200').all(),
            db.prepare('SELECT nis, ruang FROM cbt_ruang_siswa').all(),
            db.prepare('SELECT nis, answers, time_left, total_soal FROM cbt_temp_sessions').all(),
          ]);

          const dataSiswa = (stuRes.results || []).map((s) => [s.nis, s.nama, s.kelas, s.sesi, '', s.status]);
          const dataLog = (logRes.results || []).reverse().map((l) => [l.ts, l.nis, l.nama, l.aktivitas, l.detail, l.ip, l.browser]);
          const dataJadwal = (schedRes.results || []).map((j) => [
            j.tanggal, j.mapel, j.kelas, j.ruang, j.sesi, j.jam_mulai, j.jam_selesai, j.token || settings.token, j.status, j.proktor, j.pengawas, j.banyak_soal, j.jenis_ujian,
          ]);
          const dataFoto = (photoRes.results || []).reverse().map((f) => [f.ts, f.nis, f.nama, f.foto_base64, f.token_sesi]);

          const ruangMap = {};
          for (const r of ruangRes.results || []) {
            ruangMap[r.nis] = normalizeRuangCanonical(r.ruang);
          }

          const progressMap = {};
          for (const t of tempRes.results || []) {
            let answeredCount = 0;
            try {
              const obj = JSON.parse(t.answers || '{}');
              answeredCount = Object.keys(obj).filter((k) => {
                const v = obj[k];
                if (v === null || v === undefined) return false;
                if (typeof v === 'string') return v.trim() !== '' && v !== '{}';
                if (Array.isArray(v)) return v.length > 0;
                if (typeof v === 'object') return Object.keys(v).length > 0;
                return true;
              }).length;
            } catch {}
            progressMap[t.nis] = {
              answeredCount,
              timeLeft: parseInt(t.time_left, 10) || 0,
              totalSoal: parseInt(t.total_soal, 10) || 0,
            };
          }

          return {
            success: true,
            data: {
              siswa: dataSiswa,
              log: dataLog,
              settings,
              jadwal: dataJadwal,
              foto: dataFoto,
              ruangMap,
              progressMap,
            },
          };
        }

        case 'unlockSiswa': {
          requireProktorOrAdmin(caller);
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          const stu = await findStudentByNis(db, nis);
          const canonicalNis = stu ? stu.nis : nis;
          const namaSiswa = stu ? stu.nama : 'Siswa';
          await db.batch([
            db.prepare("UPDATE cbt_students SET status = 'Offline' WHERE nis = ?").bind(canonicalNis),
            db.prepare('DELETE FROM cbt_device_bindings WHERE nis = ?').bind(canonicalNis),
          ]);
          await appendLog(db, canonicalNis, namaSiswa, 'Reset', 'Proktor mereset sesi login & perangkat', clientIp, 'Proktor');
          return { success: true, message: `Sesi login NIS ${canonicalNis} berhasil di-reset.` };
        }

        case 'forceSelesaiUjian': {
          requireProktorOrAdmin(caller);
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          const stu = await findStudentByNis(db, nis);
          const canonicalNis = stu ? stu.nis : nis;
          const namaSiswa = stu ? stu.nama : 'Siswa';
          const temp = await db.prepare('SELECT answers FROM cbt_temp_sessions WHERE nis = ?').bind(canonicalNis).first();
          const savedAns = (temp && temp.answers) || '{}';
          const settings = await readSettings(db);
          const activeTok = settings.token || '-';

          await db.batch([
            db.prepare("UPDATE cbt_students SET status = 'Selesai' WHERE nis = ?").bind(canonicalNis),
            db.prepare('DELETE FROM cbt_temp_sessions WHERE nis = ?').bind(canonicalNis),
            db
              .prepare('INSERT INTO cbt_results (ts, nis, nama, token, skor, status) VALUES (?, ?, ?, ?, ?, ?)')
              .bind(formatTs(), canonicalNis, namaSiswa, activeTok, 'Force Submit', 'Selesai (Oleh Proktor)'),
            db
              .prepare('INSERT INTO cbt_analisa (nis, nama, token, jawaban, detail_analisa) VALUES (?, ?, ?, ?, ?)')
              .bind(canonicalNis, namaSiswa, activeTok, savedAns, 'Dihentikan Paksa'),
          ]);
          await appendLog(db, canonicalNis, namaSiswa, 'Force Selesai', 'Dihentikan paksa oleh Proktor', clientIp, 'Proktor');
          return { success: true, message: `Ujian NIS ${canonicalNis} berhasil dihentikan paksa.` };
        }

        case 'updateTokenUjian': {
          requireProktorOrAdmin(caller);
          const tok = String(args[0] || '').trim().slice(0, 32);
          const cur = await readSettings(db);
          cur.token = tok;
          await db.batch([
            db.prepare('INSERT OR REPLACE INTO cbt_settings (id, data, updated_at) VALUES (1, ?, ?)').bind(JSON.stringify(cur), Date.now()),
            db.prepare('UPDATE cbt_schedules SET token = ?').bind(tok),
          ]);
          return { success: true, message: 'Token diperbarui: ' + tok };
        }

        case 'submitJawabanHybridLJK': {
          requireProktorOrAdmin(caller);
          const nis = String(args[0] || '').trim().replace(/^'+/, '');
          const nama = String(args[1] || '');
          const token = String(args[2] || 'HYBRID-OMR');
          const score = String(args[3] ?? 0);
          const status = String(args[4] || 'Hybrid LJK');
          const ansStr = String(args[5] || '{}');
          const detail = String(args[6] || 'OMR Kertas');
          await db.batch([
            db
              .prepare('INSERT INTO cbt_results (ts, nis, nama, token, skor, status) VALUES (?, ?, ?, ?, ?, ?)')
              .bind(formatTs(), nis, nama, token, score, status),
            db
              .prepare('INSERT INTO cbt_analisa (nis, nama, token, jawaban, detail_analisa) VALUES (?, ?, ?, ?, ?)')
              .bind(nis, nama, token, ansStr, detail),
          ]);
          return { success: true, message: `Data LJK Hybrid NIS ${nis} berhasil disimpan ke Cloudflare D1.` };
        }

        case 'kirimEmailLaporanHasil': {
          requireAdmin(caller);
          return { success: true, message: 'Ringkasan nilai tersimpan di Cloudflare D1 (pengiriman email otomatis dinonaktifkan di mode Cloudflare).' };
        }

        case 'listGoogleFormsFromDrive': {
          requireAdmin(caller);
          const qStr = String(args[0] || '').trim().toLowerCase();
          const savedRows = await db
            .prepare('SELECT mapel, kelas, form_url, form_id, judul_form, ts FROM cbt_gform_links ORDER BY id DESC')
            .all();
          const forms = (savedRows.results || [])
            .filter((r) => !qStr || `${r.judul_form} ${r.mapel} ${r.kelas}`.toLowerCase().includes(qStr))
            .map((r) => ({
              id: r.form_id || r.form_url,
              name: r.judul_form || r.mapel || 'Google Form CBT',
              url: r.form_url,
              lastUpdated: r.ts || '',
            }));
          return {
            success: true,
            source: 'CLOUDFLARE_D1',
            forms,
            message:
              forms.length > 0
                ? 'Menampilkan Google Form yang tersimpan di Cloudflare D1.'
                : 'Belum ada tautan Google Form tersimpan. Tempel URL Google Form publik di panel bawah lalu klik Cek Isi Form.',
          };
        }

        case 'inspectGoogleFormLink': {
          requireAdmin(caller);
          const target = String(args[0] || '').trim();
          const parsed = await loadCachedOrFetchGForm(db, target, true);
          return parsed;
        }

        case 'importSoalFromGoogleForm': {
          requireAdmin(caller);
          const target = String(args[0] || '').trim();
          const targetMapel = String(args[1] || 'Umum').trim();
          const targetKelas = String(args[2] || 'Semua').trim();
          const parsed = await loadCachedOrFetchGForm(db, target, true);
          if (!parsed || !parsed.success) return parsed;
          const soal = formatGFormItemsToBankSoalRows(parsed, targetMapel, targetKelas);
          return {
            success: soal.length > 0,
            title: parsed.title || parsed.formTitle || targetMapel,
            total: soal.length,
            soal,
            message: soal.length > 0 ? undefined : 'Tidak ditemukan item pertanyaan di Google Form ini.',
          };
        }

        case 'importSoalFromGoogleDrive': {
          requireAdmin(caller);
          return {
            success: false,
            message: 'Mode 100% Cloudflare tidak mengakses Google Drive API. Gunakan link Google Form publik atau unggah Word (.docx) / Excel (.xlsx) di Bank Soal.',
          };
        }

        default:
          return { __unknownFn: true };
      }
    };

    const result = await handleFn();
    if (result && result.__unknownFn) {
      return jsonResponse({ ok: false, error: 'Fungsi RPC tidak dikenal: ' + fnName }, 400);
    }

    const resBody = { ok: true, result };
    if (issuedAuthToken) {
      resBody.authToken = issuedAuthToken;
      resBody.authRole = issuedAuthRole;
    }
    return jsonResponse(resBody, 200);
  } catch (err) {
    if (err instanceof AuthError) {
      return jsonResponse({ ok: false, errorCode: err.code, error: err.message }, err.status);
    }
    return jsonResponse(
      { ok: false, errorCode: 'SERVER_ERROR', error: err instanceof Error ? err.message : String(err) },
      500
    );
  }
}
