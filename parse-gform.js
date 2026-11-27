// =========================================================================
// CLOUDFLARE PAGES FUNCTION: POST /api/parse-gform
// Parser Google Form (FB_PUBLIC_LOAD_DATA_) 100% di Cloudflare Edge.
// Tanpa Google Apps Script & Tanpa Firebase.
// =========================================================================

const ALLOWED_GFORM_HOSTS = new Set(['docs.google.com', 'forms.gle']);
const GFORM_ID_REGEX = /^[a-zA-Z0-9_-]{15,120}$/;

function jsonResp(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function base64UrlDecodeToBytes(str) {
  let b64 = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyBearerJwt(request, env) {
  const auth = request.headers.get('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token || !env || !env.DB) return null;

  let secret = env.SESSION_SECRET && String(env.SESSION_SECRET).trim();
  if (!secret) {
    try {
      const row = await env.DB.prepare('SELECT value FROM cbt_admin_config WHERE key = ?').bind('jwt_secret').first();
      secret = row && row.value ? row.value : '';
    } catch {
      secret = '';
    }
  }
  if (!secret) return null;

  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      base64UrlDecodeToBytes(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    );
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeToBytes(parts[1])));
    const nowSec = Math.floor(Date.now() / 1000);
    if (!payload || typeof payload.exp !== 'number' || payload.exp < nowSec) return null;
    return payload;
  } catch {
    return null;
  }
}

export function extractGFormIdStrict(input) {
  const clean = String(input || '').trim();
  if (!clean) return '';
  const pubMatch = clean.match(/\/forms\/(?:u\/\d+\/)?d\/e\/([a-zA-Z0-9_-]{15,})/i);
  if (pubMatch) return pubMatch[1];
  const editMatch = clean.match(/\/forms\/(?:u\/\d+\/)?d\/([a-zA-Z0-9_-]{15,})/i);
  if (editMatch) return editMatch[1];
  const idMatch = clean.match(/[?&]id=([a-zA-Z0-9_-]{15,})/i);
  if (idMatch) return idMatch[1];
  if (GFORM_ID_REGEX.test(clean)) return clean;
  return '';
}

function isAllowedDocsFormUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:' || u.username || u.password || u.port) return false;
    if (u.hostname !== 'docs.google.com') return false;
    return /^\/forms\/(?:u\/\d+\/)?d\/(?:e\/)?[a-zA-Z0-9_-]{15,}/i.test(u.pathname);
  } catch {
    return false;
  }
}

async function resolveShortFormsGle(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.hostname !== 'forms.gle' || u.username || u.password || u.port) {
    return null;
  }
  if (!/^\/[a-zA-Z0-9_-]{4,64}$/.test(u.pathname)) return null;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const resp = await fetch(u.toString(), {
      method: 'GET',
      redirect: 'manual',
      signal: ctrl.signal,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; CBTCloudflareBot/1.0)' },
    });
    const loc = resp.headers.get('location') || '';
    if (!loc) return null;
    const target = new URL(loc, u);
    if (!isAllowedDocsFormUrl(target.toString())) return null;
    return target.toString();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function buildCandidateViewUrls(urlOrId) {
  const clean = String(urlOrId || '').trim();
  if (!clean) return { urls: [], formId: '' };

  if (!/^https?:\/\//i.test(clean)) {
    const id = extractGFormIdStrict(clean);
    if (!id) return { urls: [], formId: '' };
    if (/^1FAIpQL/.test(id)) {
      return { urls: [`https://docs.google.com/forms/d/e/${id}/viewform`], formId: id };
    }
    return {
      urls: [
        `https://docs.google.com/forms/d/${id}/viewform`,
        `https://docs.google.com/forms/d/e/${id}/viewform`,
      ],
      formId: id,
    };
  }

  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    return { urls: [], formId: '' };
  }

  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) {
    return { urls: [], formId: '' };
  }
  if (!ALLOWED_GFORM_HOSTS.has(parsed.hostname)) {
    return { urls: [], formId: '' };
  }

  let normalizedUrl = parsed.toString();
  if (parsed.hostname === 'forms.gle') {
    const resolved = await resolveShortFormsGle(normalizedUrl);
    if (!resolved) return { urls: [], formId: '' };
    normalizedUrl = resolved;
  }

  if (!isAllowedDocsFormUrl(normalizedUrl)) {
    return { urls: [], formId: '' };
  }

  const uDocs = new URL(normalizedUrl);
  uDocs.pathname = uDocs.pathname
    .replace(/\/edit\/?$/i, '/viewform')
    .replace(/\/formResponse\/?$/i, '/viewform');
  if (!/\/viewform$/i.test(uDocs.pathname)) {
    uDocs.pathname = uDocs.pathname.replace(/\/+$/, '') + '/viewform';
  }
  const canonicalUrl = uDocs.toString();
  const formId = extractGFormIdStrict(canonicalUrl);
  return { urls: [canonicalUrl], formId };
}

export function extractFbPublicLoadData(html) {
  if (!html) return null;
  const markerMatch = html.match(/(?:var\s+)?FB_PUBLIC_LOAD_DATA_\s*=\s*/);
  if (!markerMatch || markerMatch.index === undefined) return null;
  const startSearch = markerMatch.index + markerMatch[0].length;
  const bracketStart = html.indexOf('[', startSearch);
  if (bracketStart === -1) return null;

  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = bracketStart; i < html.length; i++) {
    const ch = html[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === '[') depth++;
    else if (ch === ']') {
      depth--;
      if (depth === 0) {
        try {
          return JSON.parse(html.slice(bracketStart, i + 1));
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

function stripLeadingNumber(str) {
  if (str === undefined || str === null) return '';
  let s = String(str).replace(/[\u200B-\u200D\uFEFF]/g, '').replace(/\u00A0/g, ' ').trim();
  let prev = '';
  while (s !== prev) {
    prev = s;
    s = s
      .replace(/^\s*(?:(?:No\.?|Nomor|Nomer|Soal|Pertanyaan)\s*(?:No\.?|Nomor|#)?\s*\d{1,3}\s*[.:)\-–—]?\s+)/i, '')
      .replace(/^\s*[\(\[]\s*\d{1,3}\s*[\)\]]\s*[.:)\-–—]?\s*/, '')
      .replace(/^\s*\d{1,3}(?:\.\d{1,2})?\s*[.):\-–—]\s+(?=\S)/, '')
      .replace(/^\s*\d{1,3}[.)](?=[^\d\s.,])/, '')
      .replace(
        /^\s*\d{1,3}\s+(?=(?:Nama|Kelas|NIS|NISN|No\.?|Nomor|Nomer|Absen|Ruang|Sesi|Token|Mapel|Mata\s+Pelajaran|Tanggal|Hari|Sekolah|Asal|Identitas|Biodata|Pilih|Isilah|Bacalah|Perhatikan|Tentukan|Berapakah|Mengapa|Apa|Siapa|Dimana|Kapan|Bagaimana|Jelaskan)\b)/i,
        ''
      )
      .trim();
  }
  return s || String(str).trim();
}

export async function parseGoogleFormEdge(urlOrId) {
  const { urls: candidateUrls, formId: initialFormId } = await buildCandidateViewUrls(urlOrId);
  if (candidateUrls.length === 0) {
    return {
      success: false,
      message: 'URL atau ID Google Form tidak valid. Gunakan link https://docs.google.com/forms/... atau https://forms.gle/... yang aktif.',
    };
  }

  let viewUrl = candidateUrls[0];
  let fbData = null;
  let html = '';

  for (const testUrl of candidateUrls) {
    if (!isAllowedDocsFormUrl(testUrl)) continue;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 14000);
    try {
      const resp = await fetch(testUrl, {
        redirect: 'follow',
        signal: ctrl.signal,
        headers: {
          'Accept-Language': 'id-ID,id;q=0.9,en-US;q=0.8',
          'User-Agent': 'Mozilla/5.0 (compatible; CBTCloudflareBot/1.0)',
        },
      });
      const finalUrl = resp.url || testUrl;
      if (/accounts\.google\.com|ServiceLogin/i.test(finalUrl)) {
        html = 'ServiceLogin';
        break;
      }
      if (!isAllowedDocsFormUrl(finalUrl)) {
        continue;
      }
      html = await resp.text();
      fbData = extractFbPublicLoadData(html);
      if (fbData) {
        viewUrl = finalUrl;
        break;
      }
    } catch {
      // Try next candidate
    } finally {
      clearTimeout(timer);
    }
  }

  if (!fbData) {
    const isLocked = /accounts\.google\.com|ServiceLogin|You need permission|Memerlukan izin/i.test(html);
    return {
      success: false,
      message: isLocked
        ? 'Google Form terkunci akses login organisasi. Buka akses "Siapa saja yang memiliki link" atau nonaktifkan pembatasan responden di Setelan Google Form.'
        : 'Gagal membaca Google Form. Pastikan link form aktif, dipublikasikan, dan dapat diakses publik.',
    };
  }

  const formMetaBlock = fbData[1] || [];
  const formTitle = String(formMetaBlock[8] || fbData[3] || 'Ujian Google Form');
  const formDescription = String(formMetaBlock[0] || '');
  const rawItems = Array.isArray(formMetaBlock[1]) ? formMetaBlock[1] : [];
  const actionMatch = html.match(/action="(https:\/\/docs\.google\.com\/forms\/[^"]*?\/formResponse)"/i);
  const fbzxMatch = html.match(/name="fbzx"\s+value="([^"]+)"/i);
  const fbzx = fbzxMatch ? fbzxMatch[1] : '';
  const candidateRespUrl = actionMatch
    ? actionMatch[1]
    : viewUrl.split('?')[0].replace(/\/(?:viewform|edit)?(?:\/)?$/i, '/formResponse');
  const responseUrl = /^https:\/\/docs\.google\.com\/forms\/(?:u\/\d+\/)?d\/(?:e\/)?[a-zA-Z0-9_-]{15,}\/formResponse$/i.test(
    candidateRespUrl
  )
    ? candidateRespUrl
    : '';

  const formattedItems = [];
  const sections = [{ index: 0, title: formTitle, description: formDescription, ...(fbzx ? { fbzx } : {}) }];
  let currentSectionIdx = 0;

  for (const it of rawItems) {
    if (!Array.isArray(it)) continue;
    const itemId = String(it[0] || '');
    const rawTitle = String(it[1] || '').trim();
    const title = stripLeadingNumber(rawTitle) || rawTitle;
    const helpText = String(it[2] || '').trim();
    const typeCode = it[3];
    const subData = it[4] || [];

    if (typeCode === 8) {
      currentSectionIdx++;
      sections.push({
        index: currentSectionIdx,
        title: title || `Bagian ${currentSectionIdx + 1}`,
        description: helpText,
      });
      continue;
    }
    if (typeCode === 6) {
      formattedItems.push({
        id: formattedItems.length,
        itemId,
        no: '',
        text: title,
        helpText,
        tipe: 'SECTION_HEADER',
        sectionIndex: currentSectionIdx,
        opsi: [],
      });
      continue;
    }
    if (typeCode === 11 || typeCode === 12) {
      formattedItems.push({
        id: formattedItems.length,
        itemId,
        no: '',
        text: title,
        helpText,
        tipe: typeCode === 11 ? 'IMAGE' : 'VIDEO',
        sectionIndex: currentSectionIdx,
        opsi: [],
      });
      continue;
    }
    if (typeCode === 7 && Array.isArray(subData) && subData.length > 0) {
      const isCheckboxGrid = subData[0][11] && subData[0][11][0] === 1;
      const rows = [];
      const rowEntryIds = [];
      let cols = [];
      subData.forEach((rowDef, rIdx) => {
        rowEntryIds.push(String(rowDef[0] || ''));
        rows.push(rowDef[3]?.[0] ? String(rowDef[3][0]) : `Baris ${rIdx + 1}`);
        if (rIdx === 0 && Array.isArray(rowDef[1])) {
          cols = rowDef[1].map((c) => (c[0] !== undefined && c[0] !== null ? String(c[0]) : ''));
        }
      });
      const isBS =
        !isCheckboxGrid &&
        cols.length === 2 &&
        cols.some((c) => /benar|true/i.test(c)) &&
        cols.some((c) => /salah|false/i.test(c));
      formattedItems.push({
        id: formattedItems.length,
        itemId,
        entryIds: rowEntryIds,
        no: '',
        text: title,
        helpText,
        opsi: rows,
        gridRows: rows,
        gridCols: cols,
        kunci: '',
        tipe: isCheckboxGrid ? 'CHECKBOX_GRID' : isBS ? 'BENAR_SALAH' : 'GRID',
        isRequired: Boolean(subData[0][2]),
        sectionIndex: currentSectionIdx,
        kesulitan: 'SEDANG',
      });
      continue;
    }

    const mainEntry = Array.isArray(subData[0]) ? subData[0] : [];
    const entryId = mainEntry[0] ? String(mainEntry[0]) : '';
    const rawChoices = Array.isArray(mainEntry[1]) ? mainEntry[1] : [];
    const opsi = rawChoices
      .map((c) => (c[0] !== undefined && c[0] !== null ? String(c[0]) : ''))
      .filter((s) => s !== '');
    const isReq = Boolean(mainEntry[2]);

    let tipe = 'ISIAN';
    if (typeCode === 0) tipe = 'ISIAN';
    else if (typeCode === 1) tipe = 'ESAI';
    else if (typeCode === 2) tipe = 'PG';
    else if (typeCode === 3) tipe = 'DROPDOWN';
    else if (typeCode === 4) tipe = 'PG_KOMPLEKS';
    else if (typeCode === 5 || typeCode === 18) tipe = 'SCALE';
    else if (typeCode === 9) tipe = 'DATE';
    else if (typeCode === 10) tipe = 'TIME';

    const itemObj = {
      id: formattedItems.length,
      itemId,
      entryId,
      no: '',
      text: title,
      helpText,
      opsi,
      kunci: '',
      tipe,
      isRequired: isReq,
      sectionIndex: currentSectionIdx,
      kesulitan: 'SEDANG',
    };
    if (typeCode === 5 || typeCode === 18) {
      const parsedMin = opsi.length > 0 ? parseInt(opsi[0], 10) : NaN;
      const parsedMax = opsi.length > 0 ? parseInt(opsi[opsi.length - 1], 10) : NaN;
      itemObj.scaleMin = !Number.isNaN(parsedMin) ? parsedMin : 1;
      itemObj.scaleMax = !Number.isNaN(parsedMax) ? parsedMax : opsi.length || 5;
      itemObj.scaleLeftLabel = mainEntry[3]?.[0] ? String(mainEntry[3][0]) : '';
      itemObj.scaleRightLabel = mainEntry[3]?.[1] ? String(mainEntry[3][1]) : '';
    }
    formattedItems.push(itemObj);
  }

  const itemCount = formattedItems.filter(
    (it) => !['SECTION_HEADER', 'IMAGE', 'VIDEO'].includes(it.tipe)
  ).length;
  const resolvedId = extractGFormIdStrict(viewUrl) || initialFormId;

  return {
    success: true,
    source: 'GOOGLE_FORM',
    submitMode: 'HTTP_POST',
    formId: resolvedId,
    formUrl: viewUrl,
    publishedUrl: viewUrl,
    formResponseUrl: responseUrl,
    fbzx,
    title: formTitle,
    description: formDescription,
    formTitle,
    formDescription,
    itemCount,
    sections,
    items: formattedItems,
  };
}

export function formatGFormItemsToBankSoalRows(parsed, targetMapel = 'Umum', targetKelas = 'Semua') {
  const rows = [];
  const answerable = (parsed?.items || []).filter(
    (it) => it && !['SECTION_HEADER', 'IMAGE', 'VIDEO'].includes(it.tipe)
  );
  answerable.forEach((it, idx) => {
    const ops = Array.isArray(it.opsi) ? it.opsi : [];
    const dataAkm =
      it.gridRows || it.gridCols
        ? JSON.stringify({ gridRows: it.gridRows || [], gridCols: it.gridCols || [] })
        : '';
    rows.push([
      targetMapel || parsed.formTitle || 'Umum',
      targetKelas || 'Semua',
      String(idx + 1),
      String(it.text || ''),
      String(ops[0] || ''),
      String(ops[1] || ''),
      String(ops[2] || ''),
      String(ops[3] || ''),
      String(ops[4] || ''),
      String(it.kunci || ''),
      String(it.tipe || 'PG'),
      String(it.kesulitan || 'SEDANG'),
      dataAkm,
    ]);
  });
  return rows;
}

export async function onRequestPost({ request, env }) {
  const caller = await verifyBearerJwt(request, env);
  if (!caller) {
    return jsonResp({ success: false, message: 'Autentikasi diperlukan untuk membaca Google Form.' }, 401);
  }
  try {
    const body = await request.json();
    const urlOrId = String(body?.urlOrId || '').trim();
    const result = await parseGoogleFormEdge(urlOrId);
    return jsonResp(result, result.success ? 200 : 400);
  } catch (err) {
    return jsonResp(
      { success: false, message: 'Gagal memproses Google Form: ' + (err instanceof Error ? err.message : String(err)) },
      500
    );
  }
}
