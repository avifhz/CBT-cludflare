// =========================================================================
// CLOUDFLARE PAGES FUNCTION: POST /api/submit-gform
// Meneruskan jawaban siswa langsung ke Google Form (formResponse)
// 100% di Cloudflare Edge (tanpa Google Apps Script).
// =========================================================================

const FORM_RESPONSE_REGEX = /^https:\/\/docs\.google\.com\/forms\/(?:u\/\d+\/)?d\/(?:e\/)?[a-zA-Z0-9_-]{15,}\/formResponse$/i;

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

export async function submitGoogleFormEdge(payload) {
  if (!payload || typeof payload !== 'object') {
    return { success: false, gformSubmitted: false, note: 'Payload Google Form kosong.' };
  }

  let formResponseUrl = String(payload.formResponseUrl || '').trim();
  if (!formResponseUrl && payload.formUrl && /^https:\/\/docs\.google\.com\/forms\//i.test(payload.formUrl)) {
    try {
      const u = new URL(payload.formUrl);
      if (u.protocol === 'https:' && u.hostname === 'docs.google.com') {
        u.pathname = u.pathname.replace(/\/(?:viewform|edit)\/?$/i, '/formResponse');
        formResponseUrl = `${u.origin}${u.pathname}`;
      }
    } catch {}
  }

  if (!FORM_RESPONSE_REGEX.test(formResponseUrl)) {
    return { success: false, gformSubmitted: false, note: 'URL formResponse Google Form tidak valid.' };
  }

  const httpEntries = payload.httpEntries && typeof payload.httpEntries === 'object' ? payload.httpEntries : {};
  const sectionCount = parseInt(payload.sectionCount || 1, 10) || 1;
  const fbzx = String(payload.fbzx || '').trim();

  const params = new URLSearchParams();
  Object.entries(httpEntries).forEach(([k, v]) => {
    if (!/^entry\.\d+(?:_(?:year|month|day|hour|minute|sentinel))?$/.test(k)) return;
    if (Array.isArray(v)) {
      v.forEach((sub) => {
        if (sub !== undefined && sub !== null && String(sub) !== '') params.append(k, String(sub));
      });
    } else if (v !== undefined && v !== null && String(v) !== '') {
      params.append(k, String(v));
    }
  });

  params.append('fvv', '1');
  if (sectionCount > 1) {
    const pages = Array.from({ length: Math.min(sectionCount, 50) }, (_, idx) => idx).join(',');
    params.append('pageHistory', pages);
  }
  if (fbzx) params.append('fbzx', fbzx);

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 14000);
  try {
    const postResp = await fetch(formResponseUrl, {
      method: 'POST',
      redirect: 'follow',
      signal: ctrl.signal,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
        'Accept-Language': 'id-ID,id;q=0.9,en-US;q=0.8',
        'User-Agent': 'Mozilla/5.0 (compatible; CBTCloudflareBot/1.0)',
      },
      body: params.toString(),
    });
    const respText = await postResp.text();
    const loginRequired = /accounts\.google\.com|ServiceLogin/i.test(postResp.url || '');
    const ok = postResp.ok && !loginRequired;
    return {
      success: ok,
      gformSubmitted: ok,
      statusCode: postResp.status,
      note: loginRequired
        ? 'Google Form membatasi 1 tanggapan / wajib login Google'
        : ok
        ? 'Terkirim ke Google Form'
        : `HTTP ${postResp.status} (${respText.slice(0, 80)})`,
    };
  } catch (err) {
    return {
      success: false,
      gformSubmitted: false,
      note: 'Gagal mengirim ke Google Form: ' + (err instanceof Error ? err.message : String(err)),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function onRequestPost({ request, env }) {
  const caller = await verifyBearerJwt(request, env);
  if (!caller) {
    return jsonResp({ success: false, gformSubmitted: false, message: 'Autentikasi diperlukan.' }, 401);
  }
  try {
    const body = await request.json();
    const res = await submitGoogleFormEdge(body);
    return jsonResp(res, res.success ? 200 : 400);
  } catch (err) {
    return jsonResp(
      {
        success: false,
        gformSubmitted: false,
        message: 'Gagal mengirim ke Google Form: ' + (err instanceof Error ? err.message : String(err)),
      },
      500
    );
  }
}
