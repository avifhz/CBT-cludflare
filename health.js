// Cloudflare Pages Function: GET /api/health
// Mengecek status koneksi binding D1 Database (env.DB) dan kesiapan Passcode Admin.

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

export async function onRequestGet({ env }) {
  if (!env || !env.DB) {
    return jsonResponse(
      {
        ok: false,
        d1Connected: false,
        errorCode: 'D1_NOT_BOUND',
        message:
          'Binding database Cloudflare D1 (nama variabel: DB) belum ditambahkan. Buka Cloudflare Dashboard -> Pages -> Settings -> Functions -> D1 database bindings -> Add binding (Variable name: DB).',
      },
      503
    );
  }

  try {
    await env.DB.prepare('SELECT 1 AS ok').first();
    const hasEnvPass = Boolean(env.ADMIN_PASSCODE && String(env.ADMIN_PASSCODE).trim());
    let hasDbAdmin = false;
    try {
      const row = await env.DB.prepare('SELECT key FROM cbt_admin_config WHERE key = ?')
        .bind('admin_pass_hash')
        .first();
      hasDbAdmin = Boolean(row);
    } catch {
      hasDbAdmin = false;
    }

    return jsonResponse({
      ok: true,
      d1Connected: true,
      adminConfigured: hasEnvPass || hasDbAdmin,
      usingEnvPasscode: hasEnvPass,
      platform: 'Cloudflare Pages + D1',
    });
  } catch (err) {
    return jsonResponse(
      {
        ok: false,
        d1Connected: false,
        errorCode: 'D1_QUERY_ERROR',
        message: err instanceof Error ? err.message : String(err),
      },
      500
    );
  }
}
