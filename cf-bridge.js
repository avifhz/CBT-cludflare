/**
 * Bridge google.script.run -> Cloudflare Pages Functions (/api/rpc + Cloudflare D1)
 * Berjalan 100% di Cloudflare Pages tanpa Firebase & tanpa Google Apps Script.
 */
(function () {
  if (typeof window === 'undefined') return;

  // Token autentikasi disimpan HANYA di memori JS (bukan localStorage/sessionStorage).
  var memAuthToken = null;
  var memAuthRole = null;
  var authPromptPromise = null;

  function detectPageRole() {
    var p = (window.location.pathname || '').toLowerCase();
    if (p.indexOf('admin') !== -1) return 'admin';
    if (p.indexOf('proktor') !== -1) return 'proktor';
    return 'siswa';
  }

  async function rawRpcCall(fnName, args, includeAuth) {
    var headers = { 'Content-Type': 'application/json' };
    if (includeAuth !== false && memAuthToken) {
      headers['Authorization'] = 'Bearer ' + memAuthToken;
    }
    var resp = await fetch('/api/rpc', {
      method: 'POST',
      headers: headers,
      body: JSON.stringify({ fn: fnName, args: args || [] }),
    });
    var rawText = await resp.text();
    var payload;
    try {
      payload = JSON.parse(rawText);
    } catch (e) {
      throw new Error(
        'Server Cloudflare Functions belum aktif (HTTP ' +
          resp.status +
          '). Pastikan folder functions/ terupload & binding D1 bernama DB sudah disambungkan.'
      );
    }
    if (payload && payload.authToken) {
      memAuthToken = payload.authToken;
      memAuthRole = payload.authRole || memAuthRole;
    }
    return { status: resp.status, ok: resp.ok, payload: payload };
  }

  function buildAuthModal(mode, detailMessage) {
    if (authPromptPromise) return authPromptPromise;

    authPromptPromise = new Promise(function (resolve) {
      var existing = document.getElementById('cbt-cf-auth-modal');
      if (existing) existing.remove();

      var overlay = document.createElement('div');
      overlay.id = 'cbt-cf-auth-modal';
      overlay.style.cssText =
        'position:fixed;inset:0;z-index:99999;background:rgba(15,23,42,0.8);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;padding:16px;font-family:system-ui,-apple-system,sans-serif;';

      var card = document.createElement('div');
      card.style.cssText =
        'background:#ffffff;color:#0f172a;max-width:420px;width:100%;border-radius:18px;padding:24px;box-shadow:0 24px 48px rgba(0,0,0,0.35);border:1px solid #e2e8f0;';

      var header = document.createElement('div');
      header.style.cssText = 'display:flex;align-items:center;gap:12px;margin-bottom:14px;';
      var icon = document.createElement('div');
      icon.style.cssText =
        'width:42px;height:42px;border-radius:12px;background:#fff7ed;color:#ea580c;border:1px solid #fed7aa;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:18px;flex-shrink:0;';
      icon.textContent = 'CF';
      var titleWrap = document.createElement('div');
      var h3 = document.createElement('h3');
      h3.style.cssText = 'margin:0;font-size:16px;font-weight:800;color:#0f172a;';
      var sub = document.createElement('p');
      sub.style.cssText = 'margin:2px 0 0;font-size:12px;color:#475569;';
      titleWrap.appendChild(h3);
      titleWrap.appendChild(sub);
      header.appendChild(icon);
      header.appendChild(titleWrap);
      card.appendChild(header);

      var errBox = document.createElement('div');
      errBox.style.cssText =
        'display:none;background:#fff1f2;border:1px solid #fecdd3;color:#9f1239;padding:9px 12px;border-radius:10px;font-size:12px;margin-bottom:12px;line-height:1.45;';
      if (detailMessage) {
        errBox.style.display = 'block';
        errBox.textContent = detailMessage;
      }

      var form = document.createElement('form');
      form.style.cssText = 'display:flex;flex-direction:column;gap:10px;';

      var inputStyle =
        'width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:10px;font-size:13px;outline:none;color:#0f172a;background:#f8fafc;';

      var primaryInput = document.createElement('input');
      primaryInput.style.cssText = inputStyle;
      var secondaryInput = document.createElement('input');
      secondaryInput.style.cssText = inputStyle;
      var showSecondary = false;

      if (mode === 'admin_setup') {
        h3.textContent = 'Buat Passcode Admin (Pertama Kali)';
        sub.textContent = 'Simpan passcode Admin ke Cloudflare D1 (minimal 6 karakter).';
        primaryInput.type = 'password';
        primaryInput.placeholder = 'Masukkan passcode Admin baru (min. 6 karakter)';
        secondaryInput.type = 'password';
        secondaryInput.placeholder = 'Ulangi passcode Admin baru';
        showSecondary = true;
      } else if (mode === 'admin_login') {
        h3.textContent = 'Login Admin CBT (Cloudflare D1)';
        sub.textContent = 'Masukkan Passcode Admin untuk mengelola data ujian di D1.';
        primaryInput.type = 'password';
        primaryInput.placeholder = 'Passcode Admin';
      } else if (mode === 'proktor_login') {
        h3.textContent = 'Verifikasi Sesi Proktor';
        sub.textContent = 'Masukkan kembali Username & Password Proktor.';
        primaryInput.type = 'text';
        primaryInput.placeholder = 'Username Proktor (misal: proktor1)';
        secondaryInput.type = 'password';
        secondaryInput.placeholder = 'Password Proktor';
        showSecondary = true;
      } else {
        h3.textContent = 'Verifikasi Sesi Siswa';
        sub.textContent = 'Sesi tab diperbarui. Masukkan NIS & Password untuk lanjut ujian.';
        primaryInput.type = 'text';
        primaryInput.placeholder = 'NIS Siswa';
        try {
          var savedStu = JSON.parse(localStorage.getItem('cbt_siswa_user') || 'null');
          if (savedStu && savedStu.nis) primaryInput.value = savedStu.nis;
        } catch (e) {}
        secondaryInput.type = 'password';
        secondaryInput.placeholder = 'Password Siswa';
        showSecondary = true;
      }

      form.appendChild(primaryInput);
      if (showSecondary) form.appendChild(secondaryInput);
      form.appendChild(errBox);

      var btnRow = document.createElement('div');
      btnRow.style.cssText = 'display:flex;gap:8px;margin-top:4px;';

      var submitBtn = document.createElement('button');
      submitBtn.type = 'submit';
      submitBtn.style.cssText =
        'flex:1;background:#ea580c;color:#fff;border:none;border-radius:10px;padding:11px 14px;font-size:13px;font-weight:700;cursor:pointer;';
      submitBtn.textContent = mode === 'admin_setup' ? 'Simpan & Masuk' : 'Masuk';

      var cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.style.cssText =
        'background:#f1f5f9;color:#475569;border:1px solid #cbd5e1;border-radius:10px;padding:11px 14px;font-size:12px;font-weight:600;cursor:pointer;';
      cancelBtn.textContent = 'Batal';

      btnRow.appendChild(cancelBtn);
      btnRow.appendChild(submitBtn);
      form.appendChild(btnRow);
      card.appendChild(form);
      overlay.appendChild(card);
      document.body.appendChild(overlay);
      primaryInput.focus();

      function cleanup(val) {
        overlay.remove();
        authPromptPromise = null;
        resolve(val);
      }

      cancelBtn.onclick = function () {
        cleanup(false);
      };

      form.onsubmit = async function (ev) {
        ev.preventDefault();
        errBox.style.display = 'none';
        submitBtn.disabled = true;
        try {
          if (mode === 'admin_setup') {
            var p1 = primaryInput.value.trim();
            var p2 = secondaryInput.value.trim();
            if (p1.length < 6) throw new Error('Passcode minimal 6 karakter.');
            if (p1 !== p2) throw new Error('Konfirmasi passcode tidak sama.');
            var setupRes = await rawRpcCall('setupAdminPasscode', [p1], false);
            if (!setupRes.ok || !setupRes.payload?.result?.success) {
              throw new Error(setupRes.payload?.result?.message || setupRes.payload?.error || 'Gagal setup passcode.');
            }
            cleanup(true);
            return;
          }
          if (mode === 'admin_login') {
            var resAdmin = await rawRpcCall('loginAdmin', [primaryInput.value.trim()], false);
            if (!resAdmin.ok || !resAdmin.payload?.result?.success) {
              throw new Error(resAdmin.payload?.result?.message || resAdmin.payload?.error || 'Passcode salah.');
            }
            cleanup(true);
            return;
          }
          if (mode === 'proktor_login') {
            var resProc = await rawRpcCall('loginProktor', [primaryInput.value.trim(), secondaryInput.value.trim()], false);
            if (!resProc.ok || !resProc.payload?.result?.success) {
              throw new Error(resProc.payload?.result?.message || resProc.payload?.error || 'Login proktor gagal.');
            }
            cleanup(true);
            return;
          }
          var resStu = await rawRpcCall('reauthSiswa', [primaryInput.value.trim(), secondaryInput.value.trim()], false);
          if (!resStu.ok || !resStu.payload?.result?.success) {
            throw new Error(resStu.payload?.result?.message || resStu.payload?.error || 'NIS atau password salah.');
          }
          cleanup(true);
        } catch (err) {
          errBox.style.display = 'block';
          errBox.textContent = err && err.message ? err.message : 'Autentikasi gagal.';
          submitBtn.disabled = false;
        }
      };
    });

    return authPromptPromise;
  }

  async function handleAuthChallenge(errorCode) {
    if (errorCode === 'UNAUTHORIZED_ADMIN') {
      try {
        var st = await rawRpcCall('getAuthStatus', [], false);
        var hasPass = Boolean(st.payload?.result?.hasAdminPasscode);
        return await buildAuthModal(hasPass ? 'admin_login' : 'admin_setup', '');
      } catch (e) {
        return await buildAuthModal('admin_login', '');
      }
    }
    if (errorCode === 'UNAUTHORIZED_PROKTOR') {
      return await buildAuthModal('proktor_login', '');
    }
    if (errorCode === 'UNAUTHORIZED_SISWA') {
      return await buildAuthModal('siswa_login', '');
    }
    return false;
  }

  async function invokeRpc(fnName, args, successHandler, failureHandler) {
    try {
      var res = await rawRpcCall(fnName, args, true);
      if (res.status === 401 && res.payload && res.payload.errorCode) {
        var authed = await handleAuthChallenge(res.payload.errorCode);
        if (authed) {
          res = await rawRpcCall(fnName, args, true);
        }
      }
      if (!res.ok || !res.payload || res.payload.ok === false) {
        throw new Error(
          (res.payload && (res.payload.error || res.payload.message)) ||
            'HTTP ' + res.status + ' saat memanggil ' + fnName
        );
      }
      if (typeof successHandler === 'function') {
        successHandler(res.payload.result);
      }
    } catch (err) {
      if (typeof failureHandler === 'function') {
        failureHandler(err);
      }
    }
  }

  function createRunner(successHandler, failureHandler) {
    return new Proxy(
      {},
      {
        get: function (_target, prop) {
          if (prop === 'withSuccessHandler') {
            return function (fn) {
              return createRunner(fn, failureHandler);
            };
          }
          if (prop === 'withFailureHandler') {
            return function (fn) {
              return createRunner(successHandler, fn);
            };
          }
          if (prop === 'withUserObject') {
            return function () {
              return createRunner(successHandler, failureHandler);
            };
          }
          if (typeof prop !== 'string') return undefined;
          return function () {
            var args = Array.prototype.slice.call(arguments);
            invokeRpc(prop, args, successHandler, failureHandler);
          };
        },
      }
    );
  }

  var runner = createRunner(null, null);
  if (typeof window.__resolveCbtBridge === 'function') {
    window.__resolveCbtBridge(runner);
  }
  window.google = window.google || {};
  window.google.script = window.google.script || {};
  window.google.script.run = runner;
  window.__CBT_CLOUDFLARE_BRIDGE__ = {
    mode: 'CLOUDFLARE_PAGES_D1',
    endpoint: '/api/rpc',
    roleHint: detectPageRole(),
  };
})();
