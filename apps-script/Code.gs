/**
 * Persol Apps Script プロキシ
 *   フロント → Apps Script(本ファイル) → Cloudflare Workers
 *
 * 秘密鍵 API_SECRET はスクリプトプロパティに保存し、フロントには出しません。
 * 必要なスクリプトプロパティ:
 *   API_SECRET      : Workers の API_SECRET と同じ値
 *   WORKER_BASE_URL : 例) https://persol-api.<account>.workers.dev
 *
 * フロントからの送信形式（POST, body は JSON 文字列）:
 *   { "method": "POST", "path": "/api/auth/login", "body": {...}, "token": "セッショントークン(任意)" }
 * 応答: { "status": 200, "body": {...} }   ※ Apps Script は常に HTTP 200 で返すため、status を見てください
 */

const ALLOWED_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
// /api/ は管理・利用者向け、/oauth/ は外部連携（OAuth 2.0）の公開エンドポイント
const PATH_RE = /^\/(api|oauth)\/[A-Za-z0-9_\-\/]*$/;

function doGet() {
  return json_({ ok: true, service: 'persol-proxy' });
}

function doPost(e) {
  try {
    const props = PropertiesService.getScriptProperties();
    const secret = props.getProperty('API_SECRET');
    const base = props.getProperty('WORKER_BASE_URL');
    if (!secret || !base) {
      return json_({ status: 500, body: { error: 'proxy_not_configured' } });
    }

    const req = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    const method = String(req.method || 'GET').toUpperCase();
    const path = String(req.path || '');

    if (ALLOWED_METHODS.indexOf(method) < 0) {
      return json_({ status: 405, body: { error: 'method_not_allowed' } });
    }
    if (!PATH_RE.test(path) || path.indexOf('..') >= 0) {
      return json_({ status: 400, body: { error: 'bad_path' } });
    }

    const hasBody = method !== 'GET' && req.body !== undefined;
    const bodyText = hasBody ? JSON.stringify(req.body) : '';

    // 署名: HMAC-SHA256(API_SECRET, ts \n nonce \n METHOD \n path \n sha256(body))
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = Utilities.getUuid().replace(/-/g, '');
    const bodyHash = toHex_(
      Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, bodyText, Utilities.Charset.UTF_8),
    );
    const canonical = [ts, nonce, method, path, bodyHash].join('\n');
    const sig = toHex_(
      Utilities.computeHmacSha256Signature(canonical, secret, Utilities.Charset.UTF_8),
    );

    const headers = {
      'X-Persol-Ts': ts,
      'X-Persol-Nonce': nonce,
      'X-Persol-Sig': sig,
    };
    if (req.token) headers['Authorization'] = 'Bearer ' + req.token;

    const options = {
      method: method.toLowerCase(),
      headers: headers,
      muteHttpExceptions: true,
      followRedirects: true,
    };
    if (hasBody) {
      options.contentType = 'application/json';
      options.payload = bodyText;
    }

    const res = UrlFetchApp.fetch(base.replace(/\/$/, '') + path, options);
    const text = res.getContentText();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (_) {
      parsed = { raw: text };
    }
    return json_({ status: res.getResponseCode(), body: parsed });
  } catch (err) {
    console.error(err);
    return json_({ status: 500, body: { error: 'proxy_error' } });
  }
}

function toHex_(bytes) {
  return bytes
    .map(function (b) {
      return ('0' + (b & 0xff).toString(16)).slice(-2);
    })
    .join('');
}

function json_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(
    ContentService.MimeType.JSON,
  );
}
