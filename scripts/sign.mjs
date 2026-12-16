// 開発用: Apps Script を経由せず、Workers へ送る curl コマンドを署名付きで出力する
// 使い方: API_SECRET=... node scripts/sign.mjs POST /api/auth/login '{"userId":"u1","password":"x"}'
import { createHash, createHmac, randomBytes } from 'node:crypto';

const [method = 'GET', path = '/api/auth/me', body = ''] = process.argv.slice(2);
const secret = process.env.API_SECRET;
if (!secret) {
  console.error('API_SECRET を環境変数で指定してください');
  process.exit(1);
}

const ts = String(Math.floor(Date.now() / 1000));
const nonce = randomBytes(16).toString('hex');
const bodyHash = createHash('sha256').update(body).digest('hex');
const canonical = [ts, nonce, method.toUpperCase(), path, bodyHash].join('\n');
const sig = createHmac('sha256', secret).update(canonical).digest('hex');

const dataArg = body ? `-d '${body}'` : '';
console.log(
  `curl -X ${method.toUpperCase()} "http://127.0.0.1:8787${path}" ` +
    `-H "X-Persol-Ts: ${ts}" -H "X-Persol-Nonce: ${nonce}" -H "X-Persol-Sig: ${sig}" ` +
    `-H "Content-Type: application/json" ${dataArg}`,
);
