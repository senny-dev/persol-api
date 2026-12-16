import { hmacSha256Hex, sha256Hex, timingSafeEqual } from '../lib/crypto';
import { HttpError } from '../lib/http';
import { nowSec } from '../lib/util';
import type { Env } from '../types';

const NONCE_RE = /^[A-Za-z0-9]{16,64}$/;

/**
 * Apps Script から届くリクエストの署名を検証する。
 * 正規化文字列: ts \n nonce \n METHOD \n path \n sha256(body)
 * 署名: HMAC-SHA256(API_SECRET, 正規化文字列) を hex で送る
 */
export async function verifySignature(req: Request, env: Env, rawBody: string): Promise<void> {
  const ts = req.headers.get('X-Persol-Ts') ?? '';
  const nonce = req.headers.get('X-Persol-Nonce') ?? '';
  const sig = (req.headers.get('X-Persol-Sig') ?? '').toLowerCase();

  if (!ts || !nonce || !sig) throw new HttpError(401, 'missing_signature');
  if (!/^\d{10}$/.test(ts)) throw new HttpError(401, 'bad_timestamp');
  if (!NONCE_RE.test(nonce)) throw new HttpError(401, 'bad_nonce');

  const windowSec = Number(env.SIGNATURE_WINDOW_SECONDS) || 60;
  const now = nowSec();
  if (Math.abs(now - Number(ts)) > windowSec) {
    throw new HttpError(401, 'timestamp_out_of_window');
  }

  const path = new URL(req.url).pathname;
  const canonical = [ts, nonce, req.method, path, await sha256Hex(rawBody)].join('\n');
  const expected = await hmacSha256Hex(env.API_SECRET, canonical);
  if (!timingSafeEqual(expected, sig)) throw new HttpError(401, 'bad_signature');

  // リプレイ防止: 同じ nonce は一度しか使えない
  try {
    await env.DB.prepare('INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)')
      .bind(nonce, now + windowSec * 2)
      .run();
  } catch (e) {
    if (String(e).includes('UNIQUE')) throw new HttpError(401, 'replayed_nonce');
    throw e;
  }
  await env.DB.prepare('DELETE FROM nonces WHERE expires_at < ?').bind(now).run();
}
