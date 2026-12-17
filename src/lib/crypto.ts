const enc = new TextEncoder();
const dec = new TextDecoder();

// 紛らわしい文字（0/O, 1/I/L）を除いた 32 文字
const AUTH_KEY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

export function toBase64Url(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 ? '='.repeat(4 - (b64.length % 4)) : '';
  return Uint8Array.from(atob(b64 + pad), (c) => c.charCodeAt(0));
}

export function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export function toHex(buf: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function randomToken(bytes = 32): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function sha256Hex(text: string): Promise<string> {
  return toHex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

/** 文字列の定数時間比較（タイミング攻撃対策） */
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function pbkdf2(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256,
  );
  return new Uint8Array(bits);
}

/** 保存形式: pbkdf2_sha256$<iterations>$<saltB64>$<hashB64> */
export async function hashPassword(password: string, iterations: number): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, iterations);
  return `pbkdf2_sha256$${iterations}$${toBase64(salt)}$${toBase64(hash)}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 1) return false;
  const actual = toBase64(await pbkdf2(password, fromBase64(parts[2]), iterations));
  return timingSafeEqual(actual, parts[3]);
}

/** 紛らわしい文字を除いた 31 種類から、偏りなく n 文字を選ぶ（棄却法で一様に） */
function randomChars(n: number): string {
  const alphabetLength = AUTH_KEY_ALPHABET.length; // 31
  const limit = 256 - (256 % alphabetLength);
  let out = '';
  while (out.length < n) {
    const bytes = crypto.getRandomValues(new Uint8Array(n * 2));
    for (const b of bytes) {
      if (b < limit && out.length < n) out += AUTH_KEY_ALPHABET[b % alphabetLength];
    }
  }
  return out;
}

/** カード番号: PASS-XXXXXXXXXX（推測されないよう、暗号乱数で作る） */
export function generateCardId(): string {
  return 'PASS-' + randomChars(10);
}

/** 認証キー発行: PSK-XXXX-XXXX-XXXX-XXXX（表示用。保存はハッシュ） */
export function generateAuthKey(): string {
  const chars = randomChars(16);
  return `PSK-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}-${chars.slice(12, 16)}`;
}

/** カードの登録コード: CLM-XXXX-XXXX-XXXX-XXXX（メールなどで利用者に届ける。保存はハッシュ） */
const CLAIM_PREFIX = 'CLM';
export function generateClaimCode(): string {
  const chars = randomChars(16);
  return `${CLAIM_PREFIX}-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}-${chars.slice(12, 16)}`;
}

/**
 * 入力された登録コードを正規化する（大文字・ハイフン・空白の揺れを吸収）。
 * 形式が合わなければ null。接頭辞「CLM」は付いていても、いなくても受け付ける。
 */
export function normalizeClaimCode(input: string): string | null {
  const s = input.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const body = s.length === 19 && s.startsWith(CLAIM_PREFIX) ? s.slice(3) : s;
  return body.length === 16 ? body : null;
}

/** 入力揺れ（小文字・ハイフンの有無・空白）を吸収してからハッシュする */
export function normalizeAuthKey(input: string): string {
  return input.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

/** 接頭辞付きの署名トークン: <prefix>.<payloadB64Url>.<hmacHex> */
async function signPrefixed(prefix: string, payload: Record<string, unknown>, key: string): Promise<string> {
  const body = toBase64Url(enc.encode(JSON.stringify(payload)));
  const sig = await hmacSha256Hex(key, `${prefix}.${body}`);
  return `${prefix}.${body}.${sig}`;
}

async function verifyPrefixed(
  prefix: string,
  token: string,
  key: string,
): Promise<Record<string, unknown> | null> {
  const [p, body, sig] = token.split('.');
  if (p !== prefix || !body || !sig) return null;
  const expected = await hmacSha256Hex(key, `${prefix}.${body}`);
  if (!timingSafeEqual(expected, sig)) return null;
  try {
    return JSON.parse(dec.decode(fromBase64Url(body))) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * カードのQR: PSQ2:<カード番号>:<署名16桁>（短いので、細かく読み取りやすい QR になる）
 * 署名は カード番号 + 秘密鍵 の HMAC（改ざん・偽造の検出用）
 */
export async function cardQr(cardId: string, key: string): Promise<string> {
  const sig = (await hmacSha256Hex(key, `card:${cardId}`)).slice(0, 16);
  return `PSQ2:${cardId}:${sig}`;
}

const CARD_QR_PATTERN = /^PSQ2:(PASS-[A-HJ-KM-NP-Z2-9]{10}):([0-9a-f]{16})$/;

/** QRからカード番号を取り出す（署名が合わなければ null） */
export async function parseCardQr(token: string, key: string): Promise<string | null> {
  const m = CARD_QR_PATTERN.exec(token.trim());
  if (!m) return null;
  const expected = (await hmacSha256Hex(key, `card:${m[1]}`)).slice(0, 16);
  return timingSafeEqual(expected, m[2]) ? m[1] : null;
}

/** PKCE：code_challenge = BASE64URL(SHA256(code_verifier)) */
export async function s256(verifier: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(verifier))));
}

/** 本人認証の成功トークン: PSA1.<payload>.<sig>（短時間だけ有効） */
export const signAuthToken = (payload: Record<string, unknown>, key: string) => signPrefixed('PSA1', payload, key);
export const verifyAuthToken = (token: string, key: string) => verifyPrefixed('PSA1', token, key);

// ---- カードの認証コード（認証許可証）：時間で変わる6桁コード（DBには保存しない）----

export const PASS_PERIOD_SECONDS = 30;
const PASS_DIGITS = 6;

async function hmacRaw(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', key as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data as BufferSource));
}

/** カードごとの鍵：秘密鍵とカード番号から導く（カード番号を変えると別の鍵になる） */
export async function passKeyBytes(cardId: string, signingKey: string): Promise<Uint8Array> {
  return hmacRaw(enc.encode(signingKey), enc.encode(`pass-key:${cardId}`));
}

async function totpAt(key: Uint8Array, step: number): Promise<string> {
  const msg = new Uint8Array(8);
  const view = new DataView(msg.buffer);
  view.setUint32(0, Math.floor(step / 0x100000000));
  view.setUint32(4, step >>> 0);
  const h = await hmacRaw(key, msg);
  const o = h[h.length - 1] & 0x0f;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 10 ** PASS_DIGITS).padStart(PASS_DIGITS, '0');
}

/** いまの認証コードと、次に変わる時刻 */
export async function passCodeAt(key: Uint8Array, now: number): Promise<{ code: string; expiresAt: number }> {
  const step = Math.floor(now / PASS_PERIOD_SECONDS);
  return { code: await totpAt(key, step), expiresAt: (step + 1) * PASS_PERIOD_SECONDS };
}

/** 認証コードの確認。前後1区間（約90秒）までの誤差を許す */
export async function verifyPassCode(key: Uint8Array, code: string, now: number): Promise<boolean> {
  if (!/^\d{6}$/.test(code)) return false;
  const step = Math.floor(now / PASS_PERIOD_SECONDS);
  let ok = false;
  for (const s of [step - 1, step, step + 1]) {
    if (timingSafeEqual(await totpAt(key, s), code)) ok = true;
  }
  return ok;
}
