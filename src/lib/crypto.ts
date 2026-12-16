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

/** 認証キー発行: PSK-XXXX-XXXX-XXXX-XXXX（表示用。保存はハッシュ） */
export function generateAuthKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const chars = [...bytes].map((b) => AUTH_KEY_ALPHABET[b % 32]).join('');
  return `PSK-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}-${chars.slice(12, 16)}`;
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

/** カードのQRトークン: PSQ1.<payload>.<sig>（ユーザー登録・管理者検証で使う） */
export const signQrToken = (payload: Record<string, unknown>, key: string) => signPrefixed('PSQ1', payload, key);
export const verifyQrToken = (token: string, key: string) => verifyPrefixed('PSQ1', token, key);

/** 本人認証の成功トークン: PSA1.<payload>.<sig>（短時間だけ有効） */
export const signAuthToken = (payload: Record<string, unknown>, key: string) => signPrefixed('PSA1', payload, key);
export const verifyAuthToken = (token: string, key: string) => verifyPrefixed('PSA1', token, key);
