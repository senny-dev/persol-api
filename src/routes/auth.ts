import { HttpError, json } from '../lib/http';
import { hashPassword, normalizeAuthKey, sha256Hex, verifyPassword } from '../lib/crypto';
import { createSession, revokeSession } from '../lib/session';
import { route } from '../lib/router';
import { newId, nowSec, pbkdf2Iterations } from '../lib/util';
import { asObject, str } from '../lib/validate';
import type { Ctx, Route } from '../types';

const USER_ID_RE = /^[A-Za-z0-9_.-]{3,32}$/;

interface AuthKeyRow {
  id: string;
  max_uses: number;
  used_count: number;
  expires_at: number | null;
  revoked: number;
}

/** 新規登録: userId + password + 管理者発行の認証キー */
async function register(ctx: Ctx) {
  const b = asObject(ctx.body);
  const userId = str(b.userId, 'user_id', 3, 32);
  if (!USER_ID_RE.test(userId)) throw new HttpError(400, 'invalid_user_id');
  const password = str(b.password, 'password', 8, 128);
  const authKey = str(b.authKey, 'auth_key', 4, 64);
  const { env } = ctx;
  const now = nowSec();

  const key = await env.DB.prepare(
    'SELECT id, max_uses, used_count, expires_at, revoked FROM auth_keys WHERE key_hash = ?',
  )
    .bind(await sha256Hex(normalizeAuthKey(authKey)))
    .first<AuthKeyRow>();
  if (
    !key ||
    key.revoked === 1 ||
    key.used_count >= key.max_uses ||
    (key.expires_at !== null && key.expires_at <= now)
  ) {
    throw new HttpError(403, 'invalid_auth_key');
  }

  const taken = await env.DB.prepare('SELECT 1 FROM users WHERE user_id = ?').bind(userId).first();
  if (taken) throw new HttpError(409, 'user_id_taken');

  const rowId = newId();
  const passwordHash = await hashPassword(password, pbkdf2Iterations(env));

  // ユーザー作成と認証キー消費を1トランザクションで実行（キーが有効な時だけ INSERT）
  const insertUser = env.DB.prepare(
    `INSERT INTO users (id, user_id, password_hash, created_at)
     SELECT ?, ?, ?, ? WHERE EXISTS (
       SELECT 1 FROM auth_keys
       WHERE id = ? AND revoked = 0 AND used_count < max_uses
         AND (expires_at IS NULL OR expires_at > ?)
     )`,
  ).bind(rowId, userId, passwordHash, now, key.id, now);

  const consumeKey = env.DB.prepare(
    `UPDATE auth_keys SET used_count = used_count + 1
     WHERE id = ? AND revoked = 0 AND used_count < max_uses
       AND (expires_at IS NULL OR expires_at > ?)`,
  ).bind(key.id, now);

  let results;
  try {
    results = await env.DB.batch([insertUser, consumeKey]);
  } catch (e) {
    if (String(e).includes('UNIQUE')) throw new HttpError(409, 'user_id_taken');
    throw e;
  }
  if (results[0].meta.changes !== 1 || results[1].meta.changes !== 1) {
    throw new HttpError(403, 'invalid_auth_key');
  }

  const token = await createSession(env, 'user', rowId, Number(env.USER_SESSION_TTL));
  return json({ token, user: { userId } }, 201);
}

async function login(ctx: Ctx) {
  const b = asObject(ctx.body);
  const userId = str(b.userId, 'user_id', 1, 64);
  const password = str(b.password, 'password', 1, 128);
  const user = await ctx.env.DB.prepare(
    'SELECT id, user_id, password_hash, disabled FROM users WHERE user_id = ?',
  )
    .bind(userId)
    .first<{ id: string; user_id: string; password_hash: string; disabled: number }>();

  const ok = user ? await verifyPassword(password, user.password_hash) : false;
  if (!user || !ok || user.disabled === 1) throw new HttpError(401, 'invalid_credentials');

  const token = await createSession(ctx.env, 'user', user.id, Number(ctx.env.USER_SESSION_TTL));
  return json({ token, user: { userId: user.user_id } });
}

async function logout(ctx: Ctx) {
  const m = /^Bearer\s+(\S+)$/.exec(ctx.req.headers.get('Authorization') ?? '');
  if (m) await revokeSession(ctx.env, m[1]);
  return json({ ok: true });
}

async function me(ctx: Ctx) {
  const db = ctx.env.DB;
  const row = await db
    .prepare('SELECT user_id, created_at FROM users WHERE id = ?')
    .bind(ctx.subject!.id)
    .first<{ user_id: string; created_at: number }>();
  if (!row) throw new HttpError(401, 'unauthorized');

  const cards = await db
    .prepare('SELECT COUNT(*) AS n FROM cards WHERE user_id = ? AND user_hidden = 0')
    .bind(ctx.subject!.id)
    .first<{ n: number }>();
  const success = await db
    .prepare("SELECT COUNT(*) AS n FROM auth_logs WHERE user_id = ? AND result = 'success'")
    .bind(ctx.subject!.id)
    .first<{ n: number }>();

  return json({
    user: {
      userId: row.user_id,
      createdAt: row.created_at,
      cardCount: cards?.n ?? 0,
      authSuccessCount: success?.n ?? 0,
    },
  });
}

/** パスワード変更。ほかの端末のログインは取り消す */
async function changePassword(ctx: Ctx) {
  const b = asObject(ctx.body);
  const currentPassword = str(b.currentPassword, 'current_password', 1, 128);
  const newPassword = str(b.newPassword, 'new_password', 8, 128);
  const { env } = ctx;
  const row = await env.DB.prepare('SELECT password_hash FROM users WHERE id = ?')
    .bind(ctx.subject!.id)
    .first<{ password_hash: string }>();
  if (!row) throw new HttpError(401, 'unauthorized');
  if (!(await verifyPassword(currentPassword, row.password_hash))) {
    throw new HttpError(403, 'invalid_current_password');
  }

  const hash = await hashPassword(newPassword, pbkdf2Iterations(env));
  await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(hash, ctx.subject!.id).run();

  const m = /^Bearer\s+(\S+)$/.exec(ctx.req.headers.get('Authorization') ?? '');
  const keep = m ? await sha256Hex(m[1]) : '';
  await env.DB.prepare(
    "DELETE FROM sessions WHERE subject_type = 'user' AND subject_id = ? AND token_hash != ?",
  )
    .bind(ctx.subject!.id, keep)
    .run();
  return json({ ok: true });
}

export const authRoutes: Route[] = [
  route('POST', '/api/auth/register', 'none', register),
  route('POST', '/api/auth/login', 'none', login),
  route('POST', '/api/auth/logout', 'user', logout),
  route('GET', '/api/auth/me', 'user', me),
  route('POST', '/api/auth/password', 'user', changePassword),
];
