import { cardToDto, CARD_COLUMNS, isExpired, loadOwnedCard, PIN_LOCK_SECONDS, PIN_MAX_FAILURES, type CardRow } from '../lib/cards';
import { hashPassword, normalizeClaimCode, passCodeAt, passKeyBytes, PASS_PERIOD_SECONDS, randomToken, sha256Hex, signAuthToken, verifyPassword } from '../lib/crypto';
import { HttpError, json } from '../lib/http';
import { route } from '../lib/router';
import { newId, nowSec, pbkdf2Iterations } from '../lib/util';
import { asObject, bool, pin, str } from '../lib/validate';
import type { Ctx, Route } from '../types';

const AUTH_TOKEN_SECONDS = 300;

/** ログイン中ユーザーのカード一覧（ウォレットから削除したものは除く） */
async function listMyCards(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    `SELECT ${CARD_COLUMNS} FROM cards WHERE user_id = ? AND user_hidden = 0 ORDER BY issued_at DESC, rowid DESC`,
  )
    .bind(ctx.subject!.id)
    .all<CardRow>();
  return json({ cards: await Promise.all(results.map((r) => cardToDto(ctx.env, r))) });
}

/** カードの詳細（認証失敗回数・ロック状態を含む） */
async function getCard(ctx: Ctx) {
  const row = await loadOwnedCard(ctx.env, ctx.params.id, ctx.subject!.id);
  return json({ card: await cardToDto(ctx.env, row) });
}

/**
 * 登録コード（メールなど外部アプリで届いたもの）で、自分のカードをこの端末（ウォレット）に登録する。
 * コードは発行時に作られ、期限内なら何度でも使える（ウォレットから外した後の再登録にも使う）。
 * コードを知っていても、カードの持ち主のアカウントでなければ登録できない。
 */
async function claimCard(ctx: Ctx) {
  const b = asObject(ctx.body);
  const code = normalizeClaimCode(str(b.code, 'code', 1, 200));
  if (!code) throw new HttpError(400, 'invalid_claim_code');
  const row = await ctx.env.DB.prepare(`SELECT ${CARD_COLUMNS} FROM cards WHERE claim_hash = ?`)
    .bind(await sha256Hex(code))
    .first<CardRow>();
  if (!row) throw new HttpError(400, 'invalid_claim_code');
  if (row.claim_expires_at === null || row.claim_expires_at <= nowSec()) throw new HttpError(400, 'claim_expired');
  if (row.user_id !== ctx.subject!.id) throw new HttpError(403, 'card_not_owned');
  await ctx.env.DB.prepare('UPDATE cards SET user_hidden = 0 WHERE id = ?').bind(row.id).run();
  return json({ card: await cardToDto(ctx.env, { ...row, user_hidden: 0 }) });
}

/** PIN の設定（未設定なら設定のみ。設定済みなら現在のPINが必要） */
async function setPin(ctx: Ctx) {
  const b = asObject(ctx.body);
  const newPin = pin(b.pin, 'pin');
  const row = await loadOwnedCard(ctx.env, ctx.params.id, ctx.subject!.id);
  if (row.pin_hash) {
    const current = typeof b.currentPin === 'string' ? b.currentPin : '';
    if (!(await verifyPassword(current, row.pin_hash))) throw new HttpError(403, 'invalid_current_pin');
  }
  const hash = await hashPassword(newPin, pbkdf2Iterations(ctx.env));
  await ctx.env.DB.prepare(
    'UPDATE cards SET pin_hash = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?',
  )
    .bind(hash, row.id)
    .run();
  return json({ ok: true });
}

/** 本人認証：PIN を照合する。3回連続で失敗すると一定時間ロック */
async function verifyPinAuth(ctx: Ctx) {
  const b = asObject(ctx.body);
  const enteredPin = pin(b.pin, 'pin');
  const { env } = ctx;
  const userId = ctx.subject!.id;
  const now = nowSec();
  const row = await loadOwnedCard(env, ctx.params.id, userId);

  if (!row.pin_hash) throw new HttpError(409, 'pin_not_set');
  if (row.user_paused === 1) throw new HttpError(403, 'card_paused');
  if (row.status !== 'active') throw new HttpError(403, row.status === 'suspended' ? 'card_suspended' : 'card_revoked');
  if (isExpired(row, now)) throw new HttpError(403, 'card_expired');
  if (row.locked_until !== null && row.locked_until > now) {
    return json({ error: 'card_locked', lockedUntil: row.locked_until }, 423);
  }

  if (await verifyPassword(enteredPin, row.pin_hash)) {
    await env.DB.batch([
      env.DB.prepare('UPDATE cards SET failed_attempts = 0, locked_until = NULL WHERE id = ?').bind(row.id),
      env.DB.prepare(
        'INSERT INTO auth_logs (id, user_id, card_id, result, created_at) VALUES (?, ?, ?, ?, ?)',
      ).bind(newId(), userId, row.id, 'success', now),
    ]);
    const expiresAt = now + AUTH_TOKEN_SECONDS;
    // jti：同じ秒に認証しても別のトークンになるよう、ランダムな ID を入れる（再利用の検出に使う）
    const token = await signAuthToken({ cid: row.id, uid: userId, iat: now, exp: expiresAt, jti: randomToken(12) }, env.QR_SIGNING_KEY);
    return json({ verified: true, verifiedAt: now, expiresAt, token });
  }

  const failures = row.failed_attempts + 1;
  if (failures >= PIN_MAX_FAILURES) {
    const lockedUntil = now + PIN_LOCK_SECONDS;
    await env.DB.batch([
      env.DB.prepare('UPDATE cards SET failed_attempts = 0, locked_until = ? WHERE id = ?').bind(lockedUntil, row.id),
      env.DB.prepare(
        'INSERT INTO auth_logs (id, user_id, card_id, result, created_at) VALUES (?, ?, ?, ?, ?)',
      ).bind(newId(), userId, row.id, 'failure', now),
    ]);
    return json({ error: 'card_locked', lockedUntil }, 423);
  }

  await env.DB.batch([
    env.DB.prepare('UPDATE cards SET failed_attempts = ? WHERE id = ?').bind(failures, row.id),
    env.DB.prepare(
      'INSERT INTO auth_logs (id, user_id, card_id, result, created_at) VALUES (?, ?, ?, ?, ?)',
    ).bind(newId(), userId, row.id, 'failure', now),
  ]);
  return json({ error: 'invalid_pin', remaining: PIN_MAX_FAILURES - failures }, 403);
}

/** ユーザー自身による一時停止・再開（管理者の停止とは別） */
async function setPaused(ctx: Ctx) {
  const b = asObject(ctx.body);
  const paused = bool(b.paused, 'paused');
  const row = await loadOwnedCard(ctx.env, ctx.params.id, ctx.subject!.id);
  await ctx.env.DB.prepare('UPDATE cards SET user_paused = ? WHERE id = ?')
    .bind(paused ? 1 : 0, row.id)
    .run();
  return json({ ok: true, paused });
}

/** ウォレットから削除（カード自体は失効しない。QRの読み取りで再登録できる） */
async function hideCard(ctx: Ctx) {
  const row = await loadOwnedCard(ctx.env, ctx.params.id, ctx.subject!.id);
  await ctx.env.DB.prepare('UPDATE cards SET user_hidden = 1 WHERE id = ?').bind(row.id).run();
  return json({ ok: true });
}

/** カードの認証コード（認証許可証用の6桁。30秒ごとに変わる）。利用できるカードだけ */
async function passCode(ctx: Ctx) {
  const row = await loadOwnedCard(ctx.env, ctx.params.id, ctx.subject!.id);
  const now = nowSec();
  if (row.user_hidden === 1) throw new HttpError(409, 'card_not_in_wallet');
  if (row.status !== 'active' || isExpired(row, now)) throw new HttpError(409, 'card_not_usable');
  if (row.pin_hash === null) throw new HttpError(409, 'pin_not_set');
  if (row.user_paused === 1) throw new HttpError(409, 'card_paused');
  const key = await passKeyBytes(row.id, ctx.env.QR_SIGNING_KEY);
  const { code, expiresAt } = await passCodeAt(key, now);
  return json({ code, expiresAt, periodSeconds: PASS_PERIOD_SECONDS });
}

export const cardRoutes: Route[] = [
  route('GET', '/api/cards', 'user', listMyCards),
  route('POST', '/api/cards/claim', 'user', claimCard),
  route('GET', '/api/cards/:id', 'user', getCard),
  route('DELETE', '/api/cards/:id', 'user', hideCard),
  route('PUT', '/api/cards/:id/pin', 'user', setPin),
  route('POST', '/api/cards/:id/auth', 'user', verifyPinAuth),
  route('POST', '/api/cards/:id/pause', 'user', setPaused),
  route('GET', '/api/cards/:id/pass-code', 'user', passCode),
];
