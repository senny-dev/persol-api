import { isExpired, loadOwnedCard, type CardRow } from '../lib/cards';
import { HttpError, json } from '../lib/http';
import { route } from '../lib/router';
import { newId, nowSec } from '../lib/util';
import { asObject, optStr, str } from '../lib/validate';
import type { Ctx, Route } from '../types';

const SCOPE = 'card:read';

/** 自分が許可した外部連携の一覧（取り消していないもの） */
async function listConsents(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    `SELECT id, card_id AS cardId, app_name AS appName, developer, scopes, created_at AS createdAt
     FROM consents WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC`,
  )
    .bind(ctx.subject!.id)
    .all();
  return json({ consents: results });
}

/** 外部連携を許可する（カードの情報を共有） */
async function createConsent(ctx: Ctx) {
  const b = asObject(ctx.body);
  const cardId = str(b.cardId, 'card_id', 1, 64);
  const appName = str(b.appName, 'app_name', 1, 100);
  const developer = optStr(b.developer, 'developer', 100);
  const row = await loadOwnedCard(ctx.env, cardId, ctx.subject!.id);
  if (row.user_hidden === 1) throw new HttpError(409, 'card_not_in_wallet');
  if (row.status !== 'active' || isExpired(row as CardRow, nowSec())) {
    throw new HttpError(409, 'card_not_usable');
  }

  const id = newId();
  await ctx.env.DB.prepare(
    `INSERT INTO consents (id, user_id, card_id, app_name, developer, scopes, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(id, ctx.subject!.id, row.id, appName, developer, SCOPE, nowSec())
    .run();
  return json({ consent: { id, cardId: row.id, appName, developer, scopes: SCOPE } }, 201);
}

/** 外部連携の取り消し */
async function revokeConsent(ctx: Ctx) {
  const r = await ctx.env.DB.prepare(
    'UPDATE consents SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
  )
    .bind(nowSec(), ctx.params.id, ctx.subject!.id)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  return json({ ok: true });
}

export const consentRoutes: Route[] = [
  route('GET', '/api/consents', 'user', listConsents),
  route('POST', '/api/consents', 'user', createConsent),
  route('DELETE', '/api/consents/:id', 'user', revokeConsent),
];
