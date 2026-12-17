import { HttpError, json } from '../lib/http';
import { route } from '../lib/router';
import { nowSec } from '../lib/util';
import type { Ctx, Route } from '../types';

/**
 * 自分が許可した外部連携（OAuth 2.0 の同意）の一覧。
 * cardId が null のものは「すべてのカード宛ての受け取り」（card:message）。
 */
async function listConsents(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    `SELECT k.id, k.card_id AS cardId, k.scope, k.created_at AS createdAt,
            c.name AS appName, c.developer
     FROM consents k JOIN oauth_clients c ON c.id = k.client_id
     WHERE k.user_id = ? AND k.revoked_at IS NULL ORDER BY k.created_at DESC`,
  )
    .bind(ctx.subject!.id)
    .all();
  return json({ consents: results });
}

/** 外部連携の取り消し（発行済みのアクセストークンも無効になる） */
async function revokeConsent(ctx: Ctx) {
  const now = nowSec();
  const r = await ctx.env.DB.prepare(
    'UPDATE consents SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
  )
    .bind(now, ctx.params.id, ctx.subject!.id)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  await ctx.env.DB.batch([
    ctx.env.DB.prepare('UPDATE oauth_tokens SET revoked = 1 WHERE consent_id = ?').bind(ctx.params.id),
    ctx.env.DB.prepare('UPDATE oauth_refresh_tokens SET revoked = 1 WHERE consent_id = ?').bind(ctx.params.id),
  ]);
  return json({ ok: true });
}

export const consentRoutes: Route[] = [
  route('GET', '/api/consents', 'user', listConsents),
  route('DELETE', '/api/consents/:id', 'user', revokeConsent),
];
