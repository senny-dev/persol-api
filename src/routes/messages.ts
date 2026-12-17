import { HttpError, json } from '../lib/http';
import { route } from '../lib/router';
import { nowSec } from '../lib/util';
import type { Ctx, Route } from '../types';

/**
 * 受信箱：自分のカード宛てのメッセージ（新しい順・最大100件）。
 * 認証コードは有効期限内だけ表示する。format が html の本文は、表示側で sandbox 付きの iframe に入れる。
 */
async function listMessages(ctx: Ctx) {
  const now = nowSec();
  const { results } = await ctx.env.DB.prepare(
    `SELECT m.id, m.card_id AS cardId, m.sender_type AS senderType, m.sender_name AS senderName,
            m.kind, m.format, m.title, m.body, m.code,
            m.expires_at AS expiresAt, m.created_at AS createdAt, m.read_at AS readAt
     FROM messages m
     JOIN cards cd ON cd.id = m.card_id
     WHERE cd.user_id = ? AND cd.user_hidden = 0
     ORDER BY m.created_at DESC LIMIT 100`,
  )
    .bind(ctx.subject!.id)
    .all<{ kind: string; code: string | null; expiresAt: number | null; senderName: string } & Record<string, unknown>>();
  return json({
    messages: results.map((m) => {
      const expired = m.expiresAt !== null && m.expiresAt <= now;
      return {
        ...m,
        // 旧画面との互換のため appName も残す（送り手の表示名と同じ）
        appName: m.senderName,
        code: m.kind === 'auth_code' && !expired ? m.code : null,
        expired,
      };
    }),
  });
}

/** 既読にする（自分のカード宛てのものだけ） */
async function markRead(ctx: Ctx) {
  const r = await ctx.env.DB.prepare(
    `UPDATE messages SET read_at = COALESCE(read_at, ?)
     WHERE id = ? AND card_id IN (SELECT id FROM cards WHERE user_id = ?)`,
  )
    .bind(nowSec(), ctx.params.id, ctx.subject!.id)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  return json({ ok: true });
}

export const messageRoutes: Route[] = [
  route('GET', '/api/messages', 'user', listMessages),
  route('POST', '/api/messages/:id/read', 'user', markRead),
];
