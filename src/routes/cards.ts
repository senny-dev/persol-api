import { signQrToken } from '../lib/crypto';
import { json } from '../lib/http';
import { route } from '../lib/router';
import type { Ctx, Route } from '../types';

interface CardRow {
  id: string;
  status: string;
  design_snapshot: string;
  issued_at: number;
  expires_at: number | null;
}

/** ログイン中ユーザーの発行済みカード一覧（QRトークン付き） */
async function listMyCards(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    `SELECT id, status, design_snapshot, issued_at, expires_at
     FROM cards WHERE user_id = ? ORDER BY issued_at DESC`,
  )
    .bind(ctx.subject!.id)
    .all<CardRow>();

  const cards = await Promise.all(
    results.map(async (c) => ({
      id: c.id,
      status: c.status,
      issuedAt: c.issued_at,
      expiresAt: c.expires_at,
      design: JSON.parse(c.design_snapshot),
      qr: await signQrToken({ cid: c.id, v: 1 }, ctx.env.QR_SIGNING_KEY),
    })),
  );
  return json({ cards });
}

export const cardRoutes: Route[] = [route('GET', '/api/cards', 'user', listMyCards)];
