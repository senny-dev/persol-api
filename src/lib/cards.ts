import { HttpError } from './http';
import { cardQr } from './crypto';
import { nowSec } from './util';
import type { Env } from '../types';

export const CARD_COLUMNS =
  'id, user_id, template_id, design_snapshot, status, issued_at, expires_at, ' +
  'pin_hash, failed_attempts, locked_until, user_paused, user_hidden, claim_expires_at';

export const PIN_MAX_FAILURES = 3;
export const PIN_LOCK_SECONDS = 900;

export interface CardRow {
  id: string;
  user_id: string;
  template_id: string | null;
  design_snapshot: string;
  status: 'active' | 'suspended' | 'revoked';
  issued_at: number;
  expires_at: number | null;
  pin_hash: string | null;
  failed_attempts: number;
  locked_until: number | null;
  user_paused: number;
  user_hidden: number;
  claim_expires_at: number | null;
}

export function isExpired(row: CardRow, now = nowSec()): boolean {
  return row.expires_at !== null && row.expires_at <= now;
}

/** カードを取得し、ログイン中のユーザーのものか確認する */
export async function loadOwnedCard(env: Env, cardId: string, userId: string): Promise<CardRow> {
  const row = await env.DB.prepare(`SELECT ${CARD_COLUMNS} FROM cards WHERE id = ?`)
    .bind(cardId)
    .first<CardRow>();
  if (!row) throw new HttpError(404, 'card_not_found');
  if (row.user_id !== userId) throw new HttpError(403, 'card_not_owned');
  return row;
}

/** 画面に返すカードの形（QRトークンとデザインを含む） */
export async function cardToDto(env: Env, row: CardRow) {
  const now = nowSec();
  return {
    id: row.id,
    status: row.status,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
    expired: isExpired(row, now),
    paused: row.user_paused === 1,
    hasPin: row.pin_hash !== null,
    failedAttempts: row.failed_attempts,
    maxAttempts: PIN_MAX_FAILURES,
    lockedUntil: row.locked_until !== null && row.locked_until > now ? row.locked_until : null,
    design: JSON.parse(row.design_snapshot) as Record<string, unknown>,
    qr: await cardQr(row.id, env.QR_SIGNING_KEY),
  };
}
