import { HttpError } from './http';
import { sanitizeHtml } from './sanitize';
import { newId } from './util';
import { str } from './validate';
import type { Env } from '../types';

/** メッセージの本文の上限（文字数） */
export const TEXT_BODY_MAX = 1000;
export const HTML_BODY_MAX = 20000;
/** 認証コードの有効秒数（60〜900 秒。省略時 300 秒） */
export const CODE_TTL_DEFAULT = 300;
export const CODE_TTL_MIN = 60;
export const CODE_TTL_MAX = 900;
/** 同じ送り手（アプリ）から、同じカードへ 10 分間に送れる件数 */
export const MESSAGE_WINDOW_SECONDS = 600;
export const MESSAGE_MAX_PER_WINDOW = 20;

export interface NewMessage {
  kind: 'text' | 'auth_code';
  format: 'text' | 'html';
  title: string;
  body: string;
  code: string | null;
  expiresAt: number | null;
}

/** 送り手：連携アプリ（client）か管理者 */
export type MessageSender = { type: 'app'; clientId: string; name: string } | { type: 'admin'; name: string };

/**
 * 送られてきたメッセージの内容を検証して整える（管理者・連携アプリ共通）。
 *  - kind: text（本文だけ）／auth_code（認証コード付き）
 *  - format: text（文字として表示）／html（無害化して保存。表示は sandbox の iframe で行う）
 */
export function parseMessage(b: Record<string, unknown>, now: number): NewMessage {
  const kind = b.kind === undefined ? 'text' : str(b.kind, 'kind', 1, 20);
  if (kind !== 'text' && kind !== 'auth_code') throw new HttpError(400, 'invalid_kind');
  const format = b.format === undefined ? 'text' : str(b.format, 'format', 1, 10);
  if (format !== 'text' && format !== 'html') throw new HttpError(400, 'invalid_format');
  const title = str(b.title, 'title', 1, 60);

  if (b.body !== undefined && b.body !== null && typeof b.body !== 'string') throw new HttpError(400, 'invalid_body');
  const rawBody = typeof b.body === 'string' ? b.body.trim() : '';
  const max = format === 'html' ? HTML_BODY_MAX : TEXT_BODY_MAX;
  if (rawBody.length > max) throw new HttpError(400, 'invalid_body');
  const body = format === 'html' ? sanitizeHtml(rawBody) : rawBody;

  let code: string | null = null;
  let expiresAt: number | null = null;
  if (kind === 'auth_code') {
    code = str(b.code, 'code', 4, 10);
    if (!/^[A-Za-z0-9]+$/.test(code)) throw new HttpError(400, 'invalid_code');
    const ttl = b.expiresIn === undefined ? CODE_TTL_DEFAULT : Number(b.expiresIn);
    if (!Number.isInteger(ttl) || ttl < CODE_TTL_MIN || ttl > CODE_TTL_MAX) throw new HttpError(400, 'invalid_expires_in');
    expiresAt = now + ttl;
  }
  return { kind, format, title, body, code, expiresAt };
}

/** カード宛てにメッセージを保存する（送信元の表示名は送信時点の値を残す） */
export async function insertMessage(
  env: Env,
  cardId: string,
  sender: MessageSender,
  msg: NewMessage,
  now: number,
): Promise<{ id: string; createdAt: number; expiresAt: number | null }> {
  const id = newId();
  await env.DB.prepare(
    `INSERT INTO messages (id, card_id, sender_type, sender_name, client_id, kind, format, title, body, code, expires_at, created_at, read_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
  )
    .bind(
      id,
      cardId,
      sender.type,
      sender.name,
      sender.type === 'app' ? sender.clientId : null,
      msg.kind,
      msg.format,
      msg.title,
      msg.body,
      msg.code,
      msg.expiresAt,
      now,
    )
    .run();
  return { id, createdAt: now, expiresAt: msg.expiresAt };
}

/** 連携アプリからの送信の件数制限（アプリ・カードごと） */
export async function assertMessageRate(env: Env, cardId: string, clientId: string, now: number): Promise<void> {
  const recent = await env.DB.prepare(
    'SELECT COUNT(*) AS n FROM messages WHERE card_id = ? AND client_id = ? AND created_at > ?',
  )
    .bind(cardId, clientId, now - MESSAGE_WINDOW_SECONDS)
    .first<{ n: number }>();
  if ((recent?.n ?? 0) >= MESSAGE_MAX_PER_WINDOW) throw new HttpError(429, 'rate_limited');
}
