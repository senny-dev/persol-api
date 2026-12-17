import {
  cardQr,
  generateAuthKey,
  generateCardId,
  generateClaimCode,
  normalizeAuthKey,
  normalizeClaimCode,
  parseCardQr,
  sha256Hex,
  verifyPassword,
} from '../lib/crypto';
import { HttpError, json } from '../lib/http';
import { route } from '../lib/router';
import { insertMessage, parseMessage } from '../lib/messages';
import { createSession } from '../lib/session';
import { newId, nowSec } from '../lib/util';
import { asObject, optEpoch, optStr, str } from '../lib/validate';
import type { Ctx, Route } from '../types';

const CARD_STATUSES = ['active', 'suspended', 'revoked'];
const MAX_DESIGN_CHARS = 200000;
const MAX_HTML_CHARS = 100000;
const TEXT_FIELDS = ['title', 'company', 'overview', 'rules', 'contact', 'issuerInfo'];

/** テンプレートの検証：html（必須）と、テキスト項目（任意）だけを受け付ける */
function serializeDesign(raw: unknown): string {
  const d = asObject(raw);
  if (typeof d.html !== 'string' || d.html.trim() === '' || d.html.length > MAX_HTML_CHARS) {
    throw new HttpError(400, 'invalid_html');
  }
  const clean: Record<string, string> = { html: d.html };
  for (const key of TEXT_FIELDS) {
    const v = d[key];
    if (v === undefined || v === null) continue;
    if (typeof v !== 'string' || v.length > 2000) throw new HttpError(400, `invalid_${key}`);
    clean[key] = v;
  }
  const text = JSON.stringify(clean);
  if (text.length > MAX_DESIGN_CHARS) throw new HttpError(400, 'design_too_large');
  return text;
}

// ---- 管理者ログイン --------------------------------------------------------

async function adminLogin(ctx: Ctx) {
  const b = asObject(ctx.body);
  const adminId = str(b.adminId, 'admin_id', 3, 32);
  const password = str(b.password, 'password', 1, 128);
  const row = await ctx.env.DB.prepare('SELECT id, password_hash FROM admins WHERE admin_id = ?')
    .bind(adminId)
    .first<{ id: string; password_hash: string }>();
  const ok = row ? await verifyPassword(password, row.password_hash) : false;
  if (!row || !ok) throw new HttpError(401, 'invalid_credentials');

  const token = await createSession(ctx.env, 'admin', row.id, Number(ctx.env.ADMIN_SESSION_TTL));
  return json({ token, admin: { adminId } });
}

// ---- 認証キー ----------------------------------------------------------------

async function listAuthKeys(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    `SELECT id, note, max_uses, used_count, expires_at, revoked, created_at
     FROM auth_keys ORDER BY created_at DESC LIMIT 200`,
  ).all();
  return json({ authKeys: results });
}

async function createAuthKey(ctx: Ctx) {
  const b = asObject(ctx.body);
  const note = optStr(b.note, 'note', 200);
  const maxUses = b.maxUses === undefined ? 1 : Number(b.maxUses);
  if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100) {
    throw new HttpError(400, 'invalid_max_uses');
  }
  const expiresAt = optEpoch(b.expiresAt, 'expires_at');

  const plain = generateAuthKey();
  const id = newId();
  await ctx.env.DB.prepare(
    `INSERT INTO auth_keys (id, key_hash, note, max_uses, used_count, expires_at, revoked, created_by, created_at)
     VALUES (?, ?, ?, ?, 0, ?, 0, ?, ?)`,
  )
    .bind(id, await sha256Hex(normalizeAuthKey(plain)), note, maxUses, expiresAt, ctx.subject!.id, nowSec())
    .run();

  // 平文の認証キーはこの応答でのみ返す（DBにはハッシュのみ）
  return json({ id, authKey: plain, maxUses, expiresAt }, 201);
}

async function revokeAuthKey(ctx: Ctx) {
  const r = await ctx.env.DB.prepare('UPDATE auth_keys SET revoked = 1 WHERE id = ?')
    .bind(ctx.params.id)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  return json({ ok: true });
}

// ---- カードテンプレート（デザイン） -----------------------------------------

async function listTemplates(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    'SELECT id, name, design, created_at, updated_at FROM card_templates ORDER BY updated_at DESC',
  ).all<{ id: string; name: string; design: string; created_at: number; updated_at: number }>();
  return json({
    templates: results.map((t) => ({
      id: t.id,
      name: t.name,
      design: JSON.parse(t.design),
      createdAt: t.created_at,
      updatedAt: t.updated_at,
    })),
  });
}

async function createTemplate(ctx: Ctx) {
  const b = asObject(ctx.body);
  const name = str(b.name, 'name', 1, 100);
  const design = serializeDesign(b.design);
  const id = newId();
  const now = nowSec();
  await ctx.env.DB.prepare(
    'INSERT INTO card_templates (id, name, design, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
  )
    .bind(id, name, design, now, now)
    .run();
  return json({ id, name, design: JSON.parse(design) }, 201);
}

async function updateTemplate(ctx: Ctx) {
  const b = asObject(ctx.body);
  const existing = await ctx.env.DB.prepare('SELECT name, design FROM card_templates WHERE id = ?')
    .bind(ctx.params.id)
    .first<{ name: string; design: string }>();
  if (!existing) throw new HttpError(404, 'not_found');

  const name = b.name === undefined ? existing.name : str(b.name, 'name', 1, 100);
  const design = b.design === undefined ? existing.design : serializeDesign(b.design);
  await ctx.env.DB.prepare('UPDATE card_templates SET name = ?, design = ?, updated_at = ? WHERE id = ?')
    .bind(name, design, nowSec(), ctx.params.id)
    .run();
  return json({ id: ctx.params.id, name, design: JSON.parse(design) });
}

// ---- ユーザー管理 ------------------------------------------------------------

async function listUsers(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    'SELECT user_id, disabled, created_at FROM users ORDER BY created_at DESC LIMIT 500',
  ).all<{ user_id: string; disabled: number; created_at: number }>();
  return json({
    users: results.map((u) => ({ userId: u.user_id, disabled: u.disabled === 1, createdAt: u.created_at })),
  });
}

async function setUserStatus(ctx: Ctx) {
  const b = asObject(ctx.body);
  if (typeof b.disabled !== 'boolean') throw new HttpError(400, 'invalid_disabled');
  const r = await ctx.env.DB.prepare('UPDATE users SET disabled = ? WHERE user_id = ?')
    .bind(b.disabled ? 1 : 0, ctx.params.userId)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'user_not_found');
  return json({ ok: true });
}

// ---- カード発行 --------------------------------------------------------------

const CLAIM_DEFAULT_DAYS = 7;
const CLAIM_MAX_DAYS = 90;

/** 登録コードの有効日数（省略時は7日。1〜90日） */
function claimDays(v: unknown): number {
  if (v === undefined || v === null) return CLAIM_DEFAULT_DAYS;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > CLAIM_MAX_DAYS) throw new HttpError(400, 'invalid_claim_days');
  return n;
}

/** 登録コードのハッシュ（保存用。表記揺れは正規化で吸収してからハッシュする） */
async function claimHash(code: string): Promise<string> {
  return sha256Hex(normalizeClaimCode(code) ?? '');
}

/**
 * テンプレートからユーザーへカードを発行する。
 * カードはまだウォレットに入らず、利用者が「登録コード」で登録するまで待機する。
 * デザインは発行時点でスナップショット保存する。
 */
async function issueCard(ctx: Ctx) {
  const b = asObject(ctx.body);
  const userId = str(b.userId, 'user_id', 1, 64);
  const templateId = str(b.templateId, 'template_id', 1, 64);
  const expiresAt = optEpoch(b.expiresAt, 'expires_at');
  const days = claimDays(b.claimDays);
  const { env } = ctx;

  const user = await env.DB.prepare('SELECT id, disabled FROM users WHERE user_id = ?')
    .bind(userId)
    .first<{ id: string; disabled: number }>();
  if (!user || user.disabled === 1) throw new HttpError(404, 'user_not_found');

  const tpl = await env.DB.prepare('SELECT design FROM card_templates WHERE id = ?')
    .bind(templateId)
    .first<{ design: string }>();
  if (!tpl) throw new HttpError(404, 'template_not_found');

  const cardId = generateCardId();
  const claimCode = generateClaimCode();
  const now = nowSec();
  const claimExpiresAt = now + days * 86400;
  await env.DB.prepare(
    `INSERT INTO cards (id, user_id, template_id, design_snapshot, status, issued_by, issued_at, expires_at,
                        user_hidden, claim_hash, claim_expires_at)
     VALUES (?, ?, ?, ?, 'active', ?, ?, ?, 1, ?, ?)`,
  )
    .bind(cardId, user.id, templateId, tpl.design, ctx.subject!.id, now, expiresAt, await claimHash(claimCode), claimExpiresAt)
    .run();

  const qr = await cardQr(cardId, env.QR_SIGNING_KEY);
  return json(
    {
      card: { id: cardId, userId, templateId, status: 'active', issuedAt: now, expiresAt, claimPending: true },
      qr,
      // 登録コードはこの応答でだけ表示する（利用者へメールなどで届ける）
      claim: { code: claimCode, expiresAt: claimExpiresAt },
    },
    201,
  );
}

/** 登録コードを作り直す。古いコードはすぐ使えなくなる（ウォレットの状態は変えない） */
async function reissueClaimCode(ctx: Ctx) {
  const b: Record<string, unknown> = ctx.body === undefined ? {} : asObject(ctx.body);
  const days = claimDays(b.claimDays);
  const code = generateClaimCode();
  const expiresAt = nowSec() + days * 86400;
  const r = await ctx.env.DB.prepare('UPDATE cards SET claim_hash = ?, claim_expires_at = ? WHERE id = ?')
    .bind(await claimHash(code), expiresAt, ctx.params.id)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  return json({ claim: { code, expiresAt } });
}

async function listCards(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    `SELECT c.id, u.user_id AS userId, c.template_id AS templateId, c.status,
            c.issued_at AS issuedAt, c.expires_at AS expiresAt,
            c.failed_attempts AS failedAttempts, c.locked_until AS lockedUntil,
            c.user_paused AS userPaused, c.user_hidden AS userHidden,
            c.claim_expires_at AS claimExpiresAt
     FROM cards c JOIN users u ON u.id = c.user_id
     ORDER BY c.issued_at DESC LIMIT 200`,
  ).all();
  return json({ cards: results });
}

/** 認証の連続失敗によるロックを解除する（管理者） */
async function unlockCard(ctx: Ctx) {
  const r = await ctx.env.DB.prepare(
    'UPDATE cards SET failed_attempts = 0, locked_until = NULL WHERE id = ?',
  )
    .bind(ctx.params.id)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  return json({ ok: true });
}

async function setCardStatus(ctx: Ctx) {
  const b = asObject(ctx.body);
  const status = str(b.status, 'status', 1, 20);
  if (!CARD_STATUSES.includes(status)) throw new HttpError(400, 'invalid_status');
  const r = await ctx.env.DB.prepare('UPDATE cards SET status = ? WHERE id = ?')
    .bind(status, ctx.params.id)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  return json({ ok: true });
}

/** QRトークンの真偽・状態を確認（管理者用） */
async function verifyCard(ctx: Ctx) {
  const b = asObject(ctx.body);
  const qr = str(b.qr, 'qr', 1, 2000);
  const cardId = await parseCardQr(qr, ctx.env.QR_SIGNING_KEY);
  if (!cardId) return json({ valid: false });

  const row = await ctx.env.DB.prepare(
    `SELECT c.status, c.expires_at, c.design_snapshot, c.user_paused, u.user_id
     FROM cards c JOIN users u ON u.id = c.user_id WHERE c.id = ?`,
  )
    .bind(cardId)
    .first<{
      status: string;
      expires_at: number | null;
      design_snapshot: string;
      user_paused: number;
      user_id: string;
    }>();
  if (!row) return json({ valid: false });

  const expired = row.expires_at !== null && row.expires_at <= nowSec();
  return json({
    valid: row.status === 'active' && !expired && row.user_paused === 0,
    status: row.status,
    expired,
    paused: row.user_paused === 1,
    userId: row.user_id,
    design: JSON.parse(row.design_snapshot),
  });
}


// ---- 管理者からのメッセージ（テキスト・HTML・認証コード）----------------------

/**
 * 管理者がカード宛てにメッセージを送る。カードのIDがわかれば送れる（登録前のカードにも送れる。
 * 利用者がカードを登録すると、受信箱に届いて見えるようになる）。
 * 表示名（senderName）は省略時「管理者」。
 */
async function adminSendMessage(ctx: Ctx) {
  const b = asObject(ctx.body);
  const card = await ctx.env.DB.prepare('SELECT id FROM cards WHERE id = ?')
    .bind(ctx.params.id)
    .first<{ id: string }>();
  if (!card) throw new HttpError(404, 'card_not_found');
  const senderName = b.senderName === undefined ? '管理者' : str(b.senderName, 'sender_name', 1, 40);
  const now = nowSec();
  const msg = parseMessage(b, now);
  const sent = await insertMessage(ctx.env, card.id, { type: 'admin', name: senderName }, msg, now);
  return json(sent, 201);
}

export const adminRoutes: Route[] = [
  route('POST', '/api/admin/login', 'none', adminLogin),

  route('GET', '/api/admin/auth-keys', 'admin', listAuthKeys),
  route('POST', '/api/admin/auth-keys', 'admin', createAuthKey),
  route('POST', '/api/admin/auth-keys/:id/revoke', 'admin', revokeAuthKey),

  route('GET', '/api/admin/templates', 'admin', listTemplates),
  route('POST', '/api/admin/templates', 'admin', createTemplate),
  route('PUT', '/api/admin/templates/:id', 'admin', updateTemplate),

  route('GET', '/api/admin/users', 'admin', listUsers),
  route('POST', '/api/admin/users/:userId/status', 'admin', setUserStatus),

  route('GET', '/api/admin/cards', 'admin', listCards),
  route('POST', '/api/admin/cards', 'admin', issueCard),
  route('POST', '/api/admin/cards/:id/claim-code', 'admin', reissueClaimCode),
  route('POST', '/api/admin/cards/verify', 'admin', verifyCard),
  route('POST', '/api/admin/cards/:id/status', 'admin', setCardStatus),
  route('POST', '/api/admin/cards/:id/unlock', 'admin', unlockCard),
  route('POST', '/api/admin/cards/:id/messages', 'admin', adminSendMessage),
];

