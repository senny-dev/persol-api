import { loadOwnedCard, isExpired } from '../lib/cards';
import { HttpError, json } from '../lib/http';
import { randomToken, s256, sha256Hex, timingSafeEqual, verifyAuthToken } from '../lib/crypto';
import { route } from '../lib/router';
import { newId, nowSec } from '../lib/util';
import { asObject, bool, optStr, str } from '../lib/validate';
import type { Ctx, Route } from '../types';

/**
 * OAuth 2.0（認可コード＋PKCE）の連携の種類（スコープ）
 *  - card:read ：カードの情報（認証番号・発行会社・有効期限・状態）を読み取る
 *  - card:auth ：利用者が PIN で本人確認した結果を渡す（認証するアプリ向け）
 */
const SCOPES = ['card:read', 'card:auth'] as const;
type Scope = (typeof SCOPES)[number];
const DEFAULT_SCOPES: Scope[] = ['card:read'];
const CODE_TTL_SECONDS = 300;
const TOKEN_TTL_SECONDS = 3600;

const isScope = (v: string): v is Scope => (SCOPES as readonly string[]).includes(v);

interface ClientRow {
  id: string;
  client_id: string;
  client_secret_hash: string | null;
  name: string;
  developer: string | null;
  redirect_uris: string;
  allowed_scopes: string;
  revoked: number;
}

async function findClient(ctx: Ctx, clientId: string): Promise<ClientRow> {
  const row = await ctx.env.DB.prepare('SELECT * FROM oauth_clients WHERE client_id = ?')
    .bind(clientId)
    .first<ClientRow>();
  if (!row || row.revoked === 1) throw new HttpError(400, 'invalid_client');
  return row;
}

/** 登録済みの戻り先と完全一致する場合だけ許可（オープンリダイレクト防止） */
function assertRedirect(client: ClientRow, redirectUri: string): void {
  const allowed = JSON.parse(client.redirect_uris) as string[];
  if (!allowed.includes(redirectUri)) throw new HttpError(400, 'invalid_redirect_uri');
}

/** 要求されたスコープが、このアプリに許可されたものか確かめる */
function assertScope(client: ClientRow, scope: string): Scope {
  if (!isScope(scope) || !client.allowed_scopes.split(' ').includes(scope)) {
    throw new HttpError(400, 'invalid_scope');
  }
  return scope;
}

/** 戻り先に code と state を付ける（既存のクエリは残す） */
function buildRedirect(redirectUri: string, params: Record<string, string>): string {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  return url.toString();
}

interface AuthRequest {
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
}

function parseAuthRequest(raw: unknown): AuthRequest {
  const b = asObject(raw);
  const codeChallenge = optStr(b.codeChallenge, 'code_challenge', 128);
  const method = optStr(b.codeChallengeMethod, 'code_challenge_method', 10);
  if (codeChallenge && (method !== 'S256' || codeChallenge.length < 43)) {
    throw new HttpError(400, 'invalid_code_challenge');
  }
  return {
    clientId: str(b.clientId, 'client_id', 1, 100),
    redirectUri: str(b.redirectUri, 'redirect_uri', 1, 2000),
    scope: str(b.scope, 'scope', 1, 100),
    state: optStr(b.state, 'state', 500),
    codeChallenge,
    codeChallengeMethod: codeChallenge ? 'S256' : null,
  };
}

/** 同意画面に出す情報：アプリ名・開発者・選べるカード（利用できる状態かどうかも渡す） */
async function authorizeRequest(ctx: Ctx) {
  const req = parseAuthRequest(ctx.body);
  const client = await findClient(ctx, req.clientId);
  assertRedirect(client, req.redirectUri);
  const scope = assertScope(client, req.scope);
  const { results } = await ctx.env.DB.prepare(
    `SELECT id, design_snapshot, status, expires_at, pin_hash, user_paused
     FROM cards WHERE user_id = ? AND user_hidden = 0 ORDER BY issued_at DESC`,
  )
    .bind(ctx.subject!.id)
    .all<{ id: string; design_snapshot: string; status: string; expires_at: number | null; pin_hash: string | null; user_paused: number }>();
  const now = nowSec();
  return json({
    client: { name: client.name, developer: client.developer },
    scope,
    cards: results.map((c) => ({
      id: c.id,
      company: (JSON.parse(c.design_snapshot) as { company?: string }).company ?? '',
      status: c.status,
      expired: c.expires_at !== null && c.expires_at <= now,
      hasPin: c.pin_hash !== null,
      paused: c.user_paused === 1,
    })),
  });
}

/**
 * 本人認証（PIN）の成功トークン（PSA1）を確かめる。
 * 同じトークンは一度しか使えない。確認日時（iat）を返す。
 */
async function consumeAuthToken(ctx: Ctx, token: unknown, cardId: string): Promise<number> {
  if (typeof token !== 'string' || token === '') throw new HttpError(403, 'pin_required');
  const payload = await verifyAuthToken(token, ctx.env.QR_SIGNING_KEY);
  const now = nowSec();
  const iat = payload?.iat;
  const exp = payload?.exp;
  if (
    !payload ||
    payload.uid !== ctx.subject!.id ||
    payload.cid !== cardId ||
    typeof iat !== 'number' ||
    typeof exp !== 'number' ||
    exp <= now
  ) {
    throw new HttpError(403, 'invalid_auth_token');
  }
  try {
    await ctx.env.DB.prepare('INSERT INTO nonces (nonce, expires_at) VALUES (?, ?)')
      .bind('authtok:' + (await sha256Hex(token)), exp + 60)
      .run();
  } catch (e) {
    if (String(e).includes('UNIQUE')) throw new HttpError(403, 'auth_token_used');
    throw e;
  }
  return iat;
}

/**
 * 同意（許可／しない）。許可なら認可コードを発行し、戻り先の URL を返す。
 * card:auth は、先に PIN で本人確認して得た authToken が必要。
 */
async function authorize(ctx: Ctx) {
  const req = parseAuthRequest(ctx.body);
  const b = asObject(ctx.body);
  const approve = bool(b.approve, 'approve');
  const client = await findClient(ctx, req.clientId);
  assertRedirect(client, req.redirectUri);
  const scope = assertScope(client, req.scope);

  if (!approve) {
    return json({
      redirect: buildRedirect(req.redirectUri, { error: 'access_denied', ...(req.state ? { state: req.state } : {}) }),
    });
  }

  const cardId = str(b.cardId, 'card_id', 1, 64);
  const row = await loadOwnedCard(ctx.env, cardId, ctx.subject!.id);
  if (row.user_hidden === 1) throw new HttpError(409, 'card_not_in_wallet');
  if (row.status !== 'active' || isExpired(row, nowSec())) throw new HttpError(409, 'card_not_usable');

  let verifiedAt: number | null = null;
  if (scope === 'card:auth') {
    if (row.pin_hash === null || row.user_paused === 1) throw new HttpError(409, 'card_not_usable');
    verifiedAt = await consumeAuthToken(ctx, b.authToken, row.id);
  }

  // 同じ「ユーザー・アプリ・カード・種類」の同意は一つにまとめる
  let consent = await ctx.env.DB.prepare(
    'SELECT id FROM consents WHERE user_id = ? AND client_id = ? AND card_id = ? AND scope = ? AND revoked_at IS NULL',
  )
    .bind(ctx.subject!.id, client.id, row.id, scope)
    .first<{ id: string }>();
  if (!consent) {
    const id = newId();
    await ctx.env.DB.prepare(
      'INSERT INTO consents (id, user_id, client_id, card_id, scope, created_at, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    )
      .bind(id, ctx.subject!.id, client.id, row.id, scope, nowSec(), verifiedAt)
      .run();
    consent = { id };
  } else if (verifiedAt !== null) {
    // 認証アプリは、認証するたびに確認日時を更新する
    await ctx.env.DB.prepare('UPDATE consents SET verified_at = ? WHERE id = ?').bind(verifiedAt, consent.id).run();
  }

  const code = randomToken(32);
  await ctx.env.DB.prepare(
    `INSERT INTO oauth_codes (code_hash, consent_id, client_id, redirect_uri, code_challenge, expires_at, used)
     VALUES (?, ?, ?, ?, ?, ?, 0)`,
  )
    .bind(await sha256Hex(code), consent.id, client.id, req.redirectUri, req.codeChallenge, nowSec() + CODE_TTL_SECONDS)
    .run();

  return json({
    redirect: buildRedirect(req.redirectUri, { code, ...(req.state ? { state: req.state } : {}) }),
  });
}

/** トークン交換（外部アプリがサーバーから呼ぶ。署名なし・client_secret か PKCE で保護） */
async function token(ctx: Ctx) {
  const ct = ctx.req.headers.get('Content-Type') ?? '';
  const raw = ctx.body as Record<string, unknown> | undefined;
  const get = (k: string): string | undefined => {
    if (ct.includes('application/x-www-form-urlencoded')) {
      return new URLSearchParams(String(ctx.body ?? '')).get(k) ?? undefined;
    }
    const v = raw?.[k];
    return typeof v === 'string' ? v : undefined;
  };
  const oauthError = (error: string, status = 400) => json({ error }, status);

  if (get('grant_type') !== 'authorization_code') return oauthError('unsupported_grant_type');
  const clientId = get('client_id');
  const code = get('code');
  const redirectUri = get('redirect_uri');
  if (!clientId || !code || !redirectUri) return oauthError('invalid_request');

  const client = await ctx.env.DB.prepare('SELECT * FROM oauth_clients WHERE client_id = ?')
    .bind(clientId)
    .first<ClientRow>();
  if (!client || client.revoked === 1) return oauthError('invalid_client', 401);

  // 機密クライアントは client_secret を確認する
  const secret = get('client_secret');
  if (client.client_secret_hash) {
    if (!secret || !timingSafeEqual(await sha256Hex(secret), client.client_secret_hash)) {
      return oauthError('invalid_client', 401);
    }
  }

  // 連携（同意）が取り消されていないことも確かめる
  const row = await ctx.env.DB.prepare(
    `SELECT oc.consent_id, oc.client_id, oc.redirect_uri, oc.code_challenge, oc.expires_at, oc.used, k.scope
     FROM oauth_codes oc JOIN consents k ON k.id = oc.consent_id
     WHERE oc.code_hash = ? AND k.revoked_at IS NULL`,
  )
    .bind(await sha256Hex(code))
    .first<{
      consent_id: string;
      client_id: string;
      redirect_uri: string;
      code_challenge: string | null;
      expires_at: number;
      used: number;
      scope: string;
    }>();
  if (!row || row.used === 1 || row.expires_at <= nowSec() || row.client_id !== client.id || row.redirect_uri !== redirectUri) {
    return oauthError('invalid_grant');
  }

  // PKCE：発行時の code_challenge があれば verifier で確かめる。秘密のないクライアントは PKCE 必須
  if (row.code_challenge) {
    const verifier = get('code_verifier');
    if (!verifier || (await s256(verifier)) !== row.code_challenge) return oauthError('invalid_grant');
  } else if (!client.client_secret_hash) {
    return oauthError('invalid_request');
  }

  // 同じコードの二重使用を防ぐ（先に使用済みにする）
  const used = await ctx.env.DB.prepare('UPDATE oauth_codes SET used = 1 WHERE code_hash = ? AND used = 0')
    .bind(await sha256Hex(code))
    .run();
  if (used.meta.changes === 0) return oauthError('invalid_grant');

  const access = randomToken(32);
  await ctx.env.DB.prepare(
    'INSERT INTO oauth_tokens (token_hash, consent_id, expires_at, revoked) VALUES (?, ?, ?, 0)',
  )
    .bind(await sha256Hex(access), row.consent_id, nowSec() + TOKEN_TTL_SECONDS)
    .run();
  return json({ access_token: access, token_type: 'Bearer', expires_in: TOKEN_TTL_SECONDS, scope: row.scope });
}

/**
 * ユーザー情報。Bearer のアクセストークンが必要。
 *  - card:read ：カードの情報
 *  - card:auth ：本人確認の結果（確認日時）。カードが今も利用できるかで verified を決める
 */
async function userinfo(ctx: Ctx) {
  const m = /^Bearer\s+(\S+)$/.exec(ctx.req.headers.get('Authorization') ?? '');
  if (!m) return json({ error: 'invalid_token' }, 401);
  const row = await ctx.env.DB.prepare(
    `SELECT k.user_id, k.card_id, k.scope, k.verified_at, t.expires_at
     FROM oauth_tokens t JOIN consents k ON k.id = t.consent_id
     WHERE t.token_hash = ? AND t.revoked = 0 AND k.revoked_at IS NULL`,
  )
    .bind(await sha256Hex(m[1]))
    .first<{ user_id: string; card_id: string; scope: string; verified_at: number | null; expires_at: number }>();
  if (!row || row.expires_at <= nowSec()) return json({ error: 'invalid_token' }, 401);

  const card = await ctx.env.DB.prepare(
    'SELECT id, design_snapshot, status, issued_at, expires_at, pin_hash, user_paused, user_hidden FROM cards WHERE id = ?',
  )
    .bind(row.card_id)
    .first<{
      id: string;
      design_snapshot: string;
      status: string;
      issued_at: number;
      expires_at: number | null;
      pin_hash: string | null;
      user_paused: number;
      user_hidden: number;
    }>();
  if (!card) return json({ error: 'invalid_token' }, 401);

  const now = nowSec();
  const expired = card.expires_at !== null && card.expires_at <= now;
  const design = JSON.parse(card.design_snapshot) as { company?: string; title?: string };
  // ユーザーを特定しない識別子（アプリごとに変わる）
  const sub = (await sha256Hex(`${row.user_id}|${m[1].slice(0, 8)}`)).slice(0, 24);

  if (row.scope === 'card:auth') {
    const usable =
      card.status === 'active' && !expired && card.user_paused === 0 && card.user_hidden === 0 && card.pin_hash !== null;
    return json({
      sub,
      scope: row.scope,
      auth: { verified: row.verified_at !== null && usable, method: 'pin', verifiedAt: row.verified_at },
      card: { title: design.title ?? '', company: design.company ?? '', status: card.status, expired },
    });
  }

  return json({
    sub,
    scope: row.scope,
    card: {
      id: card.id,
      title: design.title ?? '',
      company: design.company ?? '',
      status: card.status,
      issuedAt: card.issued_at,
      expiresAt: card.expires_at,
      expired,
    },
  });
}

// ---- 管理者：クライアント（連携アプリ）の登録 ----

/** 登録時に許可する連携の種類（省略時は card:read のみ） */
function parseScopes(v: unknown): Scope[] {
  if (v === undefined) return [...DEFAULT_SCOPES];
  if (!Array.isArray(v) || v.length === 0 || v.length > SCOPES.length) throw new HttpError(400, 'invalid_scopes');
  const out: Scope[] = [];
  for (const s of v) {
    if (typeof s !== 'string' || !isScope(s)) throw new HttpError(400, 'invalid_scopes');
    if (!out.includes(s)) out.push(s);
  }
  return SCOPES.filter((s) => out.includes(s));
}

async function createClient(ctx: Ctx) {
  const b = asObject(ctx.body);
  const name = str(b.name, 'name', 1, 100);
  const developer = optStr(b.developer, 'developer', 100);
  const confidential = b.confidential === undefined ? true : bool(b.confidential, 'confidential');
  const scopes = parseScopes(b.scopes);
  if (!Array.isArray(b.redirectUris) || b.redirectUris.length === 0 || b.redirectUris.length > 5) {
    throw new HttpError(400, 'invalid_redirect_uris');
  }
  const uris = b.redirectUris.map((u) => {
    const url = new URL(str(u, 'redirect_uri', 1, 2000));
    const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new HttpError(400, 'invalid_redirect_uri');
    if (url.hash) throw new HttpError(400, 'invalid_redirect_uri');
    return url.toString();
  });
  const clientId = 'cli_' + randomToken(16).replace(/[-_]/g, 'x');
  const secret = confidential ? randomToken(32) : null;
  await ctx.env.DB.prepare(
    `INSERT INTO oauth_clients (id, client_id, client_secret_hash, name, developer, redirect_uris, created_at, allowed_scopes, revoked)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`,
  )
    .bind(
      newId(),
      clientId,
      secret ? await sha256Hex(secret) : null,
      name,
      developer,
      JSON.stringify(uris),
      nowSec(),
      scopes.join(' '),
    )
    .run();
  // 秘密は、この時だけ表示する（保存はハッシュ）
  return json({ clientId, clientSecret: secret, redirectUris: uris, confidential, scopes }, 201);
}

async function listClients(ctx: Ctx) {
  const { results } = await ctx.env.DB.prepare(
    `SELECT client_id AS clientId, name, developer, redirect_uris AS redirectUris, allowed_scopes AS scopes,
            revoked, created_at AS createdAt, (client_secret_hash IS NOT NULL) AS confidential
     FROM oauth_clients ORDER BY created_at DESC`,
  ).all<{ scopes: string } & Record<string, unknown>>();
  return json({ clients: results.map((c) => ({ ...c, scopes: c.scopes.split(' ') })) });
}

async function revokeClient(ctx: Ctx) {
  const now = nowSec();
  const r = await ctx.env.DB.prepare('UPDATE oauth_clients SET revoked = 1 WHERE client_id = ?')
    .bind(ctx.params.clientId)
    .run();
  if (r.meta.changes === 0) throw new HttpError(404, 'not_found');
  // このアプリに出していた同意とトークンも無効にする
  await ctx.env.DB.prepare(
    `UPDATE consents SET revoked_at = ? WHERE revoked_at IS NULL AND client_id = (SELECT id FROM oauth_clients WHERE client_id = ?)`,
  )
    .bind(now, ctx.params.clientId)
    .run();
  await ctx.env.DB.prepare(
    `UPDATE oauth_tokens SET revoked = 1 WHERE consent_id IN (SELECT k.id FROM consents k JOIN oauth_clients c ON c.id = k.client_id WHERE c.client_id = ?)`,
  )
    .bind(ctx.params.clientId)
    .run();
  return json({ ok: true });
}

export const oauthRoutes: Route[] = [
  // ユーザー（同意画面から）
  route('POST', '/api/oauth/request', 'user', authorizeRequest),
  route('POST', '/api/oauth/authorize', 'user', authorize),
  // 外部アプリ（署名なし。/oauth/ 配下は index.ts で公開扱い）
  route('POST', '/oauth/token', 'none', token),
  route('GET', '/oauth/userinfo', 'none', userinfo),
  // 管理者（連携アプリの登録）
  route('POST', '/api/admin/oauth-clients', 'admin', createClient),
  route('GET', '/api/admin/oauth-clients', 'admin', listClients),
  route('POST', '/api/admin/oauth-clients/:clientId/revoke', 'admin', revokeClient),
];
