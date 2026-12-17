import { loadOwnedCard, isExpired } from '../lib/cards';
import { HttpError, json } from '../lib/http';
import {
  hmacSha256Hex,
  passKeyBytes,
  randomToken,
  s256,
  sha256Hex,
  timingSafeEqual,
  verifyAuthToken,
  verifyPassCode,
} from '../lib/crypto';
import { assertMessageRate, insertMessage, parseMessage } from '../lib/messages';
import { route } from '../lib/router';
import { newId, nowSec } from '../lib/util';
import { asObject, bool, optStr, str } from '../lib/validate';
import type { Ctx, Env, Route } from '../types';

/**
 * OAuth 2.0（認可コード＋PKCE）の連携の種類（スコープ）
 *  - card:read    ：カードの情報（認証番号・発行会社・有効期限・状態）を読み取る
 *  - card:auth    ：利用者が PIN で本人確認した結果を渡す（認証するアプリ向け）
 *  - card:pass    ：カードの認証コード（時間で変わる6桁）を確認する。PIN で同意
 *  - card:message ：カード宛てにメッセージを送る。利用者はカードを選ばず「受け取る」だけ（PIN は不要）
 */
const SCOPES = ['card:read', 'card:auth', 'card:pass', 'card:message'] as const;
type Scope = (typeof SCOPES)[number];
const DEFAULT_SCOPES: Scope[] = ['card:read'];
/** 同意の時に PIN での本人確認が必要な種類 */
const PIN_SCOPES: Scope[] = ['card:auth', 'card:pass'];
/** カードを選んで同意する種類（card:message だけは利用者のすべてのカード宛て） */
const CARD_SCOPES: Scope[] = ['card:read', 'card:auth', 'card:pass'];

const CODE_TTL_SECONDS = 300;
const ACCESS_TTL_SECONDS = 3600;
/** 更新トークンの有効期間（PIN が必要な種類は更新できない。確認のたびに PIN を求める） */
const REFRESH_TTL_SECONDS = 30 * 86400;
/** 認証コードの確認の失敗は、トークンごとに 5 分間で 10 回まで */
const PASS_ATTEMPT_WINDOW_SECONDS = 300;
const PASS_MAX_FAILURES = 10;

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

/** アクセストークンの解決結果（連携の同意に紐づく） */
interface AccessRow {
  token: string;
  tokenHash: string;
  consent_id: string;
  user_id: string;
  card_id: string | null;
  client_id: string;
  scope: Scope;
  verified_at: number | null;
}

// ---- 共通の部品 -----------------------------------------------------------

/** 本文の値を取り出す（フォーム形式でも JSON でも同じ書き方で読める） */
function paramsOf(ctx: Ctx): (key: string) => string | undefined {
  if (typeof ctx.body === 'string') {
    const sp = new URLSearchParams(ctx.body);
    return (key) => sp.get(key) ?? undefined;
  }
  const obj = typeof ctx.body === 'object' && ctx.body !== null ? (ctx.body as Record<string, unknown>) : {};
  return (key) => (typeof obj[key] === 'string' ? (obj[key] as string) : undefined);
}

/** Authorization: Basic（client_secret_basic）の資格情報を読む */
function basicCredentials(req: Request): { id: string; secret: string } | null {
  const m = /^Basic\s+(\S+)$/i.exec(req.headers.get('Authorization') ?? '');
  if (!m) return null;
  try {
    const decoded = atob(m[1]);
    const i = decoded.indexOf(':');
    if (i < 0) return null;
    return { id: decodeURIComponent(decoded.slice(0, i)), secret: decodeURIComponent(decoded.slice(i + 1)) };
  } catch {
    return null;
  }
}

/**
 * 連携アプリの認証（トークン交換・取り消し・カード宛ての送信で使う）。
 * Basic 認証、または本文の client_id / client_secret を受け付ける。
 * 秘密のある（機密）クライアントは、秘密が合わなければ拒否する。
 */
async function authenticateClient(ctx: Ctx, p: (k: string) => string | undefined): Promise<ClientRow> {
  const basic = basicCredentials(ctx.req);
  // OAuth の標準名（client_id）と、このAPIの名前（clientId）のどちらでも受け付ける
  const clientId = basic?.id ?? p('client_id') ?? p('clientId');
  const secret = basic?.secret ?? p('client_secret') ?? p('clientSecret');
  if (!clientId) throw new HttpError(401, 'invalid_client');
  const client = await ctx.env.DB.prepare('SELECT * FROM oauth_clients WHERE client_id = ?')
    .bind(clientId)
    .first<ClientRow>();
  if (!client || client.revoked === 1) throw new HttpError(401, 'invalid_client');
  if (client.client_secret_hash) {
    if (!secret || !timingSafeEqual(await sha256Hex(secret), client.client_secret_hash)) {
      throw new HttpError(401, 'invalid_client');
    }
  }
  return client;
}

function clientAllows(client: ClientRow, scope: Scope): boolean {
  return client.allowed_scopes.split(' ').includes(scope);
}

/** 登録済みの戻り先と完全一致する場合だけ許可（オープンリダイレクト防止） */
function assertRedirect(client: ClientRow, redirectUri: string): void {
  const allowed = JSON.parse(client.redirect_uris) as string[];
  if (!allowed.includes(redirectUri)) throw new HttpError(400, 'invalid_redirect_uri');
}

/** 要求されたスコープが、このアプリに許可されたものか確かめる */
function assertScope(client: ClientRow, scope: string): Scope {
  if (!isScope(scope) || !clientAllows(client, scope)) throw new HttpError(400, 'invalid_scope');
  return scope;
}

/** 戻り先に code と state を付ける（既存のクエリは残す） */
function buildRedirect(redirectUri: string, params: Record<string, string>): string {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  return url.toString();
}

/**
 * 利用者（ユーザー）に紐づく「アプリごとに安定した」識別子。
 * 同じ利用者・同じアプリなら、何度トークンを取り直しても同じ値になる。
 */
async function stableSub(env: Env, userId: string, clientId: string): Promise<string> {
  return (await hmacSha256Hex(env.QR_SIGNING_KEY, `sub:${userId}:${clientId}`)).slice(0, 32);
}

/** Authorization: Bearer のアクセストークンを解決する（連携が取り消されていない・期限内であること） */
async function resolveToken(ctx: Ctx, required?: Scope): Promise<AccessRow> {
  const m = /^Bearer\s+(\S+)$/.exec(ctx.req.headers.get('Authorization') ?? '');
  if (!m) throw new HttpError(401, 'invalid_token');
  const tokenHash = await sha256Hex(m[1]);
  const row = await ctx.env.DB.prepare(
    `SELECT k.id AS consent_id, k.user_id, k.card_id, k.client_id, k.scope, k.verified_at, t.expires_at
     FROM oauth_tokens t JOIN consents k ON k.id = t.consent_id
     WHERE t.token_hash = ? AND t.revoked = 0 AND k.revoked_at IS NULL`,
  )
    .bind(tokenHash)
    .first<{
      consent_id: string;
      user_id: string;
      card_id: string | null;
      client_id: string;
      scope: Scope;
      verified_at: number | null;
      expires_at: number;
    }>();
  if (!row || row.expires_at <= nowSec()) throw new HttpError(401, 'invalid_token');
  if (required && row.scope !== required) throw new HttpError(403, 'insufficient_scope');
  return { ...row, token: m[1], tokenHash };
}

/** 系統（同じ認可コードから発行されたトークン）を、まとめて無効にする */
async function revokeFamily(env: Env, family: string): Promise<void> {
  await env.DB.batch([
    env.DB.prepare('UPDATE oauth_tokens SET revoked = 1 WHERE family = ?').bind(family),
    env.DB.prepare('UPDATE oauth_refresh_tokens SET revoked = 1 WHERE family = ?').bind(family),
  ]);
}

/** アクセストークン（と、許される種類なら更新トークン）を発行する */
async function issueTokens(
  env: Env,
  consentId: string,
  scope: Scope,
  family: string,
): Promise<Record<string, unknown>> {
  const now = nowSec();
  const access = randomToken(32);
  const body: Record<string, unknown> = {
    access_token: access,
    token_type: 'Bearer',
    expires_in: ACCESS_TTL_SECONDS,
    scope,
  };
  const stmts = [
    env.DB.prepare(
      'INSERT INTO oauth_tokens (token_hash, consent_id, expires_at, revoked, family) VALUES (?, ?, ?, 0, ?)',
    ).bind(await sha256Hex(access), consentId, now + ACCESS_TTL_SECONDS, family),
  ];
  if (!PIN_SCOPES.includes(scope)) {
    const refresh = randomToken(32);
    body.refresh_token = refresh;
    stmts.push(
      env.DB.prepare(
        'INSERT INTO oauth_refresh_tokens (token_hash, consent_id, expires_at, revoked, used, family) VALUES (?, ?, ?, 0, 0, ?)',
      ).bind(await sha256Hex(refresh), consentId, now + REFRESH_TTL_SECONDS, family),
    );
  }
  await env.DB.batch(stmts);
  return body;
}

// ---- 同意（利用者の画面から） -----------------------------------------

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

/**
 * 同意画面に出す情報：アプリ名・開発者・種類。
 * カードを選ぶ種類（card:read / card:auth / card:pass）は cards を返す。
 * card:message は cards を返さない（「どのカードで」は聞かず、受け取りだけを確認する）。
 */
async function authorizeRequest(ctx: Ctx) {
  const req = parseAuthRequest(ctx.body);
  const client = await findClient(ctx, req.clientId);
  assertRedirect(client, req.redirectUri);
  const scope = assertScope(client, req.scope);
  const needsCard = CARD_SCOPES.includes(scope);

  let cards: Array<Record<string, unknown>> = [];
  if (needsCard) {
    const { results } = await ctx.env.DB.prepare(
      `SELECT id, design_snapshot, status, expires_at, pin_hash, user_paused
       FROM cards WHERE user_id = ? AND user_hidden = 0 ORDER BY issued_at DESC`,
    )
      .bind(ctx.subject!.id)
      .all<{ id: string; design_snapshot: string; status: string; expires_at: number | null; pin_hash: string | null; user_paused: number }>();
    const now = nowSec();
    cards = results.map((c) => ({
      id: c.id,
      company: (JSON.parse(c.design_snapshot) as { company?: string }).company ?? '',
      status: c.status,
      expired: c.expires_at !== null && c.expires_at <= now,
      hasPin: c.pin_hash !== null,
      paused: c.user_paused === 1,
    }));
  }
  return json({
    client: { name: client.name, developer: client.developer },
    scope,
    needsCard,
    requiresPin: PIN_SCOPES.includes(scope),
    cards,
  });
}

async function findClient(ctx: Ctx, clientId: string): Promise<ClientRow> {
  const row = await ctx.env.DB.prepare('SELECT * FROM oauth_clients WHERE client_id = ?').bind(clientId).first<ClientRow>();
  if (!row || row.revoked === 1) throw new HttpError(400, 'invalid_client');
  return row;
}

/**
 * 本人確認（PIN）の成功トークン（PSA1）を確かめる。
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
 *  - card:read / card:auth / card:pass：選んだカードへの同意（PIN が必要な種類は authToken も必要）
 *  - card:message：利用者のすべてのカード宛ての受け取りへの同意（カードは選ばない・PIN は不要）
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

  let cardId: string | null = null;
  let verifiedAt: number | null = null;
  if (CARD_SCOPES.includes(scope)) {
    cardId = str(b.cardId, 'card_id', 1, 64);
    const row = await loadOwnedCard(ctx.env, cardId, ctx.subject!.id);
    if (row.user_hidden === 1) throw new HttpError(409, 'card_not_in_wallet');
    if (row.status !== 'active' || isExpired(row, nowSec())) throw new HttpError(409, 'card_not_usable');
    if (PIN_SCOPES.includes(scope)) {
      if (row.pin_hash === null || row.user_paused === 1) throw new HttpError(409, 'card_not_usable');
      verifiedAt = await consumeAuthToken(ctx, b.authToken, row.id);
    }
  }

  // 同じ「利用者・アプリ・カード（またはすべて）・種類」の同意は一つにまとめる
  let consent = await ctx.env.DB.prepare(
    'SELECT id FROM consents WHERE user_id = ? AND client_id = ? AND card_id IS ? AND scope = ? AND revoked_at IS NULL',
  )
    .bind(ctx.subject!.id, client.id, cardId, scope)
    .first<{ id: string }>();
  if (!consent) {
    const id = newId();
    await ctx.env.DB.prepare(
      'INSERT INTO consents (id, user_id, client_id, card_id, scope, created_at, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    )
      .bind(id, ctx.subject!.id, client.id, cardId, scope, nowSec(), verifiedAt)
      .run();
    consent = { id };
  } else if (verifiedAt !== null) {
    // PIN の同意は、確認するたびに確認日時を更新する
    await ctx.env.DB.prepare('UPDATE consents SET verified_at = ? WHERE id = ?').bind(verifiedAt, consent.id).run();
  }

  const code = randomToken(32);
  const codeHash = await sha256Hex(code);
  await ctx.env.DB.prepare(
    `INSERT INTO oauth_codes (code_hash, consent_id, client_id, redirect_uri, code_challenge, expires_at, used)
     VALUES (?, ?, ?, ?, ?, ?, 0)`,
  )
    .bind(codeHash, consent.id, client.id, req.redirectUri, req.codeChallenge, nowSec() + CODE_TTL_SECONDS)
    .run();

  return json({
    redirect: buildRedirect(req.redirectUri, { code, ...(req.state ? { state: req.state } : {}) }),
  });
}

// ---- トークン（外部アプリがサーバーから呼ぶ。署名なし。client 認証と PKCE で保護） ----

/** トークンの発行（認可コード）。OAuth のエラーは { error } の形で返す */
async function exchangeCode(ctx: Ctx, p: (k: string) => string | undefined) {
  const client = await authenticateClient(ctx, p);
  const code = p('code');
  const redirectUri = p('redirect_uri');
  if (!code || !redirectUri) throw new HttpError(400, 'invalid_request');

  const codeHash = await sha256Hex(code);
  const row = await ctx.env.DB.prepare(
    `SELECT oc.consent_id, oc.client_id, oc.redirect_uri, oc.code_challenge, oc.expires_at, oc.used, k.scope, k.revoked_at
     FROM oauth_codes oc JOIN consents k ON k.id = oc.consent_id
     WHERE oc.code_hash = ?`,
  )
    .bind(codeHash)
    .first<{
      consent_id: string;
      client_id: string;
      redirect_uri: string;
      code_challenge: string | null;
      expires_at: number;
      used: number;
      scope: Scope;
      revoked_at: number | null;
    }>();
  if (!row) throw new HttpError(400, 'invalid_grant');

  // 使用済みのコードが再び使われた＝コードが漏れた可能性。このコードから出したトークンを全部無効にする（RFC 6749 4.1.2）
  if (row.used === 1) {
    await revokeFamily(ctx.env, codeHash);
    throw new HttpError(400, 'invalid_grant');
  }
  if (row.client_id !== client.id || row.redirect_uri !== redirectUri || row.expires_at <= nowSec() || row.revoked_at !== null) {
    throw new HttpError(400, 'invalid_grant');
  }

  // PKCE：発行時の code_challenge があれば verifier で確かめる。秘密のないクライアントは PKCE 必須
  if (row.code_challenge) {
    const verifier = p('code_verifier');
    if (!verifier || (await s256(verifier)) !== row.code_challenge) throw new HttpError(400, 'invalid_grant');
  } else if (!client.client_secret_hash) {
    throw new HttpError(400, 'invalid_request');
  }

  // 先に使用済みにする（同時に二回使われても一度しか通さない）
  const used = await ctx.env.DB.prepare('UPDATE oauth_codes SET used = 1 WHERE code_hash = ? AND used = 0')
    .bind(codeHash)
    .run();
  if (used.meta.changes === 0) throw new HttpError(400, 'invalid_grant');

  return json(await issueTokens(ctx.env, row.consent_id, row.scope, codeHash));
}

/** 更新トークンで、アクセストークンを取り直す（更新トークンは一度使うと替わる） */
async function refreshGrant(ctx: Ctx, p: (k: string) => string | undefined) {
  const client = await authenticateClient(ctx, p);
  const refresh = p('refresh_token');
  if (!refresh) throw new HttpError(400, 'invalid_request');

  const hash = await sha256Hex(refresh);
  const row = await ctx.env.DB.prepare(
    `SELECT r.consent_id, r.expires_at, r.revoked, r.used, r.family, k.client_id, k.scope, k.revoked_at
     FROM oauth_refresh_tokens r JOIN consents k ON k.id = r.consent_id
     WHERE r.token_hash = ?`,
  )
    .bind(hash)
    .first<{
      consent_id: string;
      expires_at: number;
      revoked: number;
      used: number;
      family: string | null;
      client_id: string;
      scope: Scope;
      revoked_at: number | null;
    }>();
  if (!row || row.client_id !== client.id) throw new HttpError(400, 'invalid_grant');

  // 使用済みの更新トークンが再び使われた＝盗まれた可能性。系統ごと無効にする
  if (row.used === 1) {
    if (row.family) await revokeFamily(ctx.env, row.family);
    throw new HttpError(400, 'invalid_grant');
  }
  if (row.revoked === 1 || row.revoked_at !== null || row.expires_at <= nowSec()) throw new HttpError(400, 'invalid_grant');

  const used = await ctx.env.DB.prepare('UPDATE oauth_refresh_tokens SET used = 1 WHERE token_hash = ? AND used = 0')
    .bind(hash)
    .run();
  if (used.meta.changes === 0) throw new HttpError(400, 'invalid_grant');

  return json(await issueTokens(ctx.env, row.consent_id, row.scope, row.family ?? hash));
}

/** トークン交換の入口（authorization_code / refresh_token） */
async function token(ctx: Ctx) {
  const p = paramsOf(ctx);
  const grant = p('grant_type');
  if (grant === 'authorization_code') return exchangeCode(ctx, p);
  if (grant === 'refresh_token') return refreshGrant(ctx, p);
  throw new HttpError(400, 'unsupported_grant_type');
}

/** トークンの取り消し（RFC 7009）。知らないトークンでも 200 を返す（存在を知らせない） */
async function revokeToken(ctx: Ctx) {
  const p = paramsOf(ctx);
  const client = await authenticateClient(ctx, p);
  const raw = p('token');
  if (!raw) throw new HttpError(400, 'invalid_request');
  const hash = await sha256Hex(raw);

  const access = await ctx.env.DB.prepare(
    `SELECT t.family FROM oauth_tokens t JOIN consents k ON k.id = t.consent_id WHERE t.token_hash = ? AND k.client_id = ?`,
  )
    .bind(hash, client.id)
    .first<{ family: string | null }>();
  if (access) {
    await ctx.env.DB.prepare('UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?').bind(hash).run();
    if (access.family) await revokeFamily(ctx.env, access.family);
  }

  const refresh = await ctx.env.DB.prepare(
    `SELECT r.family FROM oauth_refresh_tokens r JOIN consents k ON k.id = r.consent_id WHERE r.token_hash = ? AND k.client_id = ?`,
  )
    .bind(hash, client.id)
    .first<{ family: string | null }>();
  if (refresh) {
    await ctx.env.DB.prepare('UPDATE oauth_refresh_tokens SET revoked = 1 WHERE token_hash = ?').bind(hash).run();
    if (refresh.family) await revokeFamily(ctx.env, refresh.family);
  }
  return json({});
}

// ---- 利用者情報・認証・メッセージ・認証コードの確認（外部アプリから） ----

/**
 * ユーザー情報。Bearer のアクセストークンが必要。
 *  - sub は「利用者 × アプリ」で安定した値（トークンを取り直しても変わらない）
 *  - card:read    ：カードの情報（認証番号を含む）
 *  - card:auth    ：本人確認の結果（確認日時）。カードが今も利用できるかで verified を決める
 *  - card:pass    ：カードの基本情報だけ（カード番号は渡さない）
 *  - card:message ：カードは渡さない（受け取りだけの連携）
 */
async function userinfo(ctx: Ctx) {
  const tok = await resolveToken(ctx);
  const sub = await stableSub(ctx.env, tok.user_id, tok.client_id);
  if (tok.card_id === null) return json({ sub, scope: tok.scope });

  const card = await ctx.env.DB.prepare(
    'SELECT id, design_snapshot, status, issued_at, expires_at, pin_hash, user_paused, user_hidden FROM cards WHERE id = ?',
  )
    .bind(tok.card_id)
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
  if (!card) throw new HttpError(401, 'invalid_token');

  const now = nowSec();
  const expired = card.expires_at !== null && card.expires_at <= now;
  const design = JSON.parse(card.design_snapshot) as { company?: string; title?: string };

  if (tok.scope === 'card:auth') {
    const usable =
      card.status === 'active' && !expired && card.user_paused === 0 && card.user_hidden === 0 && card.pin_hash !== null;
    return json({
      sub,
      scope: tok.scope,
      auth: { verified: tok.verified_at !== null && usable, method: 'pin', verifiedAt: tok.verified_at },
      card: { title: design.title ?? '', company: design.company ?? '', status: card.status, expired },
    });
  }

  if (tok.scope === 'card:read') {
    return json({
      sub,
      scope: tok.scope,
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

  return json({
    sub,
    scope: tok.scope,
    card: { title: design.title ?? '', company: design.company ?? '', status: card.status, expired },
  });
}

/**
 * カード宛てのメッセージ（card:message・Bearer）。
 * 同意が「すべてのカード」の場合は、利用者のウォレットのカードならどれにでも送れる。
 * 特定のカードに同意していた場合は、そのカードだけ。
 */
async function sendMessage(ctx: Ctx) {
  const tok = await resolveToken(ctx, 'card:message');
  const b = asObject(ctx.body);
  const cardId = str(b.cardId, 'card_id', 1, 64);
  if (tok.card_id !== null && cardId !== tok.card_id) throw new HttpError(403, 'card_mismatch');

  const card = await ctx.env.DB.prepare('SELECT user_id, user_hidden FROM cards WHERE id = ?')
    .bind(cardId)
    .first<{ user_id: string; user_hidden: number }>();
  // 存在しないカードと、他人のカードは同じ応答にする（カードの存在を知らせない）
  if (!card || card.user_id !== tok.user_id) throw new HttpError(403, 'card_mismatch');
  if (card.user_hidden === 1) throw new HttpError(409, 'card_not_in_wallet');

  const now = nowSec();
  const msg = parseMessage(b, now);
  const client = await ctx.env.DB.prepare('SELECT name FROM oauth_clients WHERE id = ?')
    .bind(tok.client_id)
    .first<{ name: string }>();
  await assertMessageRate(ctx.env, cardId, tok.client_id, now);
  const sent = await insertMessage(ctx.env, cardId, { type: 'app', clientId: tok.client_id, name: client?.name ?? '' }, msg, now);
  return json(sent, 201);
}

/**
 * カード宛てのメッセージ（連携アプリの認証のみ・利用者の同意は不要）。
 * アプリの client_id と client_secret（Basic 認証または本文）で認証し、カード番号を指定して送る。
 * そのアプリに card:message が許可されていて、機密クライアントであることが条件。
 */
async function sendMessageByCard(ctx: Ctx) {
  const p = paramsOf(ctx);
  const client = await authenticateClient(ctx, p);
  if (!client.client_secret_hash) throw new HttpError(401, 'invalid_client');
  if (!clientAllows(client, 'card:message')) throw new HttpError(403, 'insufficient_scope');

  const b = asObject(ctx.body);
  const cardId = str(b.cardId, 'card_id', 1, 64);
  const card = await ctx.env.DB.prepare('SELECT id FROM cards WHERE id = ?').bind(cardId).first<{ id: string }>();
  if (!card) throw new HttpError(404, 'card_not_found');

  const now = nowSec();
  const msg = parseMessage(b, now);
  await assertMessageRate(ctx.env, cardId, client.id, now);
  const sent = await insertMessage(ctx.env, cardId, { type: 'app', clientId: client.id, name: client.name }, msg, now);
  return json(sent, 201);
}

/**
 * カードの認証コードを確かめる（card:pass）。
 * 認証コードは、そのカードが今も利用できる時だけ「確認済み」になる。
 */
async function verifyPass(ctx: Ctx) {
  const tok = await resolveToken(ctx, 'card:pass');
  const b = asObject(ctx.body);
  const code = str(b.code, 'code', 6, 6);
  if (b.cardId !== undefined && b.cardId !== tok.card_id) throw new HttpError(403, 'card_mismatch');
  if (!/^\d{6}$/.test(code)) throw new HttpError(400, 'invalid_code');

  const now = nowSec();
  const window = Math.floor(now / PASS_ATTEMPT_WINDOW_SECONDS);
  const attempts = await ctx.env.DB.prepare('SELECT n FROM pass_attempts WHERE token_hash = ? AND time_window = ?')
    .bind(tok.tokenHash, window)
    .first<{ n: number }>();
  if ((attempts?.n ?? 0) >= PASS_MAX_FAILURES) throw new HttpError(429, 'rate_limited');

  const key = await passKeyBytes(tok.card_id!, ctx.env.QR_SIGNING_KEY);
  if (!(await verifyPassCode(key, code, now))) {
    await ctx.env.DB.batch([
      ctx.env.DB.prepare('DELETE FROM pass_attempts WHERE time_window < ?').bind(window),
      ctx.env.DB.prepare(
        `INSERT INTO pass_attempts (token_hash, time_window, n) VALUES (?, ?, 1)
         ON CONFLICT(token_hash, time_window) DO UPDATE SET n = n + 1`,
      ).bind(tok.tokenHash, window),
    ]);
    return json({ verified: false });
  }

  const card = await ctx.env.DB.prepare(
    'SELECT status, expires_at, pin_hash, user_paused, user_hidden FROM cards WHERE id = ?',
  )
    .bind(tok.card_id)
    .first<{ status: string; expires_at: number | null; pin_hash: string | null; user_paused: number; user_hidden: number }>();
  const usable =
    !!card &&
    card.status === 'active' &&
    !(card.expires_at !== null && card.expires_at <= now) &&
    card.user_paused === 0 &&
    card.user_hidden === 0 &&
    card.pin_hash !== null;
  return json({ verified: usable });
}

// ---- 管理者：連携アプリの登録 ----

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

/**
 * 戻り先（redirect_uri）の検証。不正な URL は 400 にする（以前は例外になり 500 になっていた）。
 * https のみ（ローカル開発用の http://localhost は除く）。フラグメントは付けられない。
 */
function normalizeRedirectUri(raw: unknown): string {
  const s = str(raw, 'redirect_uri', 1, 2000);
  let url: URL;
  try {
    url = new URL(s);
  } catch {
    throw new HttpError(400, 'invalid_redirect_uri');
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new HttpError(400, 'invalid_redirect_uri');
  if (url.hash) throw new HttpError(400, 'invalid_redirect_uri');
  return url.toString();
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
  const uris = b.redirectUris.map(normalizeRedirectUri);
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
  // このアプリに出していた同意・トークン（更新トークンも）を無効にする
  const owner = `(SELECT id FROM oauth_clients WHERE client_id = ?)`;
  await ctx.env.DB.batch([
    ctx.env.DB.prepare(`UPDATE consents SET revoked_at = ? WHERE revoked_at IS NULL AND client_id = ${owner}`).bind(now, ctx.params.clientId),
    ctx.env.DB.prepare(
      `UPDATE oauth_tokens SET revoked = 1 WHERE consent_id IN (SELECT id FROM consents WHERE client_id = ${owner})`,
    ).bind(ctx.params.clientId),
    ctx.env.DB.prepare(
      `UPDATE oauth_refresh_tokens SET revoked = 1 WHERE consent_id IN (SELECT id FROM consents WHERE client_id = ${owner})`,
    ).bind(ctx.params.clientId),
  ]);
  return json({ ok: true });
}

export const oauthRoutes: Route[] = [
  // ユーザー（同意画面から）
  route('POST', '/api/oauth/request', 'user', authorizeRequest),
  route('POST', '/api/oauth/authorize', 'user', authorize),
  // 外部アプリ（署名なし。/oauth/ 配下は index.ts で公開扱い。client 認証・PKCE・トークンで保護）
  route('POST', '/oauth/token', 'none', token),
  route('POST', '/oauth/revoke', 'none', revokeToken),
  route('GET', '/oauth/userinfo', 'none', userinfo),
  route('POST', '/oauth/messages', 'none', sendMessage),
  route('POST', '/oauth/messages/by-card', 'none', sendMessageByCard),
  route('POST', '/oauth/pass/verify', 'none', verifyPass),
  // 管理者（連携アプリの登録）
  route('POST', '/api/admin/oauth-clients', 'admin', createClient),
  route('GET', '/api/admin/oauth-clients', 'admin', listClients),
  route('POST', '/api/admin/oauth-clients/:clientId/revoke', 'admin', revokeClient),
];
