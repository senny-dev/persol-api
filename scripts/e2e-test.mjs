// 結合テスト：Apps Script と同じ署名でWorkersへ送り、主要な機能を順に確認する
// 使い方: API_SECRET=... node scripts/e2e-test.mjs [http://127.0.0.1:8787]
import { createHash, createHmac, randomBytes } from 'node:crypto';

const BASE = process.argv[2] ?? 'http://127.0.0.1:8787';
const SECRET = process.env.API_SECRET;
if (!SECRET) throw new Error('API_SECRET を指定してください');

let failures = 0;
const ok = (cond, label) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${label}`);
  if (!cond) failures++;
};

async function call(method, path, body, token) {
  const text = body === undefined ? '' : JSON.stringify(body);
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = randomBytes(16).toString('hex');
  const bodyHash = createHash('sha256').update(text).digest('hex');
  const sig = createHmac('sha256', SECRET).update([ts, nonce, method, path, bodyHash].join('\n')).digest('hex');
  const headers = {
    'X-Persol-Ts': ts,
    'X-Persol-Nonce': nonce,
    'X-Persol-Sig': sig,
  };
  if (text) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(BASE + path, { method, headers, body: text || undefined });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, body: data };
}

const uid = Math.random().toString(36).slice(2, 8);
const userId = `user${uid}`;
const password = 'password-123';

// 0. 署名なしは拒否される
{
  const r = await fetch(BASE + '/api/cards');
  ok(r.status === 401, '署名なしのリクエストは拒否される');
}

// 1. 管理者ログイン
const adminLogin = await call('POST', '/api/admin/login', { adminId: 'admin', password: 'adminpass12345' });
ok(adminLogin.status === 200, '管理者ログイン');
const admin = adminLogin.body.token;

// 2. 既定テンプレート（アクセス許可証）が存在する
const tpls = await call('GET', '/api/admin/templates', undefined, admin);
const def = tpls.body.templates.find((t) => t.id === 'default-access-pass');
ok(!!def && typeof def.design.html === 'string' && def.design.html.includes('{{qr}}'), '既定テンプレート（アクセス許可証・HTML）がある');

// 3. HTML テンプレートの登録（HTML が無いものは拒否）
const bad = await call('POST', '/api/admin/templates', { name: 'x', design: { title: 'no html' } }, admin);
ok(bad.status === 400 && bad.body.error === 'invalid_html', 'HTML の無いテンプレートは拒否される');
const custom = await call(
  'POST',
  '/api/admin/templates',
  { name: `テスト${uid}`, design: { html: '<div class="face" data-face="front">{{id}} {{qr}}</div>', title: 'テスト' } },
  admin,
);
ok(custom.status === 201 && custom.body.id, 'HTML テンプレートを登録できる');

// 4. 認証キーの発行とユーザー登録
const key = await call('POST', '/api/admin/auth-keys', { note: 'test', maxUses: 1 }, admin);
ok(key.status === 201 && /^PSK-/.test(key.body.authKey), '認証キーを発行できる');
const reg = await call('POST', '/api/auth/register', { userId, password, authKey: key.body.authKey });
ok(reg.status === 201 && reg.body.token, '認証キーで新規登録できる');
const user = reg.body.token;
const again = await call('POST', '/api/auth/register', { userId: `x${uid}`, password, authKey: key.body.authKey });
ok(again.status === 403, '使用済みの認証キーは再利用できない');

const me0 = await call('GET', '/api/auth/me', undefined, user);
ok(me0.status === 200 && me0.body.user.userId === userId, 'ログイン中のユーザー情報（/me）');

// 5. カード発行（既定テンプレート）。発行直後はウォレットに入らず、登録コードで登録するまで待機する
const badDays = await call('POST', '/api/admin/cards', { userId, templateId: 'default-access-pass', claimDays: 0 }, admin);
ok(badDays.status === 400 && badDays.body.error === 'invalid_claim_days', '登録コードの有効日数が範囲外なら拒否される');
const issued = await call('POST', '/api/admin/cards', { userId, templateId: 'default-access-pass', expiresAt: 4102444800 }, admin);
ok(issued.status === 201 && issued.body.qr?.startsWith('PSQ2:'), '管理者がカードを発行できる');
const regCode = issued.body.claim?.code;
ok(/^CLM-[A-HJ-KM-NP-Z2-9]{4}(-[A-HJ-KM-NP-Z2-9]{4}){3}$/.test(regCode ?? ''), '登録コードは CLM-XXXX-XXXX-XXXX-XXXX の形式');
const cardId = issued.body.card.id;
const list0 = await call('GET', '/api/cards', undefined, user);
ok(!list0.body.cards.some((c) => c.id === cardId), '発行直後はウォレットに入らない（登録コードで登録するまで待機）');
ok(/^PASS-[A-HJ-KM-NP-Z2-9]{10}$/.test(cardId), 'カード番号は推測できないランダムな形式');
ok(issued.body.qr.startsWith('PSQ2:') && issued.body.qr.length < 60, 'QR（カードの表示用）は短い形式');

// 6. 登録コードでの登録：自分のカードは成功、他人のカード・不正なコードは拒否
const otherKey = await call('POST', '/api/admin/auth-keys', { note: 'other', maxUses: 1 }, admin);
await call('POST', '/api/auth/register', { userId: `o${uid}`, password, authKey: otherKey.body.authKey });
const otherIssued = await call('POST', '/api/admin/cards', { userId: `o${uid}`, templateId: 'default-access-pass' }, admin);
const claimOther = await call('POST', '/api/cards/claim', { code: otherIssued.body.claim.code }, user);
ok(claimOther.status === 403 && claimOther.body.error === 'card_not_owned', '他人のカードは登録コードでも登録できない');
const claimBad = await call('POST', '/api/cards/claim', { code: 'CLM-BROK-ENXX-CODE-0000' }, user);
ok(claimBad.status === 400 && claimBad.body.error === 'invalid_claim_code', '存在しない登録コードは拒否される');
const claimOwn = await call('POST', '/api/cards/claim', { code: regCode.replace(/-/g, '').toLowerCase() }, user);
ok(claimOwn.status === 200 && claimOwn.body.card.id === cardId, '自分のカードを登録コードで登録できる（大文字小文字・ハイフン無しも可）');
const list1 = await call('GET', '/api/cards', undefined, user);
const mine = list1.body.cards.find((c) => c.id === cardId);
ok(!!mine && mine.design.html.includes('ACCESS PASS') && mine.hasPin === false, '登録後、カード一覧（HTML デザイン込み）に出る（PIN は未設定）');

// 7. PIN の設定と本人認証（3回失敗でロック → 管理者が解除 → 成功）
const noPin = await call('POST', `/api/cards/${cardId}/auth`, { pin: '1234' }, user);
ok(noPin.status === 409 && noPin.body.error === 'pin_not_set', 'PIN 未設定なら認証できない');
const setPin = await call('PUT', `/api/cards/${cardId}/pin`, { pin: '1234' }, user);
ok(setPin.status === 200, 'PIN を設定できる');
const badPin1 = await call('POST', `/api/cards/${cardId}/auth`, { pin: '0000' }, user);
const badPin2 = await call('POST', `/api/cards/${cardId}/auth`, { pin: '0000' }, user);
ok(badPin1.status === 403 && badPin1.body.remaining === 2, '間違ったPINは残り回数が分かる');
ok(badPin2.status === 403 && badPin2.body.remaining === 1, '2回目の失敗も残り回数が減る');
const badPin3 = await call('POST', `/api/cards/${cardId}/auth`, { pin: '0000' }, user);
ok(badPin3.status === 423 && badPin3.body.error === 'card_locked', '3回失敗でロックされる');
const whileLocked = await call('POST', `/api/cards/${cardId}/auth`, { pin: '1234' }, user);
ok(whileLocked.status === 423, 'ロック中は正しいPINでも認証できない');
const unlock = await call('POST', `/api/admin/cards/${cardId}/unlock`, undefined, admin);
ok(unlock.status === 200, '管理者がロックを解除できる');
const goodAuth = await call('POST', `/api/cards/${cardId}/auth`, { pin: '1234' }, user);
ok(goodAuth.status === 200 && goodAuth.body.verified === true && goodAuth.body.token?.startsWith('PSA1.'), '正しいPINで本人認証できる（認証トークン）');
const changeWrong = await call('PUT', `/api/cards/${cardId}/pin`, { pin: '5678', currentPin: '0000' }, user);
ok(changeWrong.status === 403, '現在のPINが違うと変更できない');
const changeOk = await call('PUT', `/api/cards/${cardId}/pin`, { pin: '5678', currentPin: '1234' }, user);
ok(changeOk.status === 200, '現在のPINを使って変更できる');
await call('PUT', `/api/cards/${cardId}/pin`, { pin: '1234', currentPin: '5678' }, user);

// 8. 停止（ユーザー）と管理者の停止
const pause = await call('POST', `/api/cards/${cardId}/pause`, { paused: true }, user);
ok(pause.status === 200, 'ユーザーがカードを一時停止できる');
const authPaused = await call('POST', `/api/cards/${cardId}/auth`, { pin: '1234' }, user);
ok(authPaused.status === 403 && authPaused.body.error === 'card_paused', '一時停止中は認証できない');
const verifyPaused = await call('POST', '/api/admin/cards/verify', { qr: issued.body.qr }, admin);
ok(verifyPaused.body.valid === false && verifyPaused.body.paused === true, '管理者の検証でも一時停止が分かる');
await call('POST', `/api/cards/${cardId}/pause`, { paused: false }, user);
const suspend = await call('POST', `/api/admin/cards/${cardId}/status`, { status: 'suspended' }, admin);
ok(suspend.status === 200, '管理者がカードを停止できる');
const authSusp = await call('POST', `/api/cards/${cardId}/auth`, { pin: '1234' }, user);
ok(authSusp.status === 403 && authSusp.body.error === 'card_suspended', '管理者が停止したカードは認証できない');
await call('POST', `/api/admin/cards/${cardId}/status`, { status: 'active' }, admin);

// 9. ウォレットから削除（隠す）→ 一覧から消える → 登録コードで戻る。再発行すると古いコードは使えない
const hide = await call('DELETE', `/api/cards/${cardId}`, undefined, user);
ok(hide.status === 200, 'ウォレットから削除できる');
const list2 = await call('GET', '/api/cards', undefined, user);
ok(!list2.body.cards.some((c) => c.id === cardId), '削除したカードは一覧に出ない');
const back = await call('POST', '/api/cards/claim', { code: regCode }, user);
ok(back.status === 200, '登録コードで再び登録できる（PINはそのまま）');
const regen = await call('POST', `/api/admin/cards/${cardId}/claim-code`, { claimDays: 3 }, admin);
ok(regen.status === 200 && regen.body.claim?.code, '管理者が登録コードを再発行できる');
const oldCodeUse = await call('POST', '/api/cards/claim', { code: regCode }, user);
ok(oldCodeUse.status === 400 && oldCodeUse.body.error === 'invalid_claim_code', '再発行の前のコードは使えない');
const newCodeUse = await call('POST', '/api/cards/claim', { code: regen.body.claim.code }, user);
ok(newCodeUse.status === 200, '再発行した新しいコードで登録できる');

// 10. OAuth 2.0（認可コード＋PKCE）
const cli = await call('POST', '/api/admin/oauth-clients', { name: 'テスト連携', developer: 'dev', redirectUris: ['https://app.example.com/cb'], confidential: false }, admin);
ok(cli.status === 201 && cli.body.clientId && cli.body.clientSecret === null, 'OAuthクライアントを登録できる（公開クライアント）');
ok(JSON.stringify(cli.body.scopes) === '["card:read"]', '連携の種類を指定しなければ card:read のみ許可される');
const badScopes = await call('POST', '/api/admin/oauth-clients', { name: 'x', redirectUris: ['https://a.example.com/cb'], scopes: ['nope'] }, admin);
ok(badScopes.status === 400 && badScopes.body.error === 'invalid_scopes', '存在しない連携の種類は登録できない');
const clientId = cli.body.clientId;
const redirect = 'https://app.example.com/cb';
const verifier = randomBytes(32).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
const reqInfo = await call('POST', '/api/oauth/request', { clientId, redirectUri: redirect, scope: 'card:read', state: 'st1', codeChallenge: challenge, codeChallengeMethod: 'S256' }, user);
ok(reqInfo.status === 200 && reqInfo.body.client.name === 'テスト連携' && reqInfo.body.cards.some((c) => c.id === cardId), '同意画面用の情報（アプリ名・選べるカード）が取れる');
const badRedirect = await call('POST', '/api/oauth/request', { clientId, redirectUri: 'https://evil.example/cb', scope: 'card:read' }, user);
ok(badRedirect.status === 400 && badRedirect.body.error === 'invalid_redirect_uri', '登録されていない戻り先は拒否される');
const badScope = await call('POST', '/api/oauth/request', { clientId, redirectUri: redirect, scope: 'admin:all' }, user);
ok(badScope.status === 400 && badScope.body.error === 'invalid_scope', '許可されていないスコープは拒否される');
const denied = await call('POST', '/api/oauth/authorize', { clientId, redirectUri: redirect, scope: 'card:read', state: 'st2', cardId, approve: false }, user);
ok(denied.body.redirect.includes('error=access_denied'), '「しない」で拒否の戻り先になる');
const approved = await call('POST', '/api/oauth/authorize', { clientId, redirectUri: redirect, scope: 'card:read', state: 'st1', codeChallenge: challenge, codeChallengeMethod: 'S256', cardId, approve: true }, user);
const ru = new URL(approved.body.redirect);
const code = ru.searchParams.get('code');
ok(!!code && ru.searchParams.get('state') === 'st1', '「許可する」で認可コードが戻り先に付く（stateつき）');
const tok = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code, client_id: clientId, redirect_uri: redirect, code_verifier: verifier });
ok(tok.status === 200 && tok.body.access_token && tok.body.token_type === 'Bearer', 'PKCEつきでアクセストークンに交換できる');
const approved2 = await call('POST', '/api/oauth/authorize', { clientId, redirectUri: redirect, scope: 'card:read', state: 'st3', codeChallenge: challenge, codeChallengeMethod: 'S256', cardId, approve: true }, user);
const code2 = new URL(approved2.body.redirect).searchParams.get('code');
const badVerifier = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: code2, client_id: clientId, redirect_uri: redirect, code_verifier: 'wrong-verifier-wrong-verifier-wrong-verifier' });
ok(badVerifier.body.error === 'invalid_grant', 'PKCEの検証が違うと交換できない');
const info = await call('GET', '/oauth/userinfo', undefined, tok.body.access_token);
const firstSub = info.body.sub;
ok(info.status === 200 && info.body.card.id === cardId && !!info.body.sub, 'アクセストークンでカード情報（userinfo）を取得できる');
const noTok = await call('GET', '/oauth/userinfo');
ok(noTok.status === 401, 'トークンなしのuserinfoは拒否される');
const replay = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code, client_id: clientId, redirect_uri: redirect, code_verifier: verifier });
ok(replay.body.error === 'invalid_grant', '認可コードは一度しか使えない');
const afterReplay = await call('GET', '/oauth/userinfo', undefined, tok.body.access_token);
ok(afterReplay.status === 401, '使い回された認可コードで出したトークンは無効になる');
const cons = await call('GET', '/api/consents', undefined, user);
ok(cons.body.consents.some((c) => c.appName === 'テスト連携'), '外部連携の同意が一覧に出る');
await call('DELETE', `/api/consents/${cons.body.consents[0].id}`, undefined, user);
const info2 = await call('GET', '/oauth/userinfo', undefined, tok.body.access_token);
ok(info2.status === 401, '同意を取り消すとアクセストークンも無効になる');
const revokeClient = await call('POST', `/api/admin/oauth-clients/${clientId}/revoke`, undefined, admin);
ok(revokeClient.status === 200, '管理者が連携アプリを無効化できる');
const badClient = await call('POST', '/api/oauth/request', { clientId, redirectUri: redirect, scope: 'card:read' }, user);
ok(badClient.status === 400 && badClient.body.error === 'invalid_client', '無効化したアプリは使えない');

// 10b. 本人認証する連携アプリ（card:auth）：PIN で確認 → 認可 → 認証結果を受け取る
const authCli = await call('POST', '/api/admin/oauth-clients', { name: '認証テスト', developer: 'dev', redirectUris: ['https://auth.example.com/cb'], confidential: false, scopes: ['card:auth'] }, admin);
ok(authCli.status === 201 && JSON.stringify(authCli.body.scopes) === '["card:auth"]', '本人認証用の連携アプリを登録できる');
const aId = authCli.body.clientId;
const aRedirect = 'https://auth.example.com/cb';
const v2 = randomBytes(32).toString('base64url');
const c2 = createHash('sha256').update(v2).digest('base64url');
const notAllowed = await call('POST', '/api/oauth/request', { clientId: aId, redirectUri: aRedirect, scope: 'card:read' }, user);
ok(notAllowed.status === 400 && notAllowed.body.error === 'invalid_scope', '許可されていない種類（card:read）は使えない');
const needPin = await call('POST', '/api/oauth/authorize', { clientId: aId, redirectUri: aRedirect, scope: 'card:auth', state: 'a1', codeChallenge: c2, codeChallengeMethod: 'S256', cardId, approve: true }, user);
ok(needPin.status === 403 && needPin.body.error === 'pin_required', 'PIN による本人確認なしでは認証を許可できない');
const pinOk = await call('POST', `/api/cards/${cardId}/auth`, { pin: '1234' }, user);
ok(pinOk.status === 200 && pinOk.body.token?.startsWith('PSA1.'), '同意の前にPINで本人確認できる');
const authz = await call('POST', '/api/oauth/authorize', { clientId: aId, redirectUri: aRedirect, scope: 'card:auth', state: 'a2', codeChallenge: c2, codeChallengeMethod: 'S256', cardId, approve: true, authToken: pinOk.body.token }, user);
const acode = new URL(authz.body.redirect ?? 'https://x.invalid/?').searchParams.get('code');
ok(authz.status === 200 && !!acode, 'PINの認証トークンで許可すると、認可コードが戻る');
const reuse = await call('POST', '/api/oauth/authorize', { clientId: aId, redirectUri: aRedirect, scope: 'card:auth', state: 'a3', codeChallenge: c2, codeChallengeMethod: 'S256', cardId, approve: true, authToken: pinOk.body.token }, user);
ok(reuse.status === 403 && reuse.body.error === 'auth_token_used', '認証トークンは一度しか使えない');
const atok = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: acode, client_id: aId, redirect_uri: aRedirect, code_verifier: v2 });
ok(atok.status === 200 && atok.body.scope === 'card:auth', '認証アプリもPKCEでトークンに交換できる（scope=card:auth）');
const ainfo = await call('GET', '/oauth/userinfo', undefined, atok.body.access_token);
ok(ainfo.status === 200 && ainfo.body.auth?.verified === true && !!ainfo.body.auth.verifiedAt, '認証結果（verified と確認日時）が取れる');
ok(ainfo.body.card?.id === undefined && !JSON.stringify(ainfo.body).includes(cardId), '認証アプリにはカード番号を渡さない');
await call('POST', `/api/admin/cards/${cardId}/status`, { status: 'suspended' }, admin);
const ainfo2 = await call('GET', '/oauth/userinfo', undefined, atok.body.access_token);
ok(ainfo2.status === 200 && ainfo2.body.auth?.verified === false, 'カードが停止されると認証結果は無効になる');
await call('POST', `/api/admin/cards/${cardId}/status`, { status: 'active' }, admin);
const ainfo3 = await call('GET', '/oauth/userinfo', undefined, atok.body.access_token);
ok(ainfo3.body.auth?.verified === true, 'カードを有効に戻すと認証結果も戻る');
const cons2 = await call('GET', '/api/consents', undefined, user);
ok(cons2.body.consents.some((c) => c.appName === '認証テスト' && c.scope === 'card:auth'), '本人認証の同意が一覧に出る');

// 10c. カード宛てのメッセージ（card:message）と認証許可証（card:pass）
const mcli = await call('POST', '/api/admin/oauth-clients', { name: '通知テスト', developer: 'dev', redirectUris: ['https://msg.example.com/cb'], confidential: false, scopes: ['card:message', 'card:pass'] }, admin);
ok(mcli.status === 201 && mcli.body.scopes.length === 2, 'メッセージ・認証許可証の連携アプリを登録できる');
const mId = mcli.body.clientId;
const mRedirect = 'https://msg.example.com/cb';
const v3 = randomBytes(32).toString('base64url');
const c3 = createHash('sha256').update(v3).digest('base64url');

const mAuth = await call('POST', '/api/oauth/authorize', { clientId: mId, redirectUri: mRedirect, scope: 'card:message', state: 'm1', codeChallenge: c3, codeChallengeMethod: 'S256', cardId, approve: true }, user);
ok(mAuth.status === 200, 'メッセージの連携はPINなしで同意できる');
const mTok = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: new URL(mAuth.body.redirect).searchParams.get('code'), client_id: mId, redirect_uri: mRedirect, code_verifier: v3 });
ok(mTok.status === 200 && mTok.body.scope === 'card:message', 'メッセージ用のトークンを受け取れる');
const mBearer = mTok.body.access_token;

const misCard = await call('POST', '/oauth/messages', { cardId: 'PASS-AAAAAAAAAA', kind: 'text', title: 'こんにちは' }, mBearer);
ok(misCard.status === 403 && misCard.body.error === 'card_mismatch', '同意していないカード番号には送れない');
const noMsgTok = await call('POST', '/oauth/messages', { cardId, kind: 'text', title: 'x' });
ok(noMsgTok.status === 401, 'トークンなしでは送れない');
const badKind = await call('POST', '/oauth/messages', { cardId, kind: 'video', title: 'x' }, mBearer);
ok(badKind.status === 400, '不明な種類のメッセージは拒否される');
const shortCode = await call('POST', '/oauth/messages', { cardId, kind: 'auth_code', title: '認証', code: '1' }, mBearer);
ok(shortCode.status === 400 && shortCode.body.error === 'invalid_code', '短すぎる認証コードは拒否される');
const longTtl = await call('POST', '/oauth/messages', { cardId, kind: 'auth_code', title: '認証', code: '493817', expiresIn: 9999 }, mBearer);
ok(longTtl.status === 400 && longTtl.body.error === 'invalid_expires_in', '有効期限が長すぎる認証コードは拒否される');

const sent = await call('POST', '/oauth/messages', { cardId, kind: 'auth_code', title: 'ログイン認証', body: 'このコードをアプリに入力してください', code: '493817', expiresIn: 300 }, mBearer);
ok(sent.status === 201 && sent.body.id && sent.body.expiresAt, '外部アプリからカード宛てに認証コードのメッセージを送れる');
const sentText = await call('POST', '/oauth/messages', { cardId, kind: 'text', title: 'お知らせ', body: '本文です' }, mBearer);
ok(sentText.status === 201, '本文だけのメッセージも送れる');
const wrongScope = await call('POST', '/oauth/pass/verify', { code: '000000' }, mBearer);
ok(wrongScope.status === 403 && wrongScope.body.error === 'insufficient_scope', 'メッセージ用のトークンでは認証コードを確認できない');

const inbox = await call('GET', '/api/messages', undefined, user);
const got = inbox.body.messages?.find((m) => m.id === sent.body.id);
ok(inbox.status === 200 && got && got.code === '493817' && got.expired === false && got.appName === '通知テスト', '受信箱で認証コードのメッセージが見える');
const gotText = inbox.body.messages?.find((m) => m.id === sentText.body.id);
ok(!!gotText && gotText.code === null, '本文だけのメッセージには認証コードが付かない');
const readRes = await call('POST', `/api/messages/${sent.body.id}/read`, undefined, user);
ok(readRes.status === 200, 'メッセージを既読にできる');
const inbox2 = await call('GET', '/api/messages', undefined, user);
ok(inbox2.body.messages.find((m) => m.id === sent.body.id).readAt !== null, '既読の時刻が記録される');
const readOther = await call('POST', `/api/messages/${sent.body.id}/read`, undefined, admin);
ok(readOther.status === 401, '管理者の画面からは利用者のメッセージを既読にできない');

// 同じアプリからの送信は、10分で20件まで
let sentCount = 2;
while (sentCount < 20) {
  const r = await call('POST', '/oauth/messages', { cardId, kind: 'text', title: `連続${sentCount}` }, mBearer);
  if (r.status !== 201) break;
  sentCount++;
}
const over = await call('POST', '/oauth/messages', { cardId, kind: 'text', title: '上限超え' }, mBearer);
ok(sentCount === 20 && over.status === 429 && over.body.error === 'rate_limited', '同じアプリからは10分で20件までしか送れない');

// 認証許可証：PIN で同意 → カードの認証コード（6桁）を外部アプリが確認する
const v4 = randomBytes(32).toString('base64url');
const c4 = createHash('sha256').update(v4).digest('base64url');
const pinForPass = await call('POST', `/api/cards/${cardId}/auth`, { pin: '1234' }, user);
const pAuthz = await call('POST', '/api/oauth/authorize', { clientId: mId, redirectUri: mRedirect, scope: 'card:pass', state: 'p1', codeChallenge: c4, codeChallengeMethod: 'S256', cardId, approve: true, authToken: pinForPass.body.token }, user);
ok(pAuthz.status === 200, 'PINで本人確認してから認証許可証の連携を許可できる');
const pTok = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: new URL(pAuthz.body.redirect).searchParams.get('code'), client_id: mId, redirect_uri: mRedirect, code_verifier: v4 });
ok(pTok.status === 200 && pTok.body.scope === 'card:pass', '認証許可証用のトークンを受け取れる');
const pBearer = pTok.body.access_token;

const pc = await call('GET', `/api/cards/${cardId}/pass-code`, undefined, user);
ok(pc.status === 200 && /^\d{6}$/.test(pc.body.code) && pc.body.periodSeconds === 30, '利用者はカードの認証コード（6桁・30秒ごと）を見られる');
const pv = await call('POST', '/oauth/pass/verify', { code: pc.body.code }, pBearer);
ok(pv.status === 200 && pv.body.verified === true, '外部アプリが認証コードでカードを確認できる');
const wrongCode = String((Number(pc.body.code) + 500000) % 1000000).padStart(6, '0');
const pvWrong = await call('POST', '/oauth/pass/verify', { code: wrongCode }, pBearer);
ok(pvWrong.status === 200 && pvWrong.body.verified === false, '違うコードでは確認できない');
const pvMis = await call('POST', '/oauth/pass/verify', { code: pc.body.code, cardId: 'PASS-AAAAAAAAAA' }, pBearer);
ok(pvMis.status === 403 && pvMis.body.error === 'card_mismatch', '別のカード番号を指定すると拒否される');
await call('POST', `/api/admin/cards/${cardId}/status`, { status: 'suspended' }, admin);
const pvSusp = await call('POST', '/oauth/pass/verify', { code: pc.body.code }, pBearer);
ok(pvSusp.status === 200 && pvSusp.body.verified === false, '停止されたカードは正しいコードでも確認できない');
const pcSusp = await call('GET', `/api/cards/${cardId}/pass-code`, undefined, user);
ok(pcSusp.status === 409 && pcSusp.body.error === 'card_not_usable', '停止中のカードは認証コードを表示しない');
await call('POST', `/api/admin/cards/${cardId}/status`, { status: 'active' }, admin);
const pvBack = await call('POST', '/oauth/pass/verify', { code: pc.body.code }, pBearer);
ok(pvBack.body.verified === true, 'カードを有効に戻すと確認できる');

// 誤りが続くと、一時的に確認を止める（トークンごと・5分で10回まで）
for (let i = 0; i < 9; i++) await call('POST', '/oauth/pass/verify', { code: wrongCode }, pBearer);
const pvLimited = await call('POST', '/oauth/pass/verify', { code: pc.body.code }, pBearer);
ok(pvLimited.status === 429 && pvLimited.body.error === 'rate_limited', '認証コードの誤りが続くと、一時的に確認を止める');

// 10d. 本リリースの追加分：登録の検証・安定した sub・更新トークン・取り消し・Basic 認証
const badUri = await call('POST', '/api/admin/oauth-clients', { name: '不正URL', redirectUris: ['example.com/cb'] }, admin);
ok(badUri.status === 400 && badUri.body.error === 'invalid_redirect_uri', '戻り先が不正なURLでも 500 でなく 400 で拒否される');
const badUri2 = await call('POST', '/api/admin/oauth-clients', { name: '不正URL2', redirectUris: ['https://x.example.com/cb#frag'] }, admin);
ok(badUri2.status === 400, '戻り先にフラグメントがあれば拒否される');

const v5 = randomBytes(32).toString('base64url');
const c5 = createHash('sha256').update(v5).digest('base64url');
const conf = await call('POST', '/api/admin/oauth-clients', { name: '機密テスト', redirectUris: ['https://conf.example.com/cb'], scopes: ['card:read', 'card:message'] }, admin);
ok(conf.status === 201 && conf.body.clientSecret, '機密クライアント（秘密あり）を登録できる');
const confId = conf.body.clientId;
const confSecret = conf.body.clientSecret;
const confRedirect = 'https://conf.example.com/cb';
const confAuthz = await call('POST', '/api/oauth/authorize', { clientId: confId, redirectUri: confRedirect, scope: 'card:read', state: 'c1', codeChallenge: c5, codeChallengeMethod: 'S256', cardId, approve: true }, user);
const confCode = new URL(confAuthz.body.redirect).searchParams.get('code');
// Basic 認証（client_secret_basic）でトークン交換・PKCE も確認
const basicRes = await fetch(BASE + '/oauth/token', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/x-www-form-urlencoded',
    Authorization: 'Basic ' + Buffer.from(`${confId}:${confSecret}`).toString('base64'),
  },
  body: new URLSearchParams({ grant_type: 'authorization_code', code: confCode, redirect_uri: confRedirect, code_verifier: v5 }).toString(),
});
const basicBody = await basicRes.json();
ok(basicRes.status === 200 && basicBody.refresh_token && basicBody.access_token, 'Basic 認証（秘密）でトークンを受け取れる（フォーム送信・更新トークンつき）');
const wrongSecretRes = await fetch(BASE + '/oauth/token', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ grant_type: 'authorization_code', code: 'nope', client_id: confId, client_secret: 'wrong', redirect_uri: confRedirect }).toString(),
});
ok(wrongSecretRes.status === 401 && (await wrongSecretRes.json()).error === 'invalid_client', '秘密が違うと invalid_client（401）');

// 更新トークン：取り直すと新しい更新トークンになり、古いものは再使用できない（再使用で系統ごと無効）
const refreshed = await call('POST', '/oauth/token', { grant_type: 'refresh_token', refresh_token: basicBody.refresh_token, client_id: confId, client_secret: confSecret });
ok(refreshed.status === 200 && refreshed.body.access_token && refreshed.body.refresh_token !== basicBody.refresh_token, '更新トークンでアクセストークンを取り直せる（更新トークンも替わる）');
const reuseRefresh = await call('POST', '/oauth/token', { grant_type: 'refresh_token', refresh_token: basicBody.refresh_token, client_id: confId, client_secret: confSecret });
ok(reuseRefresh.status === 400 && reuseRefresh.body.error === 'invalid_grant', '使用済みの更新トークンは再使用できない');
const afterRefreshReuse = await call('GET', '/oauth/userinfo', undefined, refreshed.body.access_token);
ok(afterRefreshReuse.status === 401, '更新トークンの再使用が見つかると、系統のアクセストークンも無効になる');

// 取り消し（RFC 7009）
const r2 = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: confCode, client_id: confId, client_secret: confSecret, redirect_uri: confRedirect, code_verifier: v5 });
ok(r2.status === 400, '認可コードは二度使えない（再使用の検出）');
const confAuthz2 = await call('POST', '/api/oauth/authorize', { clientId: confId, redirectUri: confRedirect, scope: 'card:read', state: 'c2', codeChallenge: c5, codeChallengeMethod: 'S256', cardId, approve: true }, user);
const confCode2 = new URL(confAuthz2.body.redirect).searchParams.get('code');
const confTok2 = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: confCode2, client_id: confId, client_secret: confSecret, redirect_uri: confRedirect, code_verifier: v5 });
ok(confTok2.status === 200, '同じ利用者・アプリで取り直せる');
const sub2 = (await call('GET', '/oauth/userinfo', undefined, confTok2.body.access_token)).body.sub;
const rev = await call('POST', '/oauth/revoke', { token: confTok2.body.access_token, client_id: confId, client_secret: confSecret });
ok(rev.status === 200, 'トークンを取り消せる（RFC 7009）');
const afterRev = await call('GET', '/oauth/userinfo', undefined, confTok2.body.access_token);
ok(afterRev.status === 401, '取り消したトークンは使えない');
const revOther = await call('POST', '/oauth/revoke', { token: 'unknown-token', client_id: confId, client_secret: confSecret });
ok(revOther.status === 200, '知らないトークンの取り消しも 200（存在を知らせない）');

// 利用者の sub は、アプリごとに同じ値が続く（トークンを取り直しても変わらない）
const cfTok3 = await call('POST', '/api/oauth/authorize', { clientId: confId, redirectUri: confRedirect, scope: 'card:read', state: 'c3', codeChallenge: c5, codeChallengeMethod: 'S256', cardId, approve: true }, user);
const confTok3 = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: new URL(cfTok3.body.redirect).searchParams.get('code'), client_id: confId, client_secret: confSecret, redirect_uri: confRedirect, code_verifier: v5 });
const sub3 = (await call('GET', '/oauth/userinfo', undefined, confTok3.body.access_token)).body.sub;
ok(!!sub2 && sub2 === sub3, '同じ利用者・同じアプリの sub は、取り直しても同じ値');
ok(sub2 !== firstSub, '同じ利用者でも、アプリが違えば sub は別の値');

// card:message は「カードを選ばない」同意（同意画面の情報にカード一覧を含まない）
const mReq = await call('POST', '/api/oauth/request', { clientId: confId, redirectUri: confRedirect, scope: 'card:message' }, user);
ok(mReq.status === 200 && mReq.body.needsCard === false && mReq.body.cards.length === 0, 'メッセージの同意画面はカードを選ばせない（受け取り専用）');
const mCardReq = await call('POST', '/api/oauth/request', { clientId: confId, redirectUri: confRedirect, scope: 'card:read' }, user);
ok(mCardReq.body.needsCard === true && mCardReq.body.cards.length >= 1, 'カードを読む同意ではカードを選ばせる');
const mNoCard = await call('POST', '/api/oauth/authorize', { clientId: confId, redirectUri: confRedirect, scope: 'card:message', state: 'mm', codeChallenge: c5, codeChallengeMethod: 'S256', approve: true }, user);
ok(mNoCard.status === 200 && mNoCard.body.redirect.includes('code='), 'メッセージの同意はカードIDなしで許可できる');
const mNoCardTok = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: new URL(mNoCard.body.redirect).searchParams.get('code'), client_id: confId, client_secret: confSecret, redirect_uri: confRedirect, code_verifier: v5 });
ok(mNoCardTok.status === 200 && mNoCardTok.body.scope === 'card:message' && mNoCardTok.body.refresh_token, '受け取り専用の同意のトークンを受け取れる');
const mToAny = await call('POST', '/oauth/messages', { cardId, kind: 'text', title: '受け取り専用' }, mNoCardTok.body.access_token);
ok(mToAny.status === 201, '「すべてのカード」の同意で、自分のウォレットのカードに送れる');
const mNotMine = await call('POST', '/oauth/messages', { cardId: 'PASS-BBBBBBBBBB', kind: 'text', title: 'x' }, mNoCardTok.body.access_token);
ok(mNotMine.status === 403 && mNotMine.body.error === 'card_mismatch', '「すべてのカード」の同意でも、他人のカードには送れない');

// 同意の一覧：card:message は「すべてのカード」として出る
const cons3 = await call('GET', '/api/consents', undefined, user);
ok(cons3.body.consents.some((c) => c.scope === 'card:message' && c.cardId === null), '受け取りの同意は「すべてのカード」として一覧に出る');

// カード ID だけで送る（利用者の同意なし・アプリの client_id と client_secret で認証）
const byCardNoAuth = await fetch(BASE + '/oauth/messages/by-card', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ cardId, kind: 'text', title: '秘密なし' }) });
ok(byCardNoAuth.status === 401, 'カード ID だけでは送れない（アプリの秘密が必要）');
const byCardPublic = await call('POST', '/oauth/messages/by-card', { clientId: clientId, cardId, kind: 'text', title: '公開アプリ' });
ok(byCardPublic.status === 401, '秘密のないアプリ（公開クライアント）は送れない');
const byCard = await call('POST', '/oauth/messages/by-card', { clientId: confId, clientSecret: confSecret, cardId, kind: 'auth_code', title: 'カードIDで送信', body: 'このコードを入力してください', code: '112233', expiresIn: 300 });
ok(byCard.status === 201 && byCard.body.id, 'カード ID と秘密で、利用者の同意なしに認証コードを送れる');
const byCardBad = await call('POST', '/oauth/messages/by-card', { clientId: confId, clientSecret: confSecret, cardId: 'PASS-NOPE000000', kind: 'text', title: 'x' });
ok(byCardBad.status === 404 && byCardBad.body.error === 'card_not_found', '存在しないカード ID には送れない');
const byCardBasic = await fetch(BASE + '/oauth/messages/by-card', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${confId}:${confSecret}`).toString('base64') },
  body: JSON.stringify({ cardId, kind: 'text', title: 'Basic で送信' }),
});
ok(byCardBasic.status === 201, 'Basic 認証でもカード ID 指定で送れる');

// 管理者からの送信（テキスト・HTML・認証コード）と、HTML の無害化
const adminText = await call('POST', `/api/admin/cards/${cardId}/messages`, { title: 'お知らせ', body: '管理者からの本文' }, admin);
ok(adminText.status === 201 && adminText.body.id, '管理者がカード宛てにテキストを送れる');
const adminHtml = await call('POST', `/api/admin/cards/${cardId}/messages`, {
  format: 'html',
  title: 'HTML のお知らせ',
  body: '<p onclick="x()">こんにちは <b>太字</b><script>alert(1)</script><a href="javascript:alert(1)">危険</a><a href="https://example.com/a">リンク</a><iframe src="https://evil.example"></iframe></p><style>body{display:none}</style>',
  senderName: 'サポート',
}, admin);
ok(adminHtml.status === 201, '管理者がHTMLのメッセージを送れる');
const adminCode = await call('POST', `/api/admin/cards/${cardId}/messages`, { kind: 'auth_code', title: '管理者の認証', code: '778899', expiresIn: 120 }, admin);
ok(adminCode.status === 201 && adminCode.body.expiresAt, '管理者が認証コードのメッセージを送れる');
const adminBad = await call('POST', `/api/admin/cards/${cardId}/messages`, { format: 'pdf', title: 'x' }, admin);
ok(adminBad.status === 400 && adminBad.body.error === 'invalid_format', '未対応の形式は拒否される');
const adminNoCard = await call('POST', '/api/admin/cards/PASS-NOPE000000/messages', { title: 'x' }, admin);
ok(adminNoCard.status === 404, '存在しないカードには管理者も送れない');
const adminAsUser = await call('POST', `/api/admin/cards/${cardId}/messages`, { title: 'x' }, user);
ok(adminAsUser.status === 401, '利用者の画面からは管理者の送信はできない');

const inbox3 = await call('GET', '/api/messages', undefined, user);
const htmlMsg = inbox3.body.messages.find((m) => m.id === adminHtml.body.id);
ok(htmlMsg && htmlMsg.format === 'html' && htmlMsg.senderType === 'admin' && htmlMsg.senderName === 'サポート', '受信箱で HTML の本文と送り手（管理者）が見える');
ok(htmlMsg && !/<script|<style|<iframe|onclick|javascript:/i.test(htmlMsg.body), 'HTML から script・style・iframe・on属性・javascript: が取り除かれる');
ok(htmlMsg && htmlMsg.body.includes('href="https://example.com/a"') && htmlMsg.body.includes('<b>太字</b>'), '安全なリンクと書式は残る');
const adminCodeMsg = inbox3.body.messages.find((m) => m.id === adminCode.body.id);
ok(adminCodeMsg && adminCodeMsg.code === '778899' && adminCodeMsg.senderName === '管理者', '管理者の認証コードは受信箱で見える（送り手の既定名は管理者）');
const byCardMsg = inbox3.body.messages.find((m) => m.id === byCard.body.id);
ok(byCardMsg && byCardMsg.senderType === 'app' && byCardMsg.appName === '機密テスト' && byCardMsg.code === '112233', 'カードIDで送ったメッセージもアプリ名つきで届く');

// 登録前のカードにも管理者は送れる（登録すると届いて見える）
const pendingIssue = await call('POST', '/api/admin/cards', { userId, templateId: 'default-access-pass', claimDays: 3 }, admin);
ok(pendingIssue.status === 201, '登録待ちのカードを発行できる');
const pendingMsg = await call('POST', `/api/admin/cards/${pendingIssue.body.card.id}/messages`, { title: '登録前のお知らせ' }, admin);
ok(pendingMsg.status === 201, '登録前のカードにも管理者はメッセージを送れる');

// 11. 統計と管理者の検証
const me1 = await call('GET', '/api/auth/me', undefined, user);
ok(me1.body.user.authSuccessCount >= 1 && me1.body.user.cardCount >= 1, '統計（カード数・認証成功回数）が返る');
const verify = await call('POST', '/api/admin/cards/verify', { qr: issued.body.qr }, admin);
ok(verify.body.valid === true, '管理者がQRを検証できる（有効）');

// 12. パスワード変更（古いパスワードは使えなくなる）
const pw = await call('POST', '/api/auth/password', { currentPassword: 'wrong-pass', newPassword: 'new-password-1' }, user);
ok(pw.status === 403, '現在のパスワードが違うと変更できない');
const pwOk = await call('POST', '/api/auth/password', { currentPassword: password, newPassword: 'new-password-1' }, user);
ok(pwOk.status === 200, 'パスワードを変更できる');
const oldLogin = await call('POST', '/api/auth/login', { userId, password });
ok(oldLogin.status === 401, '古いパスワードではログインできない');
const newLogin = await call('POST', '/api/auth/login', { userId, password: 'new-password-1' });
ok(newLogin.status === 200, '新しいパスワードでログインできる');

// 13. ログアウト後はトークンが使えない
await call('POST', '/api/auth/logout', undefined, newLogin.body.token);
const afterLogout = await call('GET', '/api/cards', undefined, newLogin.body.token);
ok(afterLogout.status === 401, 'ログアウト後のトークンは使えない');

console.log(failures === 0 ? '\nALL PASSED' : `\n${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);
