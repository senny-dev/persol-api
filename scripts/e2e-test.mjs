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

// 5. カード発行（既定テンプレート）→ ユーザーの一覧に出る
const issued = await call('POST', '/api/admin/cards', { userId, templateId: 'default-access-pass', expiresAt: 4102444800 }, admin);
ok(issued.status === 201 && issued.body.qr?.startsWith('PSQ2:'), '管理者がカードを発行できる（QR付き）');
const cardId = issued.body.card.id;
const list1 = await call('GET', '/api/cards', undefined, user);
const mine = list1.body.cards.find((c) => c.id === cardId);
ok(!!mine && mine.design.html.includes('ACCESS PASS') && mine.hasPin === false, 'ユーザーがカード一覧（HTML デザイン込み）を取得できる');
ok(/^PASS-[A-HJ-KM-NP-Z2-9]{10}$/.test(cardId), 'カード番号は推測できないランダムな形式');
ok(issued.body.qr.startsWith('PSQ2:') && issued.body.qr.length < 60, 'QRは短い形式（読み取りやすい）');

// 6. QR での登録（claim）：自分のカードは成功、他人のカードは拒否
const otherKey = await call('POST', '/api/admin/auth-keys', { note: 'other', maxUses: 1 }, admin);
const other = await call('POST', '/api/auth/register', { userId: `o${uid}`, password, authKey: otherKey.body.authKey });
const otherIssued = await call('POST', '/api/admin/cards', { userId: `o${uid}`, templateId: 'default-access-pass' }, admin);
const claimOther = await call('POST', '/api/cards/claim', { qr: otherIssued.body.qr }, user);
ok(claimOther.status === 403 && claimOther.body.error === 'card_not_owned', '他人のカードは登録（claim）できない' + (claimOther.status === 403 ? '' : ' :: ' + JSON.stringify(claimOther.body) + ' issued=' + JSON.stringify(otherIssued.body).slice(0,200)));
const claimBad = await call('POST', '/api/cards/claim', { qr: 'PSQ1.broken.sig' }, user);
ok(claimBad.status === 400 && claimBad.body.error === 'invalid_qr', '不正なQRは拒否される');
const claimOwn = await call('POST', '/api/cards/claim', { qr: issued.body.qr }, user);
ok(claimOwn.status === 200 && claimOwn.body.card.id === cardId, '自分のカードはQRで登録できる');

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

// 9. ウォレットから削除（隠す）→ 一覧から消える → QRで戻る
const hide = await call('DELETE', `/api/cards/${cardId}`, undefined, user);
ok(hide.status === 200, 'ウォレットから削除できる');
const list2 = await call('GET', '/api/cards', undefined, user);
ok(!list2.body.cards.some((c) => c.id === cardId), '削除したカードは一覧に出ない');
const back = await call('POST', '/api/cards/claim', { qr: issued.body.qr }, user);
ok(back.status === 200, 'QRの読み取りで再び登録できる（PINはそのまま）');

// 10. OAuth 2.0（認可コード＋PKCE）
const cli = await call('POST', '/api/admin/oauth-clients', { name: 'テスト連携', developer: 'dev', redirectUris: ['https://app.example.com/cb'], confidential: false }, admin);
ok(cli.status === 201 && cli.body.clientId && cli.body.clientSecret === null, 'OAuthクライアントを登録できる（公開クライアント）');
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
const replay = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code, client_id: clientId, redirect_uri: redirect, code_verifier: verifier });
ok(replay.body.error === 'invalid_grant', '認可コードは一度しか使えない');
const approved2 = await call('POST', '/api/oauth/authorize', { clientId, redirectUri: redirect, scope: 'card:read', state: 'st3', codeChallenge: challenge, codeChallengeMethod: 'S256', cardId, approve: true }, user);
const code2 = new URL(approved2.body.redirect).searchParams.get('code');
const badVerifier = await call('POST', '/oauth/token', { grant_type: 'authorization_code', code: code2, client_id: clientId, redirect_uri: redirect, code_verifier: 'wrong-verifier-wrong-verifier-wrong-verifier' });
ok(badVerifier.body.error === 'invalid_grant', 'PKCEの検証が違うと交換できない');
const info = await call('GET', '/oauth/userinfo', undefined, tok.body.access_token);
ok(info.status === 200 && info.body.card.id === cardId && !!info.body.sub, 'アクセストークンでカード情報（userinfo）を取得できる');
const noTok = await call('GET', '/oauth/userinfo');
ok(noTok.status === 401, 'トークンなしのuserinfoは拒否される');
const cons = await call('GET', '/api/consents', undefined, user);
ok(cons.body.consents.some((c) => c.appName === 'テスト連携'), '外部連携の同意が一覧に出る');
await call('DELETE', `/api/consents/${cons.body.consents[0].id}`, undefined, user);
const info2 = await call('GET', '/oauth/userinfo', undefined, tok.body.access_token);
ok(info2.status === 401, '同意を取り消すとアクセストークンも無効になる');
const revokeClient = await call('POST', `/api/admin/oauth-clients/${clientId}/revoke`, undefined, admin);
ok(revokeClient.status === 200, '管理者が連携アプリを無効化できる');
const badClient = await call('POST', '/api/oauth/request', { clientId, redirectUri: redirect, scope: 'card:read' }, user);
ok(badClient.status === 400 && badClient.body.error === 'invalid_client', '無効化したアプリは使えない');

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
