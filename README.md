# persol-api（Cloudflare Workers + D1）

構成: `フロント(Render)` → `Apps Script(proxy, 秘密鍵保持)` → `Workers(API)` → `D1`

## 1. 初期セットアップ

```bash
npm install
npx wrangler login
npx wrangler d1 create persol-db        # 表示された database_id を wrangler.toml に貼る
npm run db:init:remote                  # スキーマ作成
```

秘密情報を設定（同じ `API_SECRET` を Apps Script にも設定します）:

```bash
openssl rand -hex 32                    # API_SECRET の候補
npx wrangler secret put API_SECRET
npx wrangler secret put QR_SIGNING_KEY  # 別のランダム値
```

管理者アカウントを作成:

```bash
npx wrangler d1 execute persol-db --remote \
  --command "$(node scripts/create-admin-sql.mjs admin 'ここに12文字以上のパスワード')"
```

デプロイ:

```bash
npm run deploy     # 表示された https://persol-api.<account>.workers.dev を控える
```

## 2. Apps Script の設定

1. script.google.com で新規プロジェクトを作成し、`apps-script/Code.gs` の内容を貼り付け
2. プロジェクトの設定 → スクリプトプロパティに以下を追加
   - `API_SECRET` … Workers と同じ値
   - `WORKER_BASE_URL` … `https://persol-api.<account>.workers.dev`
3. デプロイ → 新しいデプロイ → 種類「ウェブアプリ」
   - 次のユーザーとして実行: 自分
   - アクセスできるユーザー: 全員
4. 発行された `/exec` の URL をフロントの `VITE_PERSOL_PROXY_URL` に設定

コードを変更したら「デプロイを管理」から新しいバージョンを必ず発行してください。

## 3. 署名の仕様（Apps Script ⇄ Workers）

| ヘッダー | 内容 |
|---|---|
| `X-Persol-Ts` | Unix 秒（10桁）。許容差は `SIGNATURE_WINDOW_SECONDS`（既定60秒） |
| `X-Persol-Nonce` | 毎回のランダム値（16〜64文字の英数字）。一度しか使えない |
| `X-Persol-Sig` | `HMAC-SHA256(API_SECRET, ts + "\n" + nonce + "\n" + METHOD + "\n" + path + "\n" + sha256(body))` の hex |

秘密鍵そのものは通信に載りません。署名は毎回変わり、同じ署名は再利用できません。

## 4. API 一覧

| メソッド | パス | 認証 | 内容 |
|---|---|---|---|
| POST | `/api/auth/register` | なし | `{userId, password, authKey}` で新規登録（ログイン済みトークンを返す） |
| POST | `/api/auth/login` | なし | `{userId, password}` → `{token}` |
| POST | `/api/auth/logout` | user | セッション破棄 |
| GET | `/api/auth/me` | user | 自分の情報 |
| GET | `/api/cards` | user | 自分の発行済みカード（デザイン・QRトークン付き） |
| POST | `/api/admin/login` | なし | `{adminId, password}` → `{token}` |
| GET / POST | `/api/admin/auth-keys` | admin | 認証キーの一覧 / 発行（平文は発行時のみ返す） |
| POST | `/api/admin/auth-keys/:id/revoke` | admin | 認証キーの無効化 |
| GET / POST | `/api/admin/templates` | admin | カードデザインの一覧 / 作成 |
| PUT | `/api/admin/templates/:id` | admin | デザイン更新（発行済みカードには影響しない） |
| GET | `/api/admin/users` | admin | ユーザー一覧 |
| POST | `/api/admin/users/:userId/status` | admin | `{disabled: true/false}` |
| GET / POST | `/api/admin/cards` | admin | 発行カード一覧 / `{userId, templateId, expiresAt?}` で発行 |
| POST | `/api/admin/cards/verify` | admin | `{qr}` を検証 |
| POST | `/api/admin/cards/:id/status` | admin | `{status: active｜suspended｜revoked}` |

認証キーの形式: `PSK-XXXX-XXXX-XXXX-XXXX`（大文字小文字・ハイフン有無は問いません）

## 5. テンプレートのデザイン項目（推奨キー、JSON は自由に追加可能）

```json
{
  "title": "アクセス許可証",
  "company": "sennin_sugar",
  "overview": "本証は…",
  "rules": "・本証は…",
  "contact": "MAIL: …",
  "issuerInfo": "…",
  "issueDate": "2026/12/16",
  "bgColor": "#1c1b1f",
  "textColor": "#ffffff",
  "accentColor": "#d0bcff",
  "logoUrl": "https://…"
}
```

## 6. ローカル確認

```bash
cp .dev.vars.example .dev.vars
npm run db:init:local
npm run dev                                       # http://127.0.0.1:8787
API_SECRET=dev-api-secret-change-me node scripts/sign.mjs POST /api/auth/login '{"userId":"x","password":"y"}'
```

出力された curl を実行すると、署名の確認ができます。

## 7. 注意事項

- `PBKDF2_ITERATIONS` は Workers の上限 100000 を超えると失敗します。
- カード表面の QR（`PSQ2:…`）は見た目と管理者の検証用です。登録には使いません（v3）。
- 管理画面の認証（TOTP など）と、管理API の IP 制限（Cloudflare Access 等）は次の段階で追加することを推奨します。
- 既存 persol アプリの localStorage データは移行されません。

---

## v2：ウォレット・PIN・外部連携（追加分）

### 追加した API（すべて Apps Script 経由・署名付き）

| 区分 | メソッド | パス | 内容 |
|---|---|---|---|
| ユーザー | GET | `/api/auth/me` | ユーザーID・登録日・カード数・認証成功回数 |
| ユーザー | POST | `/api/auth/password` | パスワード変更（ほかの端末のログインは取り消し） |
| カード | GET | `/api/cards` | ウォレットのカード一覧（HTMLデザイン・QR・状態を含む） |
| カード | GET | `/api/cards/:id` | カード詳細（認証失敗回数・ロック解除時刻） |
| カード | POST | `/api/cards/claim` | `{code}` の登録コードで、自分のカードをウォレットへ登録（v3。QRは使わない） |
| カード | PUT | `/api/cards/:id/pin` | PINの設定（変更は現在のPIN `currentPin` が必要） |
| カード | POST | `/api/cards/:id/auth` | 本人認証（PIN照合。3回連続失敗で15分ロック） |
| カード | POST | `/api/cards/:id/pause` | 一時停止・再開（ユーザー操作） |
| カード | DELETE | `/api/cards/:id` | ウォレットから削除（登録コードがあれば再登録できる） |
| 外部連携 | GET | `/api/consents` | 許可した外部連携の一覧（連携の種類つき） |
| 外部連携 | DELETE | `/api/consents/:id` | 外部連携の取り消し（トークンも無効） |
| 管理者 | POST | `/api/admin/templates` / `PUT /:id` | HTMLデザインの登録・更新（`design.html` 必須） |
| 管理者 | POST | `/api/admin/cards/:id/unlock` | PINロックの解除 |
| 管理者 | POST | `/api/admin/cards/:id/claim-code` | 登録コードの再発行（v3）。`{claimDays?}`（1〜90日、既定7） |

- 認証の成功トークン（`PSA1.`）は短時間だけ有効です。QRトークン（`PSQ1.`）とは接頭辞で区別します。
- カードのデザインは発行時点の内容を保存します（テンプレートを後から変えても、発行済みカードは変わりません）。

### 既存DBの更新

```bash
npx wrangler d1 execute persol-db --remote --file=./migrations/0002_wallet_pin_oauth.sql
```

新規インストールは `schema.sql` を使います（既定のデザイン「アクセス許可証（標準）」も入ります）。

### 結合テスト

```bash
npx wrangler dev --local --port 8787      # 別ターミナル
API_SECRET=... node scripts/e2e-test.mjs  # 全機能の流れを確認（ALL PASSED で成功）
```

### OAuth 2.0（外部アプリ連携）

- 方式：認可コード＋PKCE（S256）。スコープは `card:read`（カード情報）と `card:auth`（本人確認。v3）。
- 連携アプリは管理画面（連携アプリ）で登録します。許可する種類（スコープ）と戻り先（redirect_uri）は登録値と完全一致したものだけ使えます。
- 公開エンドポイント（署名なし。`/oauth/` 配下）：
  - `POST /oauth/token`：認可コードをアクセストークンに交換（client_secret、または PKCE の code_verifier）
  - `GET /oauth/userinfo`：`Authorization: Bearer <アクセストークン>` でカード情報を取得
- ユーザー側（Apps Script 経由）：`POST /api/oauth/request`（同意画面の情報）、`POST /api/oauth/authorize`（許可／しない）
- 管理者：`POST /api/admin/oauth-clients`（登録・秘密は一度だけ表示）、`GET` 一覧、`POST /:clientId/revoke`（無効化）

### カードのQRとカード番号

- カード番号は `PASS-` ＋ ランダムな10文字（推測されない）。
- カード表面のQRは `PSQ2:<カード番号>:<署名16桁>`。登録には使わず、見た目と管理者の検証（`/api/admin/cards/verify`）に使います。

---

## v3：登録コード（QR読み取りの廃止）と、本人認証する連携アプリ

### 変更の要点

- **カードの登録は「登録コード」で行う。** 管理者がカードを発行すると `CLM-XXXX-XXXX-XXXX-XXXX` 形式のコードが作られ、発行画面に一度だけ表示されます。利用者は、そのコードか登録URL（`https://<利用者画面>/register?code=…`）を外部アプリ（メールなど）で受け取り、登録します。
- 発行直後のカードは利用者のウォレットに入りません。登録コードで登録して初めて表示されます。
- 登録コードは期限内（既定7日。発行時に1〜90日で指定可）なら何度でも使えます。ウォレットから外したカードを戻すときも同じコードを使えます。持ち主のアカウントでなければ使えません。
- 管理者は、コードを忘れた・期限切れの時に「登録コードを再発行」できます（古いコードはすぐ使えなくなります）。
- **連携アプリの種類（スコープ）が2つになりました。**
  - `card:read`：カード情報（認証番号・発行会社・有効期限・状態）を読む（従来どおり）
  - `card:auth`：利用者が**カードのPINで本人確認**し、その結果（確認日時・カードが今も利用できるか）を渡す（新規）
- 連携アプリは管理画面で登録するとき、許可する種類を選びます（既定は `card:read`）。

### 既存DBの更新

```bash
npx wrangler d1 execute persol-db --remote --file=./migrations/0003_claim_code_auth_apps.sql
```

新規インストールは `schema.sql` を使います。

### Apps Script の再デプロイ（必須）

`apps-script/Code.gs` は `/oauth/` のパスも通すように変更しました（利用者画面の連携の戻り先でトークン交換に使うため）。コードを貼り替えたら「デプロイを管理」から新しいバージョンを発行してください。

### 本人認証する連携アプリの流れ（OAuth 2.0 の認可コード＋PKCE）

1. 連携アプリが、利用者を次のURLへ案内します（`scope=card:auth`、PKCE の `code_challenge` を付ける）。
   `https://<利用者画面>/oauth/authorize?client_id=…&redirect_uri=…&scope=card:auth&state=…&code_challenge=…&code_challenge_method=S256`
2. 利用者が使うカードを選び、「PINで本人確認して許可」を押します。PINが合えば、連携が完了し、戻り先へ `code` と `state` が付いて戻ります。
3. 連携アプリがサーバーから `POST /oauth/token`（`grant_type=authorization_code`、`code`、`client_id`、`redirect_uri`、`code_verifier`）を呼び、アクセストークンを受け取ります（`scope` は `card:auth`）。
4. `GET /oauth/userinfo`（`Authorization: Bearer <アクセストークン>`）で結果を受け取ります。

```json
{
  "sub": "…（アプリごとの識別子）",
  "scope": "card:auth",
  "auth": { "verified": true, "method": "pin", "verifiedAt": 1765843200 },
  "card": { "title": "アクセス許可証", "company": "…", "status": "active", "expired": false }
}
```

- PINは、利用者の画面で入力されます。連携アプリには PIN もカード番号も渡りません。
- 本人確認は、同意のたびに行われます（認証トークン `PSA1.` は5分有効で、一度しか使えません）。
- `verified` は、確認後にカードが停止・失効・期限切れ・一時停止・ウォレットから削除されると `false` になります。連携アプリは認証のたびに `userinfo` を見てください。
- 利用者は「設定 → 外部連携」からいつでも取り消せます（取り消すと、そのアプリのトークンも無効になります）。

### テスト

```bash
npx wrangler dev --local --port 8787      # 別ターミナル
API_SECRET=... node scripts/e2e-test.mjs  # ALL PASSED で成功
```

---

## v4：カード宛てのメッセージ・認証許可証（認証コード）

### 連携の種類（スコープ）

| 種類 | 何ができるか | 同意の時に PIN |
|---|---|---|
| `card:read` | カード情報を読む | 不要 |
| `card:auth` | 本人確認の結果（確認日時）を受け取る | 必要 |
| `card:pass` | カードの認証コード（6桁）を確認する（認証許可証） | 必要 |
| `card:message` | カード宛てにメッセージ（認証コードなど）を送る | 不要 |

### メッセージを送る（card:message）

同意したカード番号に対してだけ送れます（別のカード番号は `card_mismatch`）。

```http
POST /oauth/messages
Authorization: Bearer <アクセストークン>
Content-Type: application/json

{
  "cardId": "PASS-XXXXXXXXXX",
  "kind": "auth_code",
  "title": "ログイン認証",
  "body": "このコードをアプリに入力してください",
  "code": "493817",
  "expiresIn": 300
}
```

- `kind` は `text`（本文だけ）か `auth_code`（認証コード付き）。`code` は英数字4〜10文字、`expiresIn` は60〜900秒（既定300）。
- 応答は `201 {id, createdAt, expiresAt}`。利用者の「認証」画面の受信メッセージに届きます。
- 同じアプリ・同じカードへは10分で20件まで（超えると `429 rate_limited`）。

### 認証許可証として確認する（card:pass）

利用者のカードには、30秒ごとに変わる6桁の認証コードが表示されます（カード情報の画面）。外部アプリは、利用者にそのコードを入力してもらい、次の API で確認します。

```http
POST /oauth/pass/verify
Authorization: Bearer <アクセストークン>
Content-Type: application/json

{ "code": "493817" }
```

```json
{ "verified": true }
```

- `verified` は、コードが正しく、かつカードが今も利用できる（有効・期限内・一時停止でない・PIN設定済み・ウォレットにある）時だけ `true`。
- 前後約90秒の誤差を許します。
- 誤ったコードが、トークンごとに5分で10回を超えると `429 rate_limited`。
- 認証コードは、カードの持ち主が同意したアプリだけが確認できます（トークンが同意に紐づくため）。

### 利用者側（参考・Apps Script 経由）

| メソッド | パス | 内容 |
|---|---|---|
| GET | `/api/messages` | 受信箱（新しい順・最大100件。認証コードは期限内だけ） |
| POST | `/api/messages/:id/read` | 既読にする |
| GET | `/api/cards/:id/pass-code` | カードの認証コード（6桁・次に変わる時刻） |

### 注意

- 認証コードは保存していません。カードごとの鍵（秘密鍵とカード番号から導出）で、その時刻のコードを計算します。秘密鍵（`QR_SIGNING_KEY`）を変えると、すべての認証コードが変わります。
- 既存の連携アプリは、そのまま従来どおり使えます。新しい種類（例：`card:pass`）を使うアプリは、管理画面で新しく登録してください（登録後に許可する種類は変更できません）。
- 0004 マイグレーションの適用が必要です：`npx wrangler d1 execute persol-db --remote --file=./migrations/0004_messages_and_pass.sql`
- 認証コードの計算は、外部アプリの認証アプリ（TOTP 標準）とは互換性がありません（HMAC-SHA256・30秒・6桁の独自方式）。

---

## v5：管理者からのメッセージ・HTML・カードIDだけで送る・受け取り専用の連携・OAuth の強化

詳しい送り方は **`mailguide.md`** を見てください。受信箱（`ui/inbox/index.html`）は Material Design 3 に沿った参照実装です。

### 変更の要点

- **管理者からメッセージを送れるようになった。** `POST /api/admin/cards/:id/messages`。テキスト（`format: text`）でも HTML（`format: html`）でも、認証コード（`kind: auth_code`）でも送れます。登録前のカードにも送れます。
- **HTML メッセージ。** 保存時に許可リスト方式で無害化します（script・style・iframe・on* 属性・javascript: の link は除去）。表示は sandbox 付きの iframe で行ってください。
- **カードIDだけで送れる（利用者の同意なし）。** `POST /oauth/messages/by-card`。カードIDは印刷されて見えるため、**アプリの `client_id` と `client_secret` も必要**にしています（カードIDだけでは誰でも送れてしまうため）。
- **受け取り専用の同意（card:message）。** 同意画面はカードを選ばせません（`POST /api/oauth/request` が `needsCard: false` を返す）。同意したら、利用者のウォレットのどのカード宛てにも送れます。一覧では「すべてのカード」と表示されます（`cardId: null`）。
- **外部アプリ登録の 500 エラーを修正。** 戻り先（redirect_uri）が URL として不正だと、`new URL()` の例外で 500 になっていました。今は `400 invalid_redirect_uri` を返します。
- **OAuth 2.0 の強化。**
  - `userinfo` の `sub` を「利用者 × アプリ」で安定した値にした（以前はトークンごとに変わっていた）。
  - 更新トークン（`grant_type=refresh_token`）。使うたびに替わり、再使用されたら系統（同じ認可コードから出たもの）を全部無効にします。PIN が必要な種類（card:auth・card:pass）は更新トークンを出しません（確認のたびに PIN を求めるため）。
  - 認可コードの再使用は、そのコードから出したトークンだけを無効にします（RFC 6749 4.1.2）。
  - 取り消し（`POST /oauth/revoke`、RFC 7009）。
  - クライアント認証に Basic 認証（`client_secret_basic`）を追加。本文の `client_id`・`client_secret` も従来どおり使えます。
  - 受信箱の一覧に送り手の種類（`senderType`）・表示名（`senderName`）・形式（`format`）を追加。`appName` は互換のため残しています。

### API の追加・変更

| 区分 | メソッド | パス | 内容 |
|---|---|---|---|
| 管理者 | POST | `/api/admin/cards/:id/messages` | 管理者からのメッセージ（テキスト・HTML・認証コード） |
| 外部 | POST | `/oauth/messages/by-card` | カードIDと `client_id`・`client_secret` で送る（同意なし） |
| 外部 | POST | `/oauth/token` | `refresh_token` の種類を追加。Basic 認証に対応 |
| 外部 | POST | `/oauth/revoke` | トークンを取り消す（RFC 7009） |
| 外部 | GET | `/oauth/userinfo` | `sub` が安定した値に。card:message のときは `card` を返さない |
| 外部 | POST | `/oauth/messages` | 同意が「すべてのカード」なら、ウォレットのどのカードにも送れる |
| 利用者 | POST | `/api/oauth/request` | `needsCard`・`requiresPin` を追加。card:message は `cards: []` |

### 既存DBの更新（必須）

```bash
npx wrangler d1 execute persol-db --remote --file=./migrations/0005_admin_html_messages_oauth.sql
```

0004 まで適用済みであることが前提です。同意・メッセージ・トークンは残ります（テーブルを作り直して移します）。新規インストールは `schema.sql` を使います。

### Apps Script

`apps-script/Code.gs` は変更していません（`/api/` と `/oauth/` の中継はそのまま使えます）。再デプロイは不要です。

### 注意

- `messages` と `consents` を作り直すため、マイグレーションの実行中は短時間、書き込みを止めてください。
- 既存の連携アプリは、そのまま使えます。`card:message` で「カード番号つきの同意」をしていた利用者も、従来どおり送れます。
- 受信箱（`ui/inbox/index.html`）の `PROXY_URL` を、ご自分の Apps Script の URL に変えてください。
