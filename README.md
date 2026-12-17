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
- QRの中身は `PSQ1.…` の署名付きトークンです。既存アプリの `id` 形式 QR とは互換性がありません。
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
| カード | POST | `/api/cards/claim` | QRを読み取り、自分のカードをウォレットへ登録 |
| カード | PUT | `/api/cards/:id/pin` | PINの設定（変更は現在のPIN `currentPin` が必要） |
| カード | POST | `/api/cards/:id/auth` | 本人認証（PIN照合。3回連続失敗で15分ロック） |
| カード | POST | `/api/cards/:id/pause` | 一時停止・再開（ユーザー操作） |
| カード | DELETE | `/api/cards/:id` | ウォレットから削除（再登録はQRで可能） |
| 外部連携 | GET | `/api/consents` | 許可した外部連携の一覧 |
| 外部連携 | DELETE | `/api/consents/:id` | 外部連携の取り消し（トークンも無効） |
| 管理者 | POST | `/api/admin/templates` / `PUT /:id` | HTMLデザインの登録・更新（`design.html` 必須） |
| 管理者 | POST | `/api/admin/cards/:id/unlock` | PINロックの解除 |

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

- 方式：認可コード＋PKCE（S256）。スコープは `card:read` のみ。
- 連携アプリは管理画面（連携アプリ）で登録します。戻り先（redirect_uri）は登録値と完全一致したものだけ使えます。
- 公開エンドポイント（署名なし。`/oauth/` 配下）：
  - `POST /oauth/token`：認可コードをアクセストークンに交換（client_secret、または PKCE の code_verifier）
  - `GET /oauth/userinfo`：`Authorization: Bearer <アクセストークン>` でカード情報を取得
- ユーザー側（Apps Script 経由）：`POST /api/oauth/request`（同意画面の情報）、`POST /api/oauth/authorize`（許可／しない）
- 管理者：`POST /api/admin/oauth-clients`（登録・秘密は一度だけ表示）、`GET` 一覧、`POST /:clientId/revoke`（無効化）

### カードのQRとカード番号

- カード番号は `PASS-` ＋ ランダムな10文字（推測されない）。
- QRは `PSQ2:<カード番号>:<署名16桁>` の短い形式（読み取りやすさのため）。
