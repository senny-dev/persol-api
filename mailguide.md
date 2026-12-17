# メッセージ（認証メッセージ）の送り方ガイド

カードの受信箱（利用者の「受信箱」画面）へ、テキスト・HTML・認証コードのメッセージを送る方法をまとめます。
送り方は3通りあります。どれも、送られたメッセージは利用者の受信箱に届きます。

| 送り手 | 必要なもの | 利用者の同意 | 向いている場面 |
|---|---|---|---|
| 管理者 | 管理者ログイン | 不要 | お知らせ・案内・管理者からの認証コード |
| 連携アプリ（カードIDで送る） | アプリの `client_id` と `client_secret` とカードID | 不要 | サーバーからのログイン認証コード（推奨） |
| 連携アプリ（利用者の同意を経て送る） | アクセストークン（`card:message`） | 必要（受け取りの同意） | 利用者が「受け取る」と決めたアプリ |

> **カードIDについて**：カードIDは、カードの表面（「ID：PASS-…」）に印刷されるため、秘密ではありません。
> そのため、**カードIDだけでは送れません**。カードIDを指定して送る場合は、必ずアプリの `client_secret` も必要です。

---

## 1. 送るメッセージの中身

| 項目 | 必須 | 内容 |
|---|---|---|
| `title` | ○ | 件名（1〜60 文字） |
| `body` | | 本文。`format` が `text` なら 1000 文字まで、`html` なら 20000 文字まで |
| `kind` | | `text`（既定・本文だけ）／`auth_code`（認証コード付き） |
| `format` | | `text`（既定・文字として表示）／`html`（HTML として表示。下の「HTML」を参照） |
| `code` | `auth_code` のとき○ | 認証コード。英数字 4〜10 文字 |
| `expiresIn` | | 認証コードの有効秒数。60〜900 秒（既定 300 秒） |
| `senderName` | | 管理者からの送信のときだけ。送り手の表示名（1〜40 文字・既定「管理者」） |

応答は `201 { "id": "…", "createdAt": 1765843200, "expiresAt": 1765843500 }`（`expiresAt` は認証コードのときだけ）。

---

## 2. 管理者から送る

管理者の画面（または管理者のAPI）から、カードIDを指定して送ります。カードを登録する前（登録コードを渡す前）でも送れます。
利用者がそのカードを登録すると、受信箱に届いて見えるようになります。

```
POST /api/admin/cards/PASS-XXXXXXXXXX/messages
Authorization: Bearer <管理者のトークン>
Content-Type: application/json

{
  "kind": "auth_code",
  "title": "管理者からの認証",
  "body": "この番号を管理画面の入力欄に入れてください。",
  "code": "493817",
  "expiresIn": 300,
  "senderName": "サポート"
}
```

- 管理者の API は `/api/` のパスなので、Apps Script（プロキシ）経由で署名して呼びます（README の「署名の仕様」を参照）。
- 送り手の表示名（`senderName`）を省略すると「管理者」になります。

---

## 3. 連携アプリから送る（カードIDと秘密で送る）

利用者の同意は不要です。アプリはサーバーの中から、`client_id`・`client_secret`・カードIDを使って送ります。
アプリは**機密クライアント**（登録時に秘密を発行したもの）で、`card:message` の種類が許可されている必要があります。

```
POST /oauth/messages/by-card
Content-Type: application/json

{
  "clientId": "cli_xxxxxxxxxxxxxxxx",
  "clientSecret": "（登録時に一度だけ表示された秘密）",
  "cardId": "PASS-XXXXXXXXXX",
  "kind": "auth_code",
  "title": "ログイン認証",
  "body": "このコードをアプリの入力欄に入れてください。",
  "code": "493817",
  "expiresIn": 300
}
```

秘密は Basic 認証（`Authorization: Basic base64(client_id:client_secret)`）でも渡せます。その場合、本文には `cardId` などだけを入れます。

### curl の例

```bash
curl -X POST https://persol-api.<account>.workers.dev/oauth/messages/by-card \
  -H "Content-Type: application/json" \
  -d '{"clientId":"cli_xxx","clientSecret":"xxx","cardId":"PASS-XXXXXXXXXX",
       "kind":"auth_code","title":"ログイン認証","code":"493817","expiresIn":300}'
```

### Apps Script / サーバーの例（TypeScript）

```ts
// 秘密（client_secret）はサーバー側だけに置く。フロントに出さない
async function sendAuthCode(cardId: string, code: string): Promise<void> {
  const res = await fetch(`${WORKER_BASE_URL}/oauth/messages/by-card`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      cardId,
      kind: 'auth_code',
      title: 'ログイン認証',
      body: 'このコードをアプリの入力欄に入れてください。',
      code,
      expiresIn: 300,
    }),
  });
  if (res.status !== 201) throw new Error(`send failed: ${res.status} ${await res.text()}`);
}
```

---

## 4. 連携アプリから送る（利用者の同意を経て送る）

利用者が「このアプリからのメッセージを受け取る」に同意すると、アクセストークンが届きます。
この同意は**カードを選びません**（「どのカードで」は聞かず、受け取りだけを確認します）。利用者のウォレットにある、どのカード宛てにも送れます。

1. 同意画面：`POST /api/oauth/request` の `needsCard` が `false` のとき、カード選択は出さない
2. 同意：`POST /api/oauth/authorize`（`scope=card:message`・PKCE 付き）→ 認可コード
3. トークン交換：`POST /oauth/token`（`grant_type=authorization_code`）→ `access_token` と `refresh_token`
4. 送信：`POST /oauth/messages`（`Authorization: Bearer <access_token>`、本文は 1 と同じ）
5. 期限切れ：`POST /oauth/token`（`grant_type=refresh_token`）で取り直す

同意したアプリでも、送れるのは**利用者のウォレットにあるカード**だけです（他人のカードには送れません）。

---

## 5. 認証コードの運用（推奨の流れ）

1. 利用者がアプリでログインを始める
2. アプリがカードIDを使って認証コードを送る（3 の方法）
3. 利用者は受信箱で、残り時間つきの認証コードを確認し、アプリに入力する
4. アプリは入力された値とサーバーの記録を照合する

注意点：

- 認証コードは `expiresIn` の秒数が過ぎると、受信箱からも表示されなくなります（送った内容は残ります）。
- 同じ認証コードを使い回さないでください。毎回、新しいコードを作って送ります。
- 認証コードの入力は、送信先と同じ利用者本人が行う前提です。アプリは、コードの内容を画面に出さないでください。

---

## 6. HTML メッセージ

`format` を `html` にすると、本文を HTML として保存・表示します。保存の前に、サーバーが次のように無害化します。

- **残すタグ**：`p` `br` `div` `span` `b` `strong` `i` `em` `u` `s` `small` `h1`〜`h4` `ul` `ol` `li` `a` `table` `thead` `tbody` `tr` `th` `td` `code` `pre` `blockquote` `hr`
- **残す属性**：`a` の `href`（`https://`・`http://`・`mailto:` だけ）、`td` と `th` の `colspan` と `rowspan`（数字だけ）
- **外す**：`script` `style` `iframe` `object` `img` `form` などのタグ（中身の文字は残すが、`script` `style` などは中身ごと捨てる）、`style` 属性、`class` 属性、`on*` 属性（`onclick` など）、`javascript:` の link
- リンクは新しいタブで開き、`rel="noopener noreferrer nofollow"` が付きます。

```json
{
  "kind": "text",
  "format": "html",
  "title": "アクセスのご案内",
  "body": "<h2>ようこそ</h2><p>このカードは <b>sennin_sugar</b> のサイトへのアクセスを許可します。</p><p><a href=\"https://example.com/guide\">利用の案内</a></p>"
}
```

表示側（受信箱）は、本文を **sandbox 付きの iframe** に入れてください（`ui/inbox/index.html` が参考実装です）。
`sandbox=""`（スクリプトなし・フォームなし・同じ出どころとして扱わない）にし、外部への通信は CSP で止めます。
HTML の無害化は保存時に行いますが、表示でも sandbox を必ず付けてください（二重の防御です）。

---

## 7. 受信箱の取得と既読

```
GET  /api/messages              → { "messages": [ … ] }（新しい順・最大 100 件）
POST /api/messages/:id/read     → 既読にする
```

一件の内容は次のとおりです。

```json
{
  "id": "…", "cardId": "PASS-…",
  "senderType": "app",            // "app"（連携アプリ）／"admin"（管理者）
  "senderName": "Sora 認証サービス",
  "appName": "Sora 認証サービス", // 旧画面との互換のため（senderName と同じ）
  "kind": "auth_code", "format": "text",
  "title": "ログイン認証", "body": "…",
  "code": "493817",               // 期限内のときだけ。期限切れなら null
  "expiresAt": 1765843500, "expired": false,
  "createdAt": 1765843200, "readAt": null
}
```

---

## 8. エラー一覧（送る時）

| エラー | 意味 |
|---|---|
| `400 invalid_kind` / `invalid_format` | 種類・形式が未対応 |
| `400 invalid_title` | 件名が空、または 60 文字超 |
| `400 invalid_body` | 本文が長すぎる（text は 1000・html は 20000 文字まで） |
| `400 invalid_code` | 認証コードが英数字 4〜10 文字でない |
| `400 invalid_expires_in` | 有効秒数が 60〜900 でない |
| `401 invalid_client` | `client_id` / `client_secret` が違う、またはアプリが無効（カードIDだけでは送れない） |
| `403 insufficient_scope` | そのアプリに `card:message` が許可されていない |
| `403 card_mismatch` | 同意したカードと違う、または他人のカード |
| `404 card_not_found` | カードが存在しない（カードIDだけで送るとき） |
| `409 card_not_in_wallet` | 利用者がウォレットから外したカード（同意経由で送るとき） |
| `429 rate_limited` | 同じアプリから、同じカードへ 10 分間に 20 件を超えた |

---

## 9. 制限とセキュリティ

- 同じアプリから、同じカードへ **10 分間に 20 件まで**（管理者は制限なし）。
- 認証コードは保存します（送った内容を受信箱で見せるため）。ただし、コードの有効期限の後は表示しません。
- `client_secret` は、**サーバーの中だけ**に置いてください。ブラウザや、利用者に見える画面に出さないでください。
- 秘密を変えたい場合は、新しいアプリを登録し、古いアプリを無効化してください（秘密だけを再発行する機能は、今のところありません）。
- 利用者はいつでも「設定 → 外部連携」から、受け取りを取り消せます（同意経由で送っていた場合）。
- 管理者は、カードの状態（停止・失効）に関係なくメッセージを送れます。送ったメッセージは、利用者が受信箱で見られます。

---

## 10. 動作確認（ローカル）

```bash
npx wrangler dev --local --port 8787
API_SECRET=dev-api-secret-change-me node scripts/e2e-test.mjs   # ALL PASSED で成功
```

`scripts/e2e-test.mjs` は、上の 2・3・4・6 の送り方と、受信箱での見え方を確認します。
