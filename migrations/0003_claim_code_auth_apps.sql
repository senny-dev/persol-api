-- 0003: 登録コード（QR読み取りの代わり）と、本人認証する連携アプリに対応する
-- 実行: npx wrangler d1 execute persol-db --remote --file=./migrations/0003_claim_code_auth_apps.sql
-- 注意: 既存の発行済みカードは「登録コード」を持たない。ウォレットから外したカードを戻すには
--       管理画面の「登録コードを再発行」を使う。

-- カードの登録コード（保存はハッシュ）と有効期限
ALTER TABLE cards ADD COLUMN claim_hash TEXT;
ALTER TABLE cards ADD COLUMN claim_expires_at INTEGER;
CREATE INDEX IF NOT EXISTS idx_cards_claim ON cards(claim_hash);

-- 連携アプリごとに許可する連携の種類（例: 'card:read' / 'card:auth' / 'card:read card:auth'）
ALTER TABLE oauth_clients ADD COLUMN allowed_scopes TEXT NOT NULL DEFAULT 'card:read';

-- 同意ごとの本人確認日時（card:auth のときに入る）
ALTER TABLE consents ADD COLUMN verified_at INTEGER;
