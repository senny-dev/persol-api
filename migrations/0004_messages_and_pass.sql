-- 0004: カード宛てのメッセージ（認証コードの受け取り）と、連携の失敗回数の記録
-- 実行: npx wrangler d1 execute persol-db --remote --file=./migrations/0004_messages_and_pass.sql
-- 前提: 0003 まで適用済み

-- 外部アプリからカード宛てに届いたメッセージ（認証コードの種類もある）
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  card_id TEXT NOT NULL REFERENCES cards(id),
  client_id TEXT NOT NULL REFERENCES oauth_clients(id),
  kind TEXT NOT NULL CHECK (kind IN ('text', 'auth_code')),
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  code TEXT,                       -- kind = auth_code のときの認証コード
  expires_at INTEGER,              -- 認証コードの有効期限（秒）
  created_at INTEGER NOT NULL,
  read_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_messages_card ON messages(card_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_rate ON messages(card_id, client_id, created_at);

-- 認証コードの確認の失敗回数（トークンごと・一定時間ごと）
CREATE TABLE IF NOT EXISTS pass_attempts (
  token_hash TEXT NOT NULL,
  time_window INTEGER NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (token_hash, time_window)
);
