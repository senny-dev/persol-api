-- 0005: 管理者からのメッセージ / HTML メッセージ / 同意なしの送信 / OAuth の更新トークン
-- 実行: npx wrangler d1 execute persol-db --remote --file=./migrations/0005_admin_html_messages_oauth.sql
-- 前提: 0004 まで適用済み
-- 注意: 既存の同意・メッセージは残ります（テーブルを作り直して移します）。

-- 1. 同意：card:message は「カードを選ばない（受け取り専用）」ので card_id を空にできるようにする。
--    consents を参照する oauth_codes / oauth_tokens も一緒に作り直す（子から落とす順番にする）
CREATE TABLE consents_new (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  client_id TEXT NOT NULL REFERENCES oauth_clients(id),
  card_id TEXT REFERENCES cards(id),          -- NULL = 利用者のすべてのカード（card:message）
  scope TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  verified_at INTEGER
);
INSERT INTO consents_new (id, user_id, client_id, card_id, scope, created_at, revoked_at, verified_at)
  SELECT id, user_id, client_id, card_id, scope, created_at, revoked_at, verified_at FROM consents;

CREATE TABLE oauth_codes_new (
  code_hash TEXT PRIMARY KEY,
  consent_id TEXT NOT NULL REFERENCES consents_new(id),
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
INSERT INTO oauth_codes_new SELECT * FROM oauth_codes;

CREATE TABLE oauth_tokens_new (
  token_hash TEXT PRIMARY KEY,
  consent_id TEXT NOT NULL REFERENCES consents_new(id),
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  family TEXT                                  -- 発行元の認可コードの系統（再使用が見つかったら系統ごと無効にする）
);
INSERT INTO oauth_tokens_new (token_hash, consent_id, expires_at, revoked)
  SELECT token_hash, consent_id, expires_at, revoked FROM oauth_tokens;

DROP TABLE oauth_codes;
DROP TABLE oauth_tokens;
DROP TABLE consents;
ALTER TABLE consents_new RENAME TO consents;
ALTER TABLE oauth_codes_new RENAME TO oauth_codes;
ALTER TABLE oauth_tokens_new RENAME TO oauth_tokens;
CREATE INDEX IF NOT EXISTS idx_consents_user ON consents(user_id);

-- 2. メッセージ：送り手を「連携アプリ」か「管理者」にする。HTML 本文に対応する
CREATE TABLE messages_new (
  id TEXT PRIMARY KEY,
  card_id TEXT NOT NULL REFERENCES cards(id),
  sender_type TEXT NOT NULL DEFAULT 'app' CHECK (sender_type IN ('app', 'admin')),
  sender_name TEXT NOT NULL DEFAULT '',       -- 送信時点の表示名（アプリ名・管理者が指定した名前）
  client_id TEXT REFERENCES oauth_clients(id), -- 連携アプリからの送信のとき
  kind TEXT NOT NULL CHECK (kind IN ('text', 'auth_code')),
  format TEXT NOT NULL DEFAULT 'text' CHECK (format IN ('text', 'html')),
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',              -- format = html のときは無害化済みの HTML
  code TEXT,
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  read_at INTEGER
);
INSERT INTO messages_new (id, card_id, sender_type, sender_name, client_id, kind, format, title, body, code, expires_at, created_at, read_at)
  SELECT m.id, m.card_id, 'app', COALESCE(c.name, ''), m.client_id, m.kind, 'text', m.title, m.body, m.code, m.expires_at, m.created_at, m.read_at
  FROM messages m LEFT JOIN oauth_clients c ON c.id = m.client_id;
DROP TABLE messages;
ALTER TABLE messages_new RENAME TO messages;
CREATE INDEX IF NOT EXISTS idx_messages_card ON messages(card_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_rate ON messages(card_id, client_id, created_at);

CREATE INDEX IF NOT EXISTS idx_tokens_family ON oauth_tokens(family);

-- 3. OAuth：更新トークン（一度使うと新しいものに替わる。再使用は不正として系統ごと無効にする）
CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  consent_id TEXT NOT NULL REFERENCES consents(id),
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0,
  family TEXT
);
CREATE INDEX IF NOT EXISTS idx_refresh_consent ON oauth_refresh_tokens(consent_id);
CREATE INDEX IF NOT EXISTS idx_refresh_family ON oauth_refresh_tokens(family);
