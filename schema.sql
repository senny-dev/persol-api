CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admins (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- 認証キーはハッシュのみ保存（平文は発行時に一度だけ表示）
CREATE TABLE IF NOT EXISTS auth_keys (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  note TEXT,
  max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- カードのデザイン。design は JSON（html: HTML テンプレート + テキスト項目）
CREATE TABLE IF NOT EXISTS card_templates (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  design TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cards (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  template_id TEXT REFERENCES card_templates(id),
  design_snapshot TEXT NOT NULL,   -- 発行時点のデザイン（テンプレート変更の影響を受けない）
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
  issued_by TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER,
  pin_hash TEXT,                              -- ユーザーが設定する4桁PIN（ハッシュ）
  failed_attempts INTEGER NOT NULL DEFAULT 0, -- 連続失敗回数
  locked_until INTEGER,                       -- ロック解除時刻（秒）
  user_paused INTEGER NOT NULL DEFAULT 0,     -- ユーザー自身による一時停止
  user_hidden INTEGER NOT NULL DEFAULT 0,     -- ユーザーのウォレットに無い（未登録・削除済み）
  claim_hash TEXT,                            -- 登録コードのハッシュ（登録は利用者が登録コードで行う）
  claim_expires_at INTEGER                    -- 登録コードの有効期限（秒）
);
CREATE INDEX IF NOT EXISTS idx_cards_claim ON cards(claim_hash);
CREATE INDEX IF NOT EXISTS idx_cards_user ON cards(user_id);

-- 本人認証の履歴（統計・監査用）
CREATE TABLE IF NOT EXISTS auth_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  card_id TEXT NOT NULL,
  result TEXT NOT NULL CHECK (result IN ('success', 'failure')),
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_logs_user ON auth_logs(user_id);


-- セッショントークンもハッシュで保存
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'admin')),
  subject_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- リプレイ攻撃防止: 使用済み nonce を保持
CREATE TABLE IF NOT EXISTS nonces (
  nonce TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nonces_expires ON nonces(expires_at);

-- OAuth 2.0：連携アプリ（クライアント）
CREATE TABLE IF NOT EXISTS oauth_clients (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL UNIQUE,
  client_secret_hash TEXT,          -- NULL なら公開クライアント（PKCE 必須）
  name TEXT NOT NULL,
  developer TEXT,
  redirect_uris TEXT NOT NULL,      -- JSON 配列（完全一致で照合）
  allowed_scopes TEXT NOT NULL DEFAULT 'card:read', -- 許可する連携の種類（空白区切り）
  created_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);

-- 同意：ユーザーが「どのアプリに、どのカードの情報を許可したか」
CREATE TABLE IF NOT EXISTS consents (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  client_id TEXT NOT NULL REFERENCES oauth_clients(id),
  card_id TEXT REFERENCES cards(id),          -- NULL = 利用者のすべてのカード（card:message）
  scope TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  verified_at INTEGER                -- 本人確認（card:auth）の日時
);
CREATE INDEX IF NOT EXISTS idx_consents_user ON consents(user_id);

-- 認可コード（短時間・一度だけ使用可。保存はハッシュ）
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY,
  consent_id TEXT NOT NULL REFERENCES consents(id),
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

-- アクセストークン（保存はハッシュ）
CREATE TABLE IF NOT EXISTS oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  consent_id TEXT NOT NULL REFERENCES consents(id),
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  family TEXT                                  -- 発行元の認可コードの系統（再使用が見つかったら系統ごと無効にする）
);
CREATE INDEX IF NOT EXISTS idx_tokens_family ON oauth_tokens(family);

-- 更新トークン（一度使うと替わる。PIN が必要な種類は発行しない）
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

-- 既定のデザイン（アクセス許可証）
INSERT OR IGNORE INTO card_templates (id, name, design, created_at, updated_at) VALUES ('default-access-pass', 'アクセス許可証（標準）', '{"html": "<style>\n@import url(''https://fonts.googleapis.com/css2?family=Noto+Sans+JP:wght@400;500;700;800&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap'');\nhtml,body{margin:0;padding:0;width:91mm;height:55mm;overflow:hidden;background:#fff}\n*{box-sizing:border-box}\n.face{position:absolute;left:0;top:0;width:91mm;height:55mm;overflow:hidden;font-family:\"Plus Jakarta Sans\",\"Noto Sans JP\",sans-serif;color:#1f1f1f}\n.front{display:flex;flex-direction:column;align-items:center;justify-content:center;background:linear-gradient(145deg,#fff 60%,#edf5fc)}\n.front::before{content:\"\";position:absolute;width:65mm;height:65mm;border:1px solid #e6edf5;border-radius:50%;right:-30mm;top:-32mm}\n.front::after{content:\"\";position:absolute;width:45mm;height:45mm;border:1px solid #e6edf5;border-radius:50%;left:-25mm;bottom:-27mm}\n.t{color:#173b67;font-size:17pt;font-weight:800;letter-spacing:2px;z-index:1;margin-bottom:2mm}\n.line{width:28mm;height:.8mm;background:#3478b9;border-radius:10px;margin-bottom:3mm;z-index:1}\n.qr{width:34mm;height:34mm;display:flex;align-items:center;justify-content:center;background:#fff;padding:1mm;border:.3mm solid #d8e3ef;z-index:1}\n.qr svg{width:100%;height:100%}\n.id{z-index:1;margin-top:2mm;font-family:monospace;font-weight:bold;font-size:8pt;color:#334155;letter-spacing:1px}\n.back{padding:5mm;display:flex;flex-direction:column;background:#fff}\n.bh{display:flex;justify-content:space-between;align-items:center;padding-bottom:2mm;border-bottom:.6mm solid #173b67}\n.bt{font-size:10pt;font-weight:800;color:#173b67}\n.bl{font-size:6pt;color:#8493a4;letter-spacing:1px}\n.co{margin-top:3mm;font-size:11pt;font-weight:800;color:#263b53}\n.ov{margin-top:2mm;font-size:7.5pt;line-height:1.6;color:#526477;white-space:pre-wrap;overflow-wrap:anywhere;flex:1}\n.hr{border-top:.2mm solid #e3e9ef;margin:2mm 0}\n.meta{display:grid;grid-template-columns:1fr 1fr;gap:2mm;font-size:6.5pt;color:#475569;line-height:1.5}\n.ct{margin-top:2mm;padding:2mm;border-radius:1mm;background:#f1f5f9;font-size:6.5pt;color:#475569}\n.ft{display:flex;justify-content:space-between;margin-top:2mm;padding-top:1.5mm;border-top:.2mm solid #e2e8f0;font-size:5.8pt;color:#94a3b8}\n</style>\n<div class=\"face front\" data-face=\"front\">\n  <div class=\"t\">{{title}}</div>\n  <div class=\"line\"></div>\n  <div class=\"qr\">{{qr}}</div>\n  <div class=\"id\">{{id}}</div>\n</div>\n<div class=\"face back\" data-face=\"back\">\n  <div class=\"bh\"><span class=\"bt\">発行情報</span><span class=\"bl\">ACCESS PASS</span></div>\n  <div class=\"co\">{{company}}</div>\n  <div class=\"ov\">{{overview}}\n\n{{rules}}</div>\n  <div class=\"hr\"></div>\n  <div class=\"meta\"><div>発行日：{{issueDate}}</div><div>有効期限：{{exp}}</div></div>\n  <div class=\"ct\">{{issuerInfo}}　{{contact}}</div>\n  <div class=\"ft\"><span>発行会社公式アクセス許可証</span><span>ID：{{id}}</span></div>\n</div>\n", "title": "アクセス許可証", "company": "sennin_sugar", "overview": "本証は、sennin_sugarが製作するサイトへのアクセスを許可された方に発行する証明書です。", "rules": "・本証は許可された本人のみ使用できます。\n・第三者への貸与、譲渡は禁止されています。", "contact": "MAIL: xianrensugar@gmail.com", "issuerInfo": "sorachat運営チーム"}', 1765843200, 1765843200);

-- 外部アプリからカード宛てに届いたメッセージ（認証コードの種類もある）
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  card_id TEXT NOT NULL REFERENCES cards(id),
  sender_type TEXT NOT NULL DEFAULT 'app' CHECK (sender_type IN ('app', 'admin')),
  sender_name TEXT NOT NULL DEFAULT '',       -- 送信時点の表示名（アプリ名・管理者が指定した名前）
  client_id TEXT REFERENCES oauth_clients(id), -- 連携アプリからの送信のとき
  kind TEXT NOT NULL CHECK (kind IN ('text', 'auth_code')),
  format TEXT NOT NULL DEFAULT 'text' CHECK (format IN ('text', 'html')),
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',              -- format = html のときは無害化済みの HTML
  code TEXT,                                  -- kind = auth_code のときの認証コード
  expires_at INTEGER,                         -- 認証コードの有効期限（秒）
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
