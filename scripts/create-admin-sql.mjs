// 管理者アカウント作成用の SQL を出力する
// 使い方: node scripts/create-admin-sql.mjs <adminId> <password(12文字以上)>
import { pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';

const [adminId, password] = process.argv.slice(2);
if (!adminId || !/^[A-Za-z0-9_.-]{3,32}$/.test(adminId) || !password || password.length < 12) {
  console.error('usage: node scripts/create-admin-sql.mjs <adminId> <password(12+ chars)>');
  process.exit(1);
}

const iterations = 100000; // Workers の上限に合わせる
const salt = randomBytes(16);
const hash = pbkdf2Sync(password, salt, iterations, 32, 'sha256');
const stored = `pbkdf2_sha256$${iterations}$${salt.toString('base64')}$${hash.toString('base64')}`;
const now = Math.floor(Date.now() / 1000);

console.log(
  `INSERT INTO admins (id, admin_id, password_hash, created_at) VALUES ('${randomUUID()}', '${adminId}', '${stored}', ${now});`,
);
