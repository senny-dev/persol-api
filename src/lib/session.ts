import type { Env, SubjectType } from '../types';
import { randomToken, sha256Hex } from './crypto';
import { nowSec } from './util';

export async function createSession(
  env: Env,
  type: SubjectType,
  subjectId: string,
  ttlSeconds: number,
): Promise<string> {
  const token = randomToken(32);
  const now = nowSec();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now),
    env.DB.prepare(
      'INSERT INTO sessions (token_hash, subject_type, subject_id, expires_at) VALUES (?, ?, ?, ?)',
    ).bind(await sha256Hex(token), type, subjectId, now + ttlSeconds),
  ]);
  return token;
}

export async function revokeSession(env: Env, token: string): Promise<void> {
  await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?')
    .bind(await sha256Hex(token))
    .run();
}
