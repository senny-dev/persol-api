import { sha256Hex } from '../lib/crypto';
import { nowSec } from '../lib/util';
import type { Env, Subject } from '../types';

interface SessionRow {
  subject_type: 'user' | 'admin';
  subject_id: string;
  expires_at: number;
}

/** Authorization: Bearer <token> からセッションを解決する */
export async function resolveSubject(req: Request, env: Env): Promise<Subject | null> {
  const m = /^Bearer\s+(\S+)$/.exec(req.headers.get('Authorization') ?? '');
  if (!m) return null;
  const row = await env.DB.prepare(
    'SELECT subject_type, subject_id, expires_at FROM sessions WHERE token_hash = ?',
  )
    .bind(await sha256Hex(m[1]))
    .first<SessionRow>();
  if (!row || row.expires_at <= nowSec()) return null;
  return { type: row.subject_type, id: row.subject_id };
}
