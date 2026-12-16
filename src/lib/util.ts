import type { Env } from '../types';

export const nowSec = (): number => Math.floor(Date.now() / 1000);

export const newId = (): string => crypto.randomUUID();

/** Workers の PBKDF2 上限 (100000) を超えないように丸める */
export function pbkdf2Iterations(env: Env): number {
  return Math.min(Number(env.PBKDF2_ITERATIONS) || 100000, 100000);
}
