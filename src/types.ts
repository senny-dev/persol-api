export interface Env {
  DB: D1Database;
  API_SECRET: string;
  QR_SIGNING_KEY: string;
  PBKDF2_ITERATIONS: string;
  SIGNATURE_WINDOW_SECONDS: string;
  USER_SESSION_TTL: string;
  ADMIN_SESSION_TTL: string;
}

export type SubjectType = 'user' | 'admin';

export interface Subject {
  type: SubjectType;
  id: string;
}

export type AuthLevel = 'none' | 'user' | 'admin';

export interface Ctx {
  req: Request;
  env: Env;
  params: Record<string, string>;
  body: unknown;
  subject: Subject | null;
}

export type Handler = (ctx: Ctx) => Promise<Response>;

export interface Route {
  method: string;
  pattern: RegExp;
  auth: AuthLevel;
  handler: Handler;
}
