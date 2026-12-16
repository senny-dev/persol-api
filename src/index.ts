import { resolveSubject } from './middleware/auth';
import { verifySignature } from './middleware/signature';
import { errorResponse, HttpError } from './lib/http';
import { matchRoute } from './lib/router';
import { adminRoutes } from './routes/admin';
import { authRoutes } from './routes/auth';
import { cardRoutes } from './routes/cards';
import { consentRoutes } from './routes/consents';
import type { Env, Route } from './types';

const routes: Route[] = [...authRoutes, ...cardRoutes, ...consentRoutes, ...adminRoutes];

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(req.url);
      if (!url.pathname.startsWith('/api/')) throw new HttpError(404, 'not_found');

      // 本文は一度だけ読み、署名検証と JSON 解析の両方で使う
      const rawBody = req.method === 'GET' || req.method === 'HEAD' ? '' : await req.text();

      // 1. 秘密鍵による署名検証（Apps Script 以外からの直接アクセスを遮断）
      await verifySignature(req, env, rawBody);

      // 2. ルート照合
      const matched = matchRoute(routes, req.method, url.pathname);
      if (!matched) throw new HttpError(404, 'not_found');

      // 3. セッション検証
      const subject = await resolveSubject(req, env);
      const { auth } = matched.route;
      if (auth === 'user' && subject?.type !== 'user') throw new HttpError(401, 'unauthorized');
      if (auth === 'admin' && subject?.type !== 'admin') throw new HttpError(401, 'unauthorized');

      // 4. 本文の解析とハンドラ実行
      let body: unknown = undefined;
      if (rawBody) {
        try {
          body = JSON.parse(rawBody);
        } catch {
          throw new HttpError(400, 'invalid_json');
        }
      }

      return await matched.route.handler({
        req,
        env,
        params: matched.params,
        body,
        subject,
      });
    } catch (err) {
      return errorResponse(err);
    }
  },
};
