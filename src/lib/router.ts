import type { AuthLevel, Handler, Route } from '../types';

/** パス中の :name を名前付きグループに変換してルートを作る */
export function route(method: string, path: string, auth: AuthLevel, handler: Handler): Route {
  const source = '^' + path.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$';
  return { method, pattern: new RegExp(source), auth, handler };
}

export function matchRoute(routes: Route[], method: string, pathname: string) {
  for (const r of routes) {
    if (r.method !== method) continue;
    const m = r.pattern.exec(pathname);
    if (m) {
      return { route: r, params: (m.groups ?? {}) as Record<string, string> };
    }
  }
  return null;
}
