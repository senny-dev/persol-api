// フロント（persol / persol-admin）から Apps Script を呼ぶ共通クライアントの例。
// Apps Script の URL は公開情報なので VITE_ 変数に置いて構いません（秘密鍵は置かない）。
const PROXY_URL = import.meta.env.VITE_PERSOL_PROXY_URL as string;

export interface ApiResult<T> {
  status: number;
  body: T;
}

export async function api<T = unknown>(
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  path: string,
  options: { body?: unknown; token?: string } = {},
): Promise<ApiResult<T>> {
  const res = await fetch(PROXY_URL, {
    method: 'POST',
    // text/plain にするとブラウザの CORS プリフライトを避けられる
    headers: { 'Content-Type': 'text/plain;charset=utf-8' },
    body: JSON.stringify({ method, path, body: options.body, token: options.token }),
  });
  return (await res.json()) as ApiResult<T>;
}

// 使用例
// const r = await api<{ token: string }>('POST', '/api/auth/login', {
//   body: { userId: 'taro', password: 'xxxxxxxx' },
// });
// if (r.status === 200) localStorage.setItem('persol.token', r.body.token);
