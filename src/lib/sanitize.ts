/**
 * HTML メッセージの無害化（許可リスト方式）。Workers には DOM が無いので、タグを字句的に解析する。
 *  - 許可したタグと属性だけを残す。それ以外のタグは外すが、中の文字は残す
 *  - script / style / iframe などは中身ごと捨てる
 *  - href は https / http / mailto だけ許可（javascript: や data: は捨てる）
 *  - style・class・on* 属性は一切残さない（見た目の乗っ取りや外部への通信を防ぐ）
 *  - 開いたタグは必ず閉じ、閉じ忘れや入れ子の乱れも直す
 * 表示側はこの結果を sandbox 付きの iframe で表示すること（mailguide.md 参照）。
 */

const ALLOWED = new Set([
  'p', 'br', 'div', 'span', 'b', 'strong', 'i', 'em', 'u', 's', 'small',
  'h1', 'h2', 'h3', 'h4', 'ul', 'ol', 'li', 'a', 'table', 'thead', 'tbody',
  'tr', 'th', 'td', 'code', 'pre', 'blockquote', 'hr',
]);
const VOID = new Set(['br', 'hr']);
/** 中身ごと捨てるタグ */
const SKIP_CONTENT = new Set([
  'script', 'style', 'iframe', 'object', 'svg', 'math', 'template', 'noscript',
  'textarea', 'select', 'title', 'head', 'xml', 'canvas', 'audio', 'video', 'applet', 'frameset', 'button',
]);
/** 中身の無い危険なタグ（捨てるだけ） */
const SKIP_VOID = new Set(['input', 'meta', 'link', 'base', 'embed', 'frame', 'img', 'source', 'param']);

// タグ（開始・終了・自己終了）、コメント、CDATA、宣言・処理命令を一つずつ取り出す
const TOKEN =
  /<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<![^>]*>|<\?[^>]*>|<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s"'<>\/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)*)\s*(\/?)>/g;
const ATTR = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

/** 本文の文字（実体参照は残し、裸の & と < > だけ直す） */
function escText(s: string): string {
  return s.replace(/&(?!#?[a-zA-Z0-9]+;)/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function escAttr(s: string): string {
  return s.replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** 許可された URL だけを返す（空白・制御文字を除いて判定し、回避を防ぐ） */
function safeHref(raw: string): string | null {
  const v = raw.trim();
  const probe = v.replace(/[\u0000-\u0020\u007f]+/g, '').toLowerCase();
  if (/^(https?:\/\/|mailto:)/.test(probe)) return escAttr(v);
  return null;
}

function renderAttrs(tag: string, raw: string): string {
  let out = '';
  for (const a of raw.matchAll(ATTR)) {
    const key = a[1].toLowerCase();
    const val = a[2] ?? a[3] ?? a[4] ?? '';
    if (tag === 'a' && key === 'href') {
      const href = safeHref(val);
      if (href !== null) out += ` href="${href}"`;
    } else if ((tag === 'td' || tag === 'th') && (key === 'colspan' || key === 'rowspan') && /^\d{1,3}$/.test(val)) {
      out += ` ${key}="${val}"`;
    }
  }
  if (tag === 'a' && out.includes('href=')) out += ' target="_blank" rel="noopener noreferrer nofollow"';
  return out;
}

export function sanitizeHtml(input: string): string {
  let out = '';
  const stack: string[] = [];
  let skipping: string | null = null;
  let last = 0;
  TOKEN.lastIndex = 0;

  let m: RegExpExecArray | null;
  while ((m = TOKEN.exec(input)) !== null) {
    if (skipping === null) out += escText(input.slice(last, m.index));
    last = TOKEN.lastIndex;

    const closing = m[1] === '/';
    const name = m[2]?.toLowerCase();
    const selfClosed = m[4] === '/';
    if (!name) continue; // コメント・CDATA・宣言は捨てる

    if (skipping !== null) {
      if (closing && name === skipping) skipping = null;
      continue;
    }
    if (SKIP_VOID.has(name)) continue;
    if (SKIP_CONTENT.has(name)) {
      if (!closing && !selfClosed) skipping = name;
      continue;
    }
    if (!ALLOWED.has(name)) continue; // 知らないタグは外し、中の文字だけ残す

    if (closing) {
      if (VOID.has(name)) continue;
      const idx = stack.lastIndexOf(name);
      if (idx < 0) continue;
      while (stack.length > idx) out += `</${stack.pop()}>`;
      continue;
    }

    out += `<${name}${renderAttrs(name, m[3] ?? '')}>`;
    if (!VOID.has(name)) stack.push(name);
  }

  if (skipping === null) out += escText(input.slice(last));
  while (stack.length > 0) out += `</${stack.pop()}>`;
  return out;
}
