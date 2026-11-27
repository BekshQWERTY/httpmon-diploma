/** Форматирование чисел, времени и подписей по-русски. */
const intFormat = new Intl.NumberFormat('ru-RU');

export const fmtInt = (n: number | null | undefined): string => (n == null ? '—' : intFormat.format(n));

export const fmtPct = (x: number, digits = 1): string => `${(x * 100).toFixed(digits).replace('.', ',')} %`;

export function plural(n: number, one: string, few: string, many: string): string {
  const a = n % 10;
  const b = n % 100;
  if (a === 1 && b !== 11) return one;
  if (a >= 2 && a <= 4 && (b < 12 || b > 14)) return few;
  return many;
}

const pad = (n: number, w = 2) => String(n).padStart(w, '0');

export function fmtTime(value: string | number | Date, withMs = false): string {
  const d = new Date(value);
  const base = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return withMs ? `${base}.${pad(d.getMilliseconds(), 3)}` : base;
}

export function fmtHM(value: string | number | Date): string {
  const d = new Date(value);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fmtDate(value: string | number | Date): string {
  const d = new Date(value);
  return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`;
}

export const fmtDateTime = (value: string | number | Date, withMs = false): string =>
  `${fmtDate(value)} ${fmtTime(value, withMs)}`;

export function fmtRange(from: string, to: string): string {
  const a = new Date(from);
  const b = new Date(to);
  if (a.toDateString() === b.toDateString()) return `${fmtDate(a)} ${fmtTime(a)}–${fmtTime(b)}`;
  return `${fmtDateTime(a)} – ${fmtDateTime(b)}`;
}

export function fmtShortRange(from: string, to: string): string {
  const a = new Date(from);
  const b = new Date(to);
  const sameDay = a.toDateString() === b.toDateString();
  const today = a.toDateString() === new Date().toDateString();
  if (sameDay) return `${today ? '' : fmtDate(a).slice(0, 5) + ' '}${fmtHM(a)}–${fmtHM(b)}`;
  return `${fmtDate(a).slice(0, 5)} ${fmtHM(a)} – ${fmtDate(b).slice(0, 5)} ${fmtHM(b)}`;
}

export function fmtBytes(n: number | null | undefined): string {
  if (n == null) return '—';
  if (n < 1024) return `${n} Б`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1).replace('.', ',')} КБ`;
  return `${(n / 1024 / 1024).toFixed(1).replace('.', ',')} МБ`;
}

export function fmtAgo(iso: string, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (s < 60) return `${s} с назад`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} мин назад`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} ч назад`;
  return `${Math.round(h / 24)} дн назад`;
}

export const STATUS_TEXT: Record<number, string> = {
  200: 'OK', 201: 'Created', 204: 'No Content', 206: 'Partial Content',
  301: 'Moved Permanently', 302: 'Found', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect',
  400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
  408: 'Request Timeout', 413: 'Payload Too Large', 429: 'Too Many Requests',
  500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout',
};

export function codeClass(code: number | null | undefined): string {
  if (code == null) return 'code code-none';
  return `code code-${Math.floor(code / 100)}`;
}

/** Классы кодов ответа HTTP: так их показывает интерфейс (в API класс передаётся как 2xx…5xx). */
export const CODE_CLASSES = {
  c2: { id: '2xx', name: 'Успешные', range: '200–299' },
  c3: { id: '3xx', name: 'Перенаправления', range: '300–399' },
  c4: { id: '4xx', name: 'Ошибки клиента', range: '400–499' },
  c5: { id: '5xx', name: 'Ошибки сервера', range: '500–599' },
} as const;

export const SEVERITY_NAMES: Record<string, string> = { high: 'Высокий', medium: 'Средний', low: 'Низкий' };
export const SEVERITY_RANK: Record<string, number> = { low: 0, medium: 1, high: 2 };
export const STATUS_NAMES: Record<string, string> = {
  new: 'Новый', in_progress: 'В работе', closed: 'Закрыт', false_positive: 'Ложное срабатывание',
};
export const STATUS_SHORT: Record<string, string> = { ...STATUS_NAMES, false_positive: 'Ложное' };
export const CATEGORY_NAMES: Record<string, string> = {
  sqli: 'SQL-инъекция', traversal: 'обход каталогов', xss: 'XSS', cmd: 'внедрение команд',
  jndi: 'JNDI-инъекция (Log4Shell)', sensitive: 'поиск служебных файлов',
};
