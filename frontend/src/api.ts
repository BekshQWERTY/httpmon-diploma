/** Клиент REST API и типы данных. */

export type Role = 'admin' | 'viewer';
export type Severity = 'low' | 'medium' | 'high';
export type AlertStatus = 'new' | 'in_progress' | 'closed' | 'false_positive';

export interface User {
  id: number;
  login: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface TokenOut {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface HttpEvent {
  id: number;
  ts: string;
  uid: string;
  trans_depth: number;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  method: string | null;
  host: string | null;
  uri: string | null;
  referrer: string | null;
  user_agent: string | null;
  http_version: string | null;
  status_code: number | null;
  status_msg: string | null;
  request_body_len: number | null;
  response_body_len: number | null;
  sensor: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
}

export interface Summary {
  total: number;
  unique_src: number;
  errors_4xx: number;
  errors_5xx: number;
  share_4xx: number;
  share_5xx: number;
  first_ts: string | null;
  last_ts: string | null;
}

export interface TimelinePoint {
  bucket: string;
  c2xx: number;
  c3xx: number;
  c4xx: number;
  c5xx: number;
  other: number;
}

export interface TopItem {
  value: string | null;
  count: number;
  errors: number;
}

export interface StatusCount {
  status_code: number | null;
  count: number;
}

export interface Alert {
  id: number;
  rule_code: string;
  rule_name: string;
  severity: Severity;
  src_ip: string | null;
  title: string;
  description: string;
  window_start: string;
  window_end: string;
  events_count: number;
  status: AlertStatus;
  created_at: string;
  updated_at: string;
}

export interface Sample {
  id: number;
  ts: string;
  method: string | null;
  uri: string | null;
  status_code: number | null;
  user_agent: string | null;
  decoded?: string;
  matches?: { category: string; fragment: string }[];
}

export interface AlertDetails {
  buckets?: Record<string, number>;
  matches?: Record<string, number>;
  samples?: Sample[];
  per_bucket?: Record<string, Record<string, number>>;
  params?: Record<string, unknown>;
  user_agent?: string | null;
}

export interface AlertDetail extends Alert {
  details: AlertDetails;
  log: { ts: string; actor: string; action: string; message: string }[];
  events_filter: Record<string, string>;
}

export interface AlertPage extends Page<Alert> {
  counts: Record<string, number>;
}

export interface Rule {
  code: string;
  name: string;
  description: string;
  kind: string;
  enabled: boolean;
  severity: Severity;
  default_severity: Severity;
  params: Record<string, unknown>;
  defaults: Record<string, unknown>;
}

export interface WhitelistEntry {
  id: number;
  cidr: string;
  comment: string;
  created_at: string;
  created_by: string;
}

export type Params = Record<string, string | number | boolean | null | undefined>;

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

/**
 * Демо-версия без сервера (статический сайт): ответы API считает src/demo.ts по выгрузке базы
 * public/demo/data.json. Включается сборкой с VITE_DEMO=1 или само на адресе *.onrender.com,
 * где сервера у интерфейса нет. Код демо-версии загружается только в этом режиме.
 */
export const DEMO = import.meta.env.VITE_DEMO === '1' || window.location.hostname.endsWith('.onrender.com');

const TOKEN_KEY = 'httpmon.token';

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* хранилище недоступно — токен живёт до перезагрузки страницы */
  }
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(handler: () => void): void {
  onUnauthorized = handler;
}

export function queryString(params?: Params): string {
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value !== undefined && value !== null && value !== '') sp.set(key, String(value));
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

function errorMessage(status: number, data: unknown): string {
  const detail = (data as { detail?: unknown } | null)?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => d.msg ?? '').filter(Boolean).join('; ');
  if (status === 0) return 'нет связи с сервером';
  return `ошибка сервера (${status})`;
}

async function request(path: string, opts: { method?: string; params?: Params; body?: unknown } = {}): Promise<Response> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = DEMO
      ? await (await import('./demo')).demoFetch(opts.method ?? 'GET', path, opts.params, opts.body, token)
      : await fetch(`/api${path}${queryString(opts.params)}`, {
        method: opts.method ?? 'GET',
        headers,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      });
  } catch {
    throw new ApiError(0, 'нет связи с сервером');
  }
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    if (res.status === 401 && token && path !== '/auth/login') onUnauthorized();
    throw new ApiError(res.status, errorMessage(res.status, data));
  }
  return res;
}

export async function api<T>(path: string, opts: { method?: string; params?: Params; body?: unknown } = {}): Promise<T> {
  const res = await request(path, opts);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/** Скачивание файла с авторизацией (ссылка не может передать заголовок Authorization). */
export async function download(path: string, params: Params, filename: string): Promise<void> {
  const blob = await (await request(path, { params })).blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
