/**
 * Демо-версия без сервера: ответы REST API считаются в браузере по выгрузке базы стенда
 * (public/demo/data.json, готовит scripts/export_demo.sh).
 *
 * Логика повторяет серверную (backend/app/api: filters, events, stats, alerts, rules, auth),
 * поэтому фильтры, поиск, страницы, графики и карточки работают так же, как с настоящим API.
 * Изменения (статусы инцидентов, правила, белый список, пользователи) живут до перезагрузки страницы.
 *
 * Время всех записей сдвигается так, чтобы последний запрос пришёлся на текущую минуту:
 * иначе разделы «за последний час» были бы пустыми. Сдвиг кратен минуте, поэтому
 * поминутные интервалы в карточках инцидентов не ломаются. Об этом сообщает плашка в интерфейсе.
 */
import type {
  AlertDetail, AlertStatus, HttpEvent, Params, Rule, Severity, StatusCount, Summary, TimelinePoint, TokenOut, TopItem,
  User, WhitelistEntry,
} from './api';

interface DemoFile {
  exported_at: string;
  events: { columns: (keyof HttpEvent)[]; rows: unknown[][] };
  alerts: AlertDetail[];
  rules: Rule[];
  users: User[];
  whitelist: WhitelistEntry[];
}

interface Db {
  events: HttpEvent[]; // сначала новые, как ORDER BY ts DESC, id DESC
  times: number[]; // время каждого события, мс
  alerts: AlertDetail[];
  rules: Rule[];
  defaults: Map<string, Rule>;
  users: User[];
  whitelist: WhitelistEntry[];
  recordedAt: string; // время последнего записанного запроса, до сдвига
}

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
const STATUS_RE = /^(?:([1-5])xx|(\d{3}))$/i;
const BIN_ORIGIN = Date.UTC(2000, 0, 1); // как TIMESTAMPTZ '2000-01-01' в date_bin на сервере
const STATUSES: AlertStatus[] = ['new', 'in_progress', 'closed', 'false_positive'];
const STATUS_NAMES: Record<AlertStatus, string> = {
  new: 'Новый', in_progress: 'В работе', closed: 'Закрыт', false_positive: 'Ложное срабатывание',
};
const TRANSITIONS: Record<AlertStatus, AlertStatus[]> = {
  new: ['in_progress', 'closed', 'false_positive'],
  in_progress: ['closed', 'false_positive'],
  closed: ['new'],
  false_positive: ['new'],
};
const CSV_COLUMNS: (keyof HttpEvent)[] = ['ts', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'method', 'host', 'uri',
  'status_code', 'status_msg', 'user_agent', 'referrer', 'request_body_len', 'response_body_len', 'uid', 'sensor'];

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const nowIso = () => new Date().toISOString();

/** Сдвиг времени во всех строках вида ISO 8601 — и в значениях, и в ключах (поминутные счётчики инцидента). */
function shiftDeep(value: unknown, shift: number): unknown {
  const s = (iso: string) => new Date(Date.parse(iso) + shift).toISOString();
  if (typeof value === 'string') return ISO_RE.test(value) && !Number.isNaN(Date.parse(value)) ? s(value) : value;
  if (Array.isArray(value)) return value.map((v) => shiftDeep(v, shift));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [
      ISO_RE.test(k) && !Number.isNaN(Date.parse(k)) ? s(k) : k, shiftDeep(v, shift),
    ]));
  }
  return value;
}

function prepare(file: DemoFile): Db {
  const { columns, rows } = file.events;
  const raw = rows.map((row) => Object.fromEntries(columns.map((c, i) => [c, row[i]])) as unknown as HttpEvent);
  const last = raw.length ? Math.max(...raw.map((e) => Date.parse(e.ts))) : Date.now();
  const shift = Math.floor((Date.now() - last) / 60_000) * 60_000;
  const events = raw.map((e) => ({ ...e, ts: new Date(Date.parse(e.ts) + shift).toISOString() }));
  return {
    events,
    times: events.map((e) => Date.parse(e.ts)),
    alerts: shiftDeep(file.alerts, shift) as AlertDetail[],
    rules: file.rules,
    defaults: new Map(file.rules.map((r) => [r.code, clone(r)])),
    users: shiftDeep(file.users, shift) as User[],
    whitelist: shiftDeep(file.whitelist, shift) as WhitelistEntry[],
    recordedAt: raw.length ? new Date(last).toISOString() : file.exported_at,
  };
}

let dbPromise: Promise<Db> | null = null;
function load(): Promise<Db> {
  dbPromise ??= fetch(`${import.meta.env.BASE_URL}demo/data.json`)
    .then((r) => {
      if (!r.ok) throw new Error(`demo/data.json: ${r.status}`);
      return r.json() as Promise<DemoFile>;
    })
    .then(prepare)
    .catch((err: unknown) => {
      dbPromise = null; // следующая попытка загрузит файл заново
      throw err;
    });
  return dbPromise;
}

/** Когда записаны данные стенда (для плашки «демо-версия»). */
export const demoRecordedAt = (): Promise<string> => load().then((db) => db.recordedAt);

// ---------- параметры запроса ----------

type Query = Record<string, string>;

function toQuery(params?: Params): Query {
  const q: Query = {};
  for (const [k, v] of Object.entries(params ?? {})) if (v !== undefined && v !== null && v !== '') q[k] = String(v);
  return q;
}

function int(q: Query, key: string, def: number, min: number, max: number): number {
  const n = q[key] === undefined ? def : Number(q[key]);
  if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(422, `${key}: ожидается число от ${min} до ${max}`);
  return n;
}

function time(q: Query, key: string): number | null {
  if (q[key] === undefined) return null;
  const t = Date.parse(q[key]);
  if (Number.isNaN(t)) throw new HttpError(422, `${key}: ожидается дата ISO 8601`);
  return t;
}

const has = (field: string | null, needle: string) => field !== null && field.toLowerCase().includes(needle);

/** Фильтры списка запросов и статистики (как apply_filters на сервере). */
function filterEvents(db: Db, q: Query): HttpEvent[] {
  const from = time(q, 'from');
  const to = time(q, 'to');
  let status: ((code: number | null) => boolean) | null = null;
  if (q.status) {
    const m = STATUS_RE.exec(q.status);
    if (!m) throw new HttpError(422, 'status: ожидается код (404) или класс (4xx)');
    if (m[1]) {
      const low = Number(m[1]) * 100;
      status = (c) => c !== null && c >= low && c < low + 100;
    } else {
      const code = Number(m[2]);
      status = (c) => c === code;
    }
  }
  const method = q.method?.toUpperCase();
  const uri = q.uri_contains?.toLowerCase();
  const ua = q.ua_contains?.toLowerCase();
  const text = q.q?.toLowerCase();
  return db.events.filter((e, i) => {
    const t = db.times[i];
    return (from === null || t >= from)
      && (to === null || t < to)
      && (!method || e.method === method)
      && (!status || status(e.status_code))
      && (!q.src_ip || e.src_ip === q.src_ip)
      && (!q.host || e.host === q.host)
      && (!uri || has(e.uri, uri))
      && (!ua || has(e.user_agent, ua))
      && (!text || has(e.uri, text) || has(e.src_ip, text) || has(e.user_agent, text));
  });
}

function compareNullsLast<T extends string | number>(a: T | null, b: T | null): number {
  if (a === b) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return a < b ? -1 : 1;
}

// ---------- разделы API ----------

function events(db: Db, q: Query) {
  const page = int(q, 'page', 1, 1, 100_000);
  const size = int(q, 'size', 50, 1, 200);
  let list = filterEvents(db, q);
  if (q.sort === 'ts') list = [...list].reverse();
  return { items: list.slice((page - 1) * size, page * size), total: list.length, page, size };
}

function csvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  let s = String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // защита от CSV-инъекции, как на сервере
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function exportCsv(db: Db, q: Query): Response {
  const limit = int(q, 'limit', 10_000, 1, 100_000);
  const lines = [CSV_COLUMNS.join(',')];
  for (const e of filterEvents(db, q).slice(0, limit)) lines.push(CSV_COLUMNS.map((c) => csvCell(e[c])).join(','));
  return new Response(`\ufeff${lines.join('\r\n')}\r\n`, { headers: { 'Content-Type': 'text/csv; charset=utf-8' } });
}

function summary(db: Db, q: Query): Summary {
  const list = filterEvents(db, q);
  const c4 = list.filter((e) => e.status_code !== null && e.status_code >= 400 && e.status_code < 500).length;
  const c5 = list.filter((e) => e.status_code !== null && e.status_code >= 500 && e.status_code < 600).length;
  const total = list.length;
  return {
    total,
    unique_src: new Set(list.map((e) => e.src_ip)).size,
    errors_4xx: c4,
    errors_5xx: c5,
    share_4xx: total ? c4 / total : 0,
    share_5xx: total ? c5 / total : 0,
    first_ts: total ? list[total - 1].ts : null,
    last_ts: total ? list[0].ts : null,
  };
}

function timeline(db: Db, q: Query): TimelinePoint[] {
  const step = int(q, 'interval', 60, 10, 86_400) * 1000;
  const buckets = new Map<number, TimelinePoint>();
  for (const e of filterEvents(db, q)) {
    const t = Date.parse(e.ts);
    const b = BIN_ORIGIN + Math.floor((t - BIN_ORIGIN) / step) * step;
    let p = buckets.get(b);
    if (!p) buckets.set(b, (p = { bucket: new Date(b).toISOString(), c2xx: 0, c3xx: 0, c4xx: 0, c5xx: 0, other: 0 }));
    const cls = e.status_code === null ? 0 : Math.floor(e.status_code / 100);
    if (cls === 2) p.c2xx++;
    else if (cls === 3) p.c3xx++;
    else if (cls === 4) p.c4xx++;
    else if (cls === 5) p.c5xx++;
    else p.other++;
  }
  return [...buckets.entries()].sort((a, b) => a[0] - b[0]).map(([, p]) => p);
}

const TOP_FIELDS: Record<string, (e: HttpEvent) => string | null> = {
  path: (e) => (e.uri === null ? null : e.uri.split('?')[0]),
  uri: (e) => e.uri,
  host: (e) => e.host,
  src_ip: (e) => e.src_ip,
  user_agent: (e) => e.user_agent,
};

function top(db: Db, q: Query): TopItem[] {
  const get = TOP_FIELDS[q.field ?? 'path'];
  if (!get) throw new HttpError(422, 'field: path, uri, host, src_ip или user_agent');
  const limit = int(q, 'limit', 10, 1, 100);
  const groups = new Map<string | null, TopItem>();
  for (const e of filterEvents(db, q)) {
    const value = get(e);
    let item = groups.get(value);
    if (!item) groups.set(value, (item = { value, count: 0, errors: 0 }));
    item.count++;
    if (e.status_code !== null && e.status_code >= 400) item.errors++;
  }
  return [...groups.values()].sort((a, b) => b.count - a.count || compareNullsLast(a.value, b.value)).slice(0, limit);
}

function statusCodes(db: Db, q: Query): StatusCount[] {
  const groups = new Map<number | null, number>();
  for (const e of filterEvents(db, q)) groups.set(e.status_code, (groups.get(e.status_code) ?? 0) + 1);
  return [...groups.entries()]
    .map(([status_code, count]) => ({ status_code, count }))
    .sort((a, b) => b.count - a.count || compareNullsLast(a.status_code, b.status_code));
}

function alertOut(a: AlertDetail) {
  const { details: _d, log: _l, events_filter: _f, ...rest } = a;
  return rest;
}

function alerts(db: Db, q: Query) {
  const status = q.status ?? 'open';
  if (!['open', 'all', ...STATUSES].includes(status)) throw new HttpError(422, 'status: неизвестное значение');
  const page = int(q, 'page', 1, 1, 100_000);
  const size = int(q, 'size', 50, 1, 200);
  const from = time(q, 'from');
  const to = time(q, 'to');
  const matching = db.alerts.filter((a) =>
    (from === null || Date.parse(a.window_end) >= from)
    && (to === null || Date.parse(a.window_start) < to)
    && (!q.severity || a.severity === q.severity)
    && (!q.rule || a.rule_code === q.rule.toUpperCase())
    && (!q.src_ip || a.src_ip === q.src_ip));
  const counts: Record<string, number> = Object.fromEntries(STATUSES.map((s) => [s, 0]));
  for (const a of matching) counts[a.status]++;
  counts.open = counts.new + counts.in_progress;
  counts.all = matching.length;
  const list = matching
    .filter((a) => status === 'all' || (status === 'open' ? a.status === 'new' || a.status === 'in_progress' : a.status === status))
    .sort((a, b) => Date.parse(b.window_end) - Date.parse(a.window_end) || b.id - a.id);
  return { items: list.slice((page - 1) * size, page * size).map(alertOut), total: list.length, page, size, counts };
}

function findAlert(db: Db, id: string): AlertDetail {
  const a = db.alerts.find((x) => x.id === Number(id));
  if (!a) throw new HttpError(404, 'инцидент не найден');
  return a;
}

/** IPv4-адрес или подсеть → нормальная запись (host-биты обнуляются, как ip_network(strict=False)). */
function normalizeCidr(input: string): { cidr: string; prefix: number; v6: boolean } {
  const s = input.trim();
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(s);
  if (m) {
    const parts = m.slice(1, 5).map(Number);
    const prefix = m[5] === undefined ? 32 : Number(m[5]);
    if (parts.some((p) => p > 255) || prefix > 32) throw new HttpError(422, 'ожидается IP-адрес или подсеть, например 192.168.0.0/24');
    const ip = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const net = (ip & mask) >>> 0;
    return { cidr: `${net >>> 24}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${prefix}`, prefix, v6: false };
  }
  const m6 = /^([0-9a-f:]+)(?:\/(\d{1,3}))?$/i.exec(s);
  if (m6 && m6[1].includes(':')) {
    const prefix = m6[2] === undefined ? 128 : Number(m6[2]);
    if (prefix > 128) throw new HttpError(422, 'ожидается IP-адрес или подсеть, например 192.168.0.0/24');
    return { cidr: `${m6[1].toLowerCase()}/${prefix}`, prefix, v6: true };
  }
  throw new HttpError(422, 'ожидается IP-адрес или подсеть, например 192.168.0.0/24');
}

function addWhitelist(db: Db, input: string, comment: string, by: string): WhitelistEntry {
  const net = normalizeCidr(input);
  const min = net.v6 ? 48 : 16;
  if (net.prefix < min) throw new HttpError(422, `подсеть слишком широкая: допустимо не шире /${min}`);
  if (db.whitelist.some((w) => w.cidr === net.cidr)) throw new HttpError(409, `${net.cidr} уже в белом списке`);
  const entry = {
    id: Math.max(0, ...db.whitelist.map((w) => w.id)) + 1,
    cidr: net.cidr, comment: comment.trim(), created_at: nowIso(), created_by: by,
  };
  db.whitelist.push(entry);
  return entry;
}

function updateAlert(db: Db, id: string, body: { status: AlertStatus; comment?: string | null; whitelist_source?: boolean }, actor: User) {
  const a = findAlert(db, id);
  if (!STATUSES.includes(body.status)) throw new HttpError(422, 'status: неизвестное значение');
  const changing = body.status !== a.status;
  if (changing && !TRANSITIONS[a.status].includes(body.status)) {
    throw new HttpError(409, `нельзя перевести инцидент из «${STATUS_NAMES[a.status]}» в «${STATUS_NAMES[body.status]}»`);
  }
  if (body.whitelist_source && (body.status !== 'false_positive' || !a.src_ip)) {
    throw new HttpError(422, 'в белый список добавляется источник инцидента при отметке ложного срабатывания');
  }
  const ts = nowIso();
  const comment = body.comment?.trim() ? ` Комментарий: ${body.comment.trim()}` : '';
  if (changing) {
    const old = a.status;
    a.status = body.status;
    a.updated_at = ts;
    a.log.push({ ts, actor: actor.login, action: 'status', message: `Статус: ${STATUS_NAMES[old]} → ${STATUS_NAMES[body.status]}.${comment}` });
  } else if (comment) {
    a.log.push({ ts, actor: actor.login, action: 'comment', message: comment.trim() });
  }
  if (body.whitelist_source && a.src_ip) {
    const { cidr } = normalizeCidr(a.src_ip);
    if (!db.whitelist.some((w) => w.cidr === cidr)) addWhitelist(db, cidr, `ложное срабатывание, инцидент #${a.id}`, actor.login);
    a.log.push({ ts, actor: actor.login, action: 'whitelist', message: `Источник ${cidr} добавлен в белый список` });
  }
  return a;
}

function updateRule(db: Db, code: string, body: { enabled?: boolean; severity?: Severity; params?: Record<string, unknown>; reset?: boolean }) {
  const i = db.rules.findIndex((r) => r.code === code.toUpperCase());
  if (i < 0) throw new HttpError(404, 'правило не найдено');
  if (body.reset) {
    db.rules[i] = clone(db.defaults.get(db.rules[i].code)!);
    return db.rules[i];
  }
  const rule = db.rules[i];
  if (body.params) rule.params = { ...rule.params, ...body.params };
  if (body.enabled !== undefined && body.enabled !== null) rule.enabled = body.enabled;
  if (body.severity) rule.severity = body.severity;
  return rule;
}

function checkPassword(login: string, password: string) {
  if (password.length < 10) throw new HttpError(422, 'пароль должен быть не короче 10 символов');
  if (login && password.toLowerCase().includes(login.toLowerCase())) throw new HttpError(422, 'пароль не должен содержать логин');
}

const tokenFor = (u: User): TokenOut => ({ access_token: `demo.${u.id}`, token_type: 'bearer', expires_in: 8 * 3600, user: u });

function currentUser(db: Db, token: string | null): User | null {
  const id = token?.startsWith('demo.') ? Number(token.slice(5)) : NaN;
  return db.users.find((u) => u.id === id && u.is_active) ?? null;
}

// ---------- маршрутизация ----------

type Body = Record<string, unknown> | undefined;

async function route(method: string, path: string, q: Query, body: Body, token: string | null): Promise<unknown> {
  const db = await load();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- тело запроса проверяется по полям ниже
  const b = (body ?? {}) as any;

  if (path === '/auth/config' && method === 'GET') return { self_registration: false };
  if (path === '/auth/login' && method === 'POST') {
    const login = String(b.login ?? '').trim();
    const user = db.users.find((u) => u.login.toLowerCase() === login.toLowerCase() && u.is_active);
    if (!user || !String(b.password ?? '')) throw new HttpError(401, 'неверный логин или пароль');
    user.last_login_at = nowIso();
    return tokenFor(user);
  }

  const me = currentUser(db, token);
  if (!me) throw new HttpError(401, 'требуется вход');
  const admin = () => {
    if (me.role !== 'admin') throw new HttpError(403, 'действие доступно только администратору');
  };
  let m: RegExpExecArray | null;

  // учётные записи
  if (path === '/auth/me' && method === 'GET') return me;
  if (path === '/auth/logout' && method === 'POST') return undefined;
  if (path === '/auth/password' && method === 'POST') {
    checkPassword(me.login, String(b.new_password ?? ''));
    return tokenFor(me);
  }
  if (path === '/auth/users' && method === 'GET') {
    admin();
    return db.users;
  }
  if (path === '/auth/register' && method === 'POST') {
    admin();
    const login = String(b.login ?? '').trim();
    if (!/^[\w.@-]{3,64}$/.test(login)) throw new HttpError(422, 'логин: от 3 до 64 символов — буквы, цифры, . _ - @');
    if (db.users.some((u) => u.login.toLowerCase() === login.toLowerCase())) throw new HttpError(409, 'такой логин уже занят');
    checkPassword(login, String(b.password ?? ''));
    const user: User = {
      id: Math.max(0, ...db.users.map((u) => u.id)) + 1, login, role: b.role === 'admin' ? 'admin' : 'viewer',
      is_active: true, created_at: nowIso(), last_login_at: null,
    };
    db.users.push(user);
    return user;
  }
  if ((m = /^\/auth\/users\/(\d+)$/.exec(path)) && method === 'PATCH') {
    admin();
    const user = db.users.find((u) => u.id === Number(m![1]));
    if (!user) throw new HttpError(404, 'пользователь не найден');
    if (user.id === me.id && (b.role === 'viewer' || b.is_active === false)) {
      throw new HttpError(409, 'нельзя снять права администратора или отключить самого себя');
    }
    const next = { ...user, ...(b.role ? { role: b.role } : {}), ...(typeof b.is_active === 'boolean' ? { is_active: b.is_active } : {}) };
    if (!db.users.some((u) => (u.id === user.id ? next : u).role === 'admin' && (u.id === user.id ? next : u).is_active)) {
      throw new HttpError(409, 'в системе должен остаться хотя бы один активный администратор');
    }
    if (b.password !== undefined && b.password !== null) checkPassword(user.login, String(b.password));
    Object.assign(user, next);
    return user;
  }

  // запросы и статистика
  if (path === '/events' && method === 'GET') return events(db, q);
  if (path === '/events/export.csv' && method === 'GET') return exportCsv(db, q);
  if ((m = /^\/events\/(\d+)$/.exec(path)) && method === 'GET') {
    const e = db.events.find((x) => x.id === Number(m![1]));
    if (!e) throw new HttpError(404, 'событие не найдено');
    return e;
  }
  if (path === '/stats/summary') return summary(db, q);
  if (path === '/stats/timeline') return timeline(db, q);
  if (path === '/stats/top') return top(db, q);
  if (path === '/stats/status-codes') return statusCodes(db, q);

  // инциденты
  if (path === '/alerts' && method === 'GET') return alerts(db, q);
  if ((m = /^\/alerts\/(\d+)$/.exec(path))) {
    if (method === 'GET') return findAlert(db, m[1]);
    if (method === 'PATCH') {
      admin();
      return updateAlert(db, m[1], b, me);
    }
  }

  // правила и белый список
  if (path === '/rules' && method === 'GET') return db.rules;
  if ((m = /^\/rules\/(\w+)$/.exec(path)) && method === 'PATCH') {
    admin();
    return updateRule(db, m[1], b);
  }
  if (path === '/whitelist' && method === 'GET') return db.whitelist;
  if (path === '/whitelist' && method === 'POST') {
    admin();
    return addWhitelist(db, String(b.cidr ?? ''), String(b.comment ?? ''), me.login);
  }
  if ((m = /^\/whitelist\/(\d+)$/.exec(path)) && method === 'DELETE') {
    admin();
    const i = db.whitelist.findIndex((w) => w.id === Number(m![1]));
    if (i < 0) throw new HttpError(404, 'запись не найдена');
    db.whitelist.splice(i, 1);
    return undefined;
  }

  throw new HttpError(404, 'в демо-версии этого раздела API нет');
}

/** Замена fetch для демо-версии: тот же Response, что вернул бы сервер. */
export async function demoFetch(method: string, path: string, params: Params | undefined, body: unknown, token: string | null): Promise<Response> {
  const json = (status: number, data: unknown) =>
    new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
  try {
    const result = await route(method.toUpperCase(), path, toQuery(params), body as Body, token);
    if (result instanceof Response) return result;
    if (result === undefined) return new Response(null, { status: 204 });
    return json(method === 'POST' && (path === '/whitelist' || path === '/auth/register') ? 201 : 200, result);
  } catch (err) {
    if (err instanceof HttpError) return json(err.status, { detail: err.message });
    throw err; // не удалось загрузить данные: api.ts покажет «нет связи с сервером»
  }
}
