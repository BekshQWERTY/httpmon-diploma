import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { AlertPage, download, HttpEvent, Page, Params, Summary } from '../api';
import { IconDownload, IconSearch } from '../components/Icons';
import { Code, Empty, ErrorBox, FilterTag, Segmented } from '../components/ui';
import { CODE_CLASSES, fmtBytes, fmtDateTime, fmtInt, fmtPct, fmtRange, fmtTime, plural, STATUS_TEXT } from '../format';
import { useApi, useDebounced, useTick } from '../hooks';

const PAGE_SIZE = 50;
const CLASS_BY_ID: Record<string, { name: string; range: string }> = Object.fromEntries(
  Object.values(CODE_CLASSES).map((c) => [c.id, c]),
);
const CLASSES = ['', ...Object.keys(CLASS_BY_ID)];
type PeriodId = '15m' | '1h' | '24h' | 'all';
const PERIODS: { id: PeriodId; label: string; ms: number | null }[] = [
  { id: '15m', label: '15 мин', ms: 15 * 60_000 },
  { id: '1h', label: '1 ч', ms: 3_600_000 },
  { id: '24h', label: '24 ч', ms: 86_400_000 },
  { id: 'all', label: 'Всё', ms: null },
];

/** Запись в формате Zeek http.log, восстановленная из полей события. */
function zeekRecord(e: HttpEvent): string {
  const rec: Record<string, unknown> = {
    ts: Date.parse(e.ts) / 1000, uid: e.uid,
    'id.orig_h': e.src_ip, 'id.orig_p': e.src_port, 'id.resp_h': e.dst_ip, 'id.resp_p': e.dst_port,
    trans_depth: e.trans_depth, method: e.method, host: e.host, uri: e.uri, referrer: e.referrer,
    version: e.http_version, user_agent: e.user_agent, request_body_len: e.request_body_len,
    response_body_len: e.response_body_len, status_code: e.status_code, status_msg: e.status_msg,
  };
  return JSON.stringify(Object.fromEntries(Object.entries(rec).filter(([, v]) => v !== null)), null, 2);
}

function EventPanel({ event, onFilterIp }: { event: HttpEvent; onFilterIp: (ip: string) => void }) {
  const [raw, setRaw] = useState(false);
  const source = useApi<Summary>('/stats/summary', { src_ip: event.src_ip });
  const alerts = useApi<AlertPage>('/alerts', { status: 'all', src_ip: event.src_ip, size: 50 });
  const t = Date.parse(event.ts);
  const related = (alerts.data?.items ?? []).filter((a) => Date.parse(a.window_start) <= t && t <= Date.parse(a.window_end));
  const src = source.data;
  const errShare = src?.total ? (src.errors_4xx + src.errors_5xx) / src.total : 0;

  return (
    <aside className="card side-col" aria-label="Карточка запроса">
      <div className="card-head">
        <h2>Запрос</h2>
        <span className="mono muted">{event.uid}</span>
      </div>
      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="mono" style={{ fontSize: 14, lineHeight: 1.5, overflowWrap: 'anywhere' }}>
          <span className="strong">{event.method ?? '—'}</span> {event.uri ?? '—'}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Code code={event.status_code} />
          <span style={{ color: 'var(--text-2)' }}>
            {event.status_code == null ? 'ответа нет' : event.status_msg ?? STATUS_TEXT[event.status_code] ?? ''}
          </span>
        </div>
        {related.map((a) => (
          <Link key={a.id} to={`/alerts?id=${a.id}`} className="inc-link">
            <span className="sq" style={{ background: `var(--sev-${a.severity})` }} />
            <span>Входит в инцидент <span className="mono">#{a.id}</span> · {a.rule_name}</span>
          </Link>
        ))}
      </div>
      <dl className="props" style={{ borderTop: '1px solid var(--divider)' }}>
        <dt>Время</dt><dd>{fmtDateTime(event.ts, true)}</dd>
        <dt>Источник</dt><dd>{event.src_ip}:{event.src_port}</dd>
        <dt>Назначение</dt><dd>{event.dst_ip}:{event.dst_port}</dd>
        <dt>Хост</dt><dd>{event.host ?? '—'}</dd>
        <dt>HTTP</dt><dd>{event.http_version ?? '—'}</dd>
        <dt>Тело запроса</dt><dd>{fmtBytes(event.request_body_len)}</dd>
        <dt>Тело ответа</dt><dd>{fmtBytes(event.response_body_len)}</dd>
        <dt>Referrer</dt><dd>{event.referrer ?? '—'}</dd>
        <dt>User-Agent</dt><dd>{event.user_agent ?? '—'}</dd>
        <dt>Сенсор</dt><dd>{event.sensor}</dd>
      </dl>
      <div className="section">
        <div className="section-title">Источник <span className="mono" style={{ color: 'var(--text)' }}>{event.src_ip}</span> за всё время</div>
        {src ? (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 16px', fontSize: 13.5 }}>
            <span><span className="num strong">{fmtInt(src.total)}</span> {plural(src.total, 'запрос', 'запроса', 'запросов')}</span>
            <span>ошибки <span className={`num strong ${errShare >= 0.05 ? 'warn' : ''}`}>{fmtPct(errShare)}</span></span>
            {src.first_ts && src.last_ts && <span className="muted">{fmtRange(src.first_ts, src.last_ts)}</span>}
          </div>
        ) : <span className="muted">…</span>}
      </div>
      <div className="section btn-row">
        <button type="button" className="btn" onClick={() => onFilterIp(event.src_ip)}>Фильтр по этому IP</button>
        <button type="button" className="btn" aria-expanded={raw} onClick={() => setRaw(!raw)}>
          {raw ? 'Скрыть запись http.log' : 'Запись http.log'}
        </button>
      </div>
      {raw && <div style={{ padding: '0 16px 16px' }}><pre className="pre">{zeekRecord(event)}</pre></div>}
    </aside>
  );
}

export default function Requests() {
  const [sp, setSp] = useSearchParams();
  const get = (k: string) => sp.get(k) ?? '';
  const update = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    next.delete('page');
    setSp(next, { replace: true });
  };

  const [qInput, setQInput] = useState(get('q'));
  const q = useDebounced(qInput, 300);
  useEffect(() => {
    if (q !== get('q')) update({ q });
  }, [q]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => setQInput(get('q')), [sp.get('q')]); // eslint-disable-line react-hooks/exhaustive-deps

  const tick = useTick(30_000);
  const status = get('status');
  const statusIsClass = /^[1-5]xx$/i.test(status);
  const customRange = Boolean(get('from') || get('to'));
  const period = PERIODS.find((p) => p.id === get('period')) ?? PERIODS[3];
  const page = Math.max(1, Number(get('page')) || 1);
  const now = useMemo(() => Date.now(), [tick, period.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const filters: Params = {
    q: get('q'), method: get('method'), status, src_ip: get('src_ip'), host: get('host'),
    from: customRange ? get('from') : period.ms ? new Date(now - period.ms).toISOString() : undefined,
    to: customRange ? get('to') : undefined,
  };
  const list = useApi<Page<HttpEvent>>('/events', { ...filters, page, size: PAGE_SIZE }, tick);
  const items = list.data?.items ?? [];
  const total = list.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const [selId, setSelId] = useState<number | null>(null);
  const selected = items.find((e) => e.id === selId) ?? items[0] ?? null;
  const [exportError, setExportError] = useState<string | null>(null);

  const setPage = (p: number) => {
    const next = new URLSearchParams(sp);
    next.set('page', String(p));
    setSp(next, { replace: true });
  };
  const hasFilters = Boolean(get('q') || get('method') || status || get('src_ip') || get('host') || customRange);

  async function exportCsv() {
    setExportError(null);
    try {
      await download('/events/export.csv', { ...filters, limit: 100_000 }, 'http-events.csv');
    } catch (err) {
      setExportError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Запросы</h1>
          <div className="page-sub">HTTP-транзакции из журнала Zeek http.log</div>
        </div>
        <div className="toolbar">
          {!customRange && (
            <Segmented label="Период" value={period.id} options={PERIODS} onChange={(id) => update({ period: id === 'all' ? null : id })} />
          )}
          <button type="button" className="btn" onClick={exportCsv} disabled={!total}><IconDownload />Экспорт CSV</button>
        </div>
      </header>
      <ErrorBox error={exportError ?? list.error} />

      <section className="card" aria-label="Фильтры" style={{ padding: '12px 16px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="form-grid">
          <label className="field" style={{ flex: '3 1 280px' }}>
            Поиск
            <span className="search">
              <IconSearch />
              <input className="input mono" type="search" value={qInput} onChange={(e) => setQInput(e.target.value)}
                placeholder="URI, IP-адрес или User-Agent" />
            </span>
          </label>
          <label className="field">
            Метод
            <select className="select" value={get('method')} onChange={(e) => update({ method: e.target.value })}>
              <option value="">Все методы</option>
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>
          <label className="field">
            IP-адрес источника
            <input className="input mono" value={get('src_ip')} onChange={(e) => update({ src_ip: e.target.value.trim() })} placeholder="например, 172.20.0.1" />
          </label>
          <button type="button" className="btn" style={{ height: 34, flex: 'none' }} disabled={!hasFilters}
            onClick={() => { setQInput(''); setSp({}, { replace: true }); }}>Сбросить</button>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px 16px' }}>
          <div className="chips" role="group" aria-label="Код ответа">
            <span className="muted" style={{ fontSize: 13, marginRight: 4 }}>Код ответа</span>
            {CLASSES.map((c) => (
              <button key={c || 'all'} type="button" className="chip" style={{ fontFamily: 'var(--font)' }}
                aria-pressed={c === '' ? !status : status.toLowerCase() === c}
                title={c ? `коды ответа ${CLASS_BY_ID[c].range}` : undefined}
                onClick={() => update({ status: c })}>{c ? CLASS_BY_ID[c].name : 'Все'}</button>
            ))}
          </div>
          {status && !statusIsClass && <FilterTag label="код" onRemove={() => update({ status: null })}>Код: <span className="mono">{status}</span></FilterTag>}
          {customRange && (
            <FilterTag label="период" onRemove={() => update({ from: null, to: null })}>
              Период: {get('from') && get('to') ? fmtRange(get('from'), get('to')) : get('from') ? `с ${fmtDateTime(get('from'))}` : `до ${fmtDateTime(get('to'))}`}
            </FilterTag>
          )}
          {get('host') && <FilterTag label="хост" onRemove={() => update({ host: null })}>Хост: <span className="mono">{get('host')}</span></FilterTag>}
        </div>
      </section>

      <div className="cols top">
        <section className="card main-col" aria-label="Список запросов">
          <div className="table-wrap">
            <table className="data fixed" style={{ minWidth: 800 }}>
              <colgroup>
                <col style={{ width: 34 }} /><col style={{ width: 124 }} /><col style={{ width: 176 }} /><col style={{ width: 64 }} />
                <col /><col style={{ width: 58 }} /><col style={{ width: 80 }} /><col style={{ width: 150 }} />
              </colgroup>
              <thead>
                <tr>
                  <th><span className="visually-hidden">Выбор</span></th><th>Время ↓</th><th>Источник</th><th>Метод</th>
                  <th>URI</th><th>Код</th><th className="right">Ответ</th><th>User-Agent</th>
                </tr>
              </thead>
              <tbody>
                {items.map((e) => {
                  const active = selected?.id === e.id;
                  return (
                    <tr key={e.id} className="clickable" aria-selected={active} tabIndex={0}
                      onClick={() => setSelId(e.id)}
                      onKeyDown={(k) => { if (k.key === 'Enter' || k.key === ' ') { k.preventDefault(); setSelId(e.id); } }}>
                      <td>{active ? <span className="sq" style={{ background: 'var(--accent)' }} /> : null}</td>
                      <td className="mono" style={{ color: 'var(--text-2)' }} title={fmtDateTime(e.ts, true)}>{fmtTime(e.ts, true)}</td>
                      <td className="mono">{e.src_ip}:{e.src_port}</td>
                      <td className="mono" style={{ color: 'var(--text-2)', fontWeight: e.method === 'GET' ? 400 : 600 }}>{e.method ?? '—'}</td>
                      <td className="mono" title={e.uri ?? ''}>{e.uri ?? '—'}</td>
                      <td><Code code={e.status_code} /></td>
                      <td className="mono right" style={{ color: 'var(--text-2)' }}>{fmtBytes(e.response_body_len)}</td>
                      <td className="mono muted" title={e.user_agent ?? ''}>{e.user_agent ?? '—'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!items.length && !list.loading && (
              <Empty>{hasFilters ? 'Нет запросов, подходящих под фильтры.' : 'Запросов пока нет.'}</Empty>
            )}
          </div>
          <div className="card-foot">
            <span>
              {total ? `Показаны ${fmtInt((page - 1) * PAGE_SIZE + 1)}–${fmtInt(Math.min(page * PAGE_SIZE, total))} из ${fmtInt(total)}` : 'Нет записей'}
              {list.loading ? ' · загрузка…' : ''}
            </span>
            <div className="btn-row">
              <button type="button" className="btn btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>‹ Назад</button>
              <span className="num">стр. {page} из {pages}</span>
              <button type="button" className="btn btn-sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Вперёд ›</button>
            </div>
          </div>
        </section>

        {selected ? (
          <EventPanel key={selected.id} event={selected} onFilterIp={(ip) => update({ src_ip: ip })} />
        ) : (
          <aside className="card side-col"><Empty>Выберите запрос в таблице</Empty></aside>
        )}
      </div>
    </>
  );
}
