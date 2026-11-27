import { useMemo } from 'react';
import { Link, useSearchParams } from 'react-router';
import { Alert, AlertPage, StatusCount, Summary, TimelinePoint, TopItem } from '../api';
import { Band, Bar, Legend, TrafficChart } from '../components/Charts';
import { IconRefresh } from '../components/Icons';
import { Card, Empty, ErrorBox, MiniBar, Segmented, Sev, StatusTag } from '../components/ui';
import { fmtInt, fmtPct, fmtShortRange, fmtTime, plural, SEVERITY_RANK, STATUS_TEXT } from '../format';
import { useApi, useTick } from '../hooks';

type PeriodId = '15m' | '1h' | '24h' | '7d' | 'all';
const PERIODS: { id: PeriodId; label: string; ms: number | null; interval: number | null }[] = [
  { id: '15m', label: '15 мин', ms: 15 * 60_000, interval: 30 },
  { id: '1h', label: '1 ч', ms: 3_600_000, interval: 60 },
  { id: '24h', label: '24 ч', ms: 86_400_000, interval: 1800 },
  { id: '7d', label: '7 дн', ms: 7 * 86_400_000, interval: 10_800 },
  { id: 'all', label: 'Всё время', ms: null, interval: null },
];
/** Интервалы, на которые делятся сутки: границы столбцов совпадают с date_bin на сервере. */
const NICE_INTERVALS = [10, 30, 60, 300, 600, 1800, 3600, 10_800, 21_600, 43_200, 86_400];

function fillBars(points: TimelinePoint[], from: number, to: number, intervalS: number): Bar[] {
  const step = intervalS * 1000;
  const byTime = new Map(points.map((p) => [Date.parse(p.bucket), p]));
  const bars: Bar[] = [];
  for (let t = Math.floor(from / step) * step; t < to && bars.length < 500; t += step) {
    const p = byTime.get(t);
    bars.push({ t, c2: p?.c2xx ?? 0, c3: p?.c3xx ?? 0, c4: p?.c4xx ?? 0, c5: p?.c5xx ?? 0, other: p?.other ?? 0 });
  }
  return bars;
}

/** Меньше 10 в минуту — с одним знаком после запятой, иначе целое. */
const perMinute = (x: number) => (x < 10 ? x.toFixed(1).replace('.', ',') : fmtInt(Math.round(x)));

const CODE_COLORS: Record<number, string> = { 2: 'var(--c2)', 3: 'var(--c3)', 4: 'var(--c4)', 5: 'var(--c5)' };

export default function Overview() {
  const [sp, setSp] = useSearchParams();
  const period = PERIODS.find((p) => p.id === sp.get('period')) ?? PERIODS[1];
  const tick = useTick(30_000);
  const now = useMemo(() => Date.now(), [tick, period.id]); // eslint-disable-line react-hooks/exhaustive-deps
  const range = period.ms ? { from: new Date(now - period.ms).toISOString(), to: new Date(now).toISOString() } : {};

  const summary = useApi<Summary>('/stats/summary', range, tick);
  const span = period.ms
    ? { from: now - period.ms, to: now }
    : summary.data?.first_ts && summary.data.last_ts
      ? { from: Date.parse(summary.data.first_ts), to: Date.parse(summary.data.last_ts) + 1000 }
      : null;
  const interval = period.interval ?? (span ? NICE_INTERVALS.find((s) => s * 60 * 1000 >= span.to - span.from) ?? 86_400 : null);

  const timeline = useApi<TimelinePoint[]>(span && interval ? '/stats/timeline' : null, { ...range, interval: interval ?? undefined }, tick);
  const codes = useApi<StatusCount[]>('/stats/status-codes', range, tick);
  const paths = useApi<TopItem[]>('/stats/top', { ...range, field: 'path', limit: 10 }, tick);
  const sources = useApi<TopItem[]>('/stats/top', { ...range, field: 'src_ip', limit: 7 }, tick);
  const openAlerts = useApi<AlertPage>('/alerts', { status: 'open', size: 200 }, tick);
  const periodAlerts = useApi<AlertPage>('/alerts', { status: 'all', size: 200, ...range }, tick);

  const s = summary.data;
  const open = openAlerts.data?.items ?? [];
  const openBySource = new Map<string, Alert>();
  for (const a of open) {
    if (!a.src_ip) continue;
    const prev = openBySource.get(a.src_ip);
    if (!prev || SEVERITY_RANK[a.severity] > SEVERITY_RANK[prev.severity]) openBySource.set(a.src_ip, a);
  }
  const highOpen = open.filter((a) => a.severity === 'high').length;

  const bars = span && interval && timeline.data ? fillBars(timeline.data, span.from, span.to, interval) : [];
  const totals = bars.reduce((acc, b) => ({ c2: acc.c2 + b.c2, c3: acc.c3 + b.c3, c4: acc.c4 + b.c4, c5: acc.c5 + b.c5 }), { c2: 0, c3: 0, c4: 0, c5: 0 });
  const bands: Band[] = (periodAlerts.data?.items ?? [])
    .filter((a) => a.severity !== 'low')
    .map((a) => ({ id: a.id, start: Date.parse(a.window_start), end: Date.parse(a.window_end), label: `#${a.id} · ${a.rule_code}`, severity: a.severity }));

  const minutes = span ? Math.max(1, (span.to - span.from) / 60_000) : 1;
  const error = summary.error ?? timeline.error ?? codes.error ?? paths.error ?? sources.error ?? openAlerts.error;
  const codeList = codes.data ?? [];
  const maxCode = Math.max(1, ...codeList.map((c) => c.count));
  const maxPath = Math.max(1, ...(paths.data ?? []).map((p) => p.count));
  const maxSource = Math.max(1, ...(sources.data ?? []).map((p) => p.count));

  const reloadAll = () => [summary, timeline, codes, paths, sources, openAlerts, periodAlerts].forEach((x) => x.reload());

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Обзор</h1>
          <div className="page-sub">
            HTTP-трафик · {span ? fmtShortRange(new Date(span.from).toISOString(), new Date(span.to).toISOString()) : 'данных пока нет'}
          </div>
        </div>
        <div className="toolbar">
          <Segmented label="Период" value={period.id} options={PERIODS}
            onChange={(id) => setSp(id === '1h' ? {} : { period: id }, { replace: true })} />
          <span className="muted" style={{ fontSize: 13 }}>Обновлено {fmtTime(now)}</span>
          <button type="button" className="btn btn-icon" aria-label="Обновить" onClick={reloadAll}><IconRefresh /></button>
        </div>
      </header>

      <ErrorBox error={error} />

      <section className="card kpis" aria-label="Ключевые показатели">
        <div className="kpi">
          <div className="kpi-label">Запросы</div>
          <div className="kpi-value">{fmtInt(s?.total)}</div>
          <div className="kpi-note">≈ {perMinute((s?.total ?? 0) / minutes)} в минуту</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Уникальные IP-адреса</div>
          <div className="kpi-value">{fmtInt(s?.unique_src)}</div>
          <div className="kpi-note">с открытыми инцидентами: {openBySource.size}</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Ошибки клиента <span className="faint">· коды 400–499</span></div>
          <div className={`kpi-value ${s && s.share_4xx > 0.05 ? 'warn' : ''}`}>{s ? fmtPct(s.share_4xx) : '—'}</div>
          <div className={`kpi-note ${s && s.share_4xx > 0.05 ? 'warn' : ''}`}>
            {fmtInt(s?.errors_4xx ?? 0)} {plural(s?.errors_4xx ?? 0, 'ответ', 'ответа', 'ответов')}{s && s.share_4xx > 0.05 ? ' · выше 5 %' : ''}
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Ошибки сервера <span className="faint">· коды 500–599</span></div>
          <div className={`kpi-value ${s && s.share_5xx > 0.01 ? 'bad' : ''}`}>{s ? fmtPct(s.share_5xx) : '—'}</div>
          <div className={`kpi-note ${s && s.share_5xx > 0.01 ? 'bad' : ''}`}>
            {fmtInt(s?.errors_5xx ?? 0)} {plural(s?.errors_5xx ?? 0, 'ответ', 'ответа', 'ответов')}{s && s.share_5xx > 0.01 ? ' · выше 1 %' : ''}
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Открытые инциденты</div>
          <div className={`kpi-value ${highOpen ? 'bad' : ''}`}>{fmtInt(openAlerts.data?.counts.open ?? 0)}</div>
          <div className={`kpi-note ${highOpen ? 'bad' : ''}`}>{highOpen} высокого уровня</div>
        </div>
      </section>

      <Card title="Запросы по времени" meta={<Legend totals={totals} />}>
        {bars.length && s?.total ? (
          <TrafficChart bars={bars} stepMs={(interval ?? 60) * 1000} bands={bands} />
        ) : (
          <Empty>За выбранный период запросов нет. Проверьте, что стенд запущен: <span className="mono">docker compose ps</span></Empty>
        )}
      </Card>

      <div className="cols">
        <Card title="Коды ответа" meta="доля от всех запросов">
          {codeList.length ? (
            <div style={{ padding: '6px 0' }}>
              {codeList.map((c) => {
                const cls = c.status_code ? Math.floor(c.status_code / 100) : 0;
                return (
                  <div key={String(c.status_code)} style={{ display: 'grid', gridTemplateColumns: '44px minmax(0,1fr) 56px 52px', alignItems: 'center', gap: 12, padding: '5px 16px' }}>
                    <span className={`code ${c.status_code ? `code-${cls}` : 'code-none'}`} style={{ justifySelf: 'start' }}>{c.status_code ?? '—'}</span>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}>
                      <span className="ellipsis" style={{ fontSize: 13, color: 'var(--text-2)' }}>
                        {c.status_code ? STATUS_TEXT[c.status_code] ?? 'Код ответа' : 'Нет ответа'}
                      </span>
                      <div className="track"><span style={{ width: `${Math.max(0.6, (c.count / maxCode) * 100)}%`, background: CODE_COLORS[cls] ?? 'var(--c-other)' }} /></div>
                    </div>
                    <span className="mono right">{fmtInt(c.count)}</span>
                    <span className="muted num right" style={{ fontSize: 13 }}>{s?.total ? fmtPct(c.count / s.total) : '—'}</span>
                  </div>
                );
              })}
            </div>
          ) : <Empty>Нет данных</Empty>}
        </Card>

        <Card title="Популярные пути" meta="без параметров запроса" className="wide">
          <div className="table-wrap">
            <table className="data fixed" style={{ minWidth: 420 }}>
              <colgroup><col /><col style={{ width: 150 }} /><col style={{ width: 90 }} /></colgroup>
              <thead><tr><th>Путь</th><th className="right">Запросов</th><th className="right">Ошибки</th></tr></thead>
              <tbody>
                {(paths.data ?? []).map((p) => {
                  const share = p.count ? p.errors / p.count : 0;
                  return (
                    <tr key={p.value ?? '—'}>
                      <td className="mono"><Link to={`/requests?q=${encodeURIComponent(p.value ?? '')}`} style={{ color: 'var(--text)' }}>{p.value ?? '—'}</Link></td>
                      <td className="right"><span className="bar-cell"><MiniBar share={p.count / maxPath} /><span className="mono" style={{ minWidth: 44 }}>{fmtInt(p.count)}</span></span></td>
                      <td className={`right num ${share >= 0.05 ? 'warn strong' : ''}`}>{fmtPct(share)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!paths.data?.length && <Empty>Нет данных</Empty>}
          </div>
        </Card>
      </div>

      <div className="cols">
        <Card title="Источники запросов" meta={`топ-${sources.data?.length ?? 0} из ${fmtInt(s?.unique_src ?? 0)}`} className="wide">
          <div className="table-wrap">
            <table className="data fixed" style={{ minWidth: 520 }}>
              <colgroup><col style={{ width: 150 }} /><col /><col style={{ width: 80 }} /><col style={{ width: 130 }} /></colgroup>
              <thead><tr><th>IP-адрес</th><th className="right">Запросов</th><th className="right">Ошибки</th><th>Инцидент</th></tr></thead>
              <tbody>
                {(sources.data ?? []).map((src) => {
                  const share = src.count ? src.errors / src.count : 0;
                  const alert = src.value ? openBySource.get(src.value) : undefined;
                  return (
                    <tr key={src.value ?? '—'}>
                      <td className="mono"><Link to={`/requests?src_ip=${encodeURIComponent(src.value ?? '')}`} style={{ color: 'var(--text)' }}>{src.value}</Link></td>
                      <td className="right"><span className="bar-cell"><MiniBar share={src.count / maxSource} width={56} /><span className="mono" style={{ minWidth: 40 }}>{fmtInt(src.count)}</span></span></td>
                      <td className={`right num ${share >= 0.05 ? 'warn strong' : ''}`}>{fmtPct(share)}</td>
                      <td>
                        {alert ? (
                          <Link to={`/alerts?id=${alert.id}`} className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            <span className="sq" style={{ background: `var(--sev-${alert.severity})` }} />#{alert.id} · {alert.rule_code}
                          </Link>
                        ) : <span className="faint">—</span>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!sources.data?.length && <Empty>Нет данных</Empty>}
          </div>
        </Card>

        <Card title="Открытые инциденты" meta={<Link to="/alerts">Все инциденты</Link>} className="flex">
          {open.slice(0, 6).map((a) => (
            <Link key={a.id} to={`/alerts?id=${a.id}`} className="list-row">
              <span className="sq" style={{ background: `var(--sev-${a.severity})`, marginTop: 6 }} />
              <span style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: '1 1 auto' }}>
                <span style={{ display: 'flex', alignItems: 'baseline', gap: 8, minWidth: 0 }}>
                  <span className="mono muted">#{a.id}</span>
                  <span className="ellipsis" style={{ fontWeight: 500 }}>{a.rule_name}</span>
                </span>
                <span className="muted" style={{ fontSize: 13 }}>
                  <span className="mono">{a.src_ip ?? 'весь трафик'}</span> · {fmtShortRange(a.window_start, a.window_end)} · {fmtInt(a.events_count)} {plural(a.events_count, 'событие', 'события', 'событий')}
                </span>
              </span>
              <span style={{ alignSelf: 'center' }}><StatusTag status={a.status} /></span>
            </Link>
          ))}
          {!open.length && <Empty>Открытых инцидентов нет</Empty>}
          <div className="card-foot" style={{ marginTop: 'auto' }}>
            {highOpen ? <Sev level="high" suffix={` уровень: ${highOpen}`} /> : <span>Детектор проверяет новые события каждые 10 с</span>}
          </div>
        </Card>
      </div>
    </>
  );
}
