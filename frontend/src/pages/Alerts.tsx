import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { api, queryString, AlertDetail, AlertPage, AlertStatus } from '../api';
import { useAuth } from '../auth';
import { IncidentBars } from '../components/Charts';
import { Empty, ErrorBox, Highlight, Sev, StatusTag } from '../components/ui';
import { CATEGORY_NAMES, fmtDateTime, fmtInt, fmtPct, fmtRange, fmtShortRange, fmtTime, plural, STATUS_NAMES } from '../format';
import { useApi, useTick } from '../hooks';

type Tab = 'open' | 'new' | 'in_progress' | 'closed' | 'false_positive' | 'all';
const TABS: { id: Tab; label: string }[] = [
  { id: 'open', label: 'Открытые' },
  { id: 'new', label: 'Новые' },
  { id: 'in_progress', label: 'В работе' },
  { id: 'closed', label: 'Закрытые' },
  { id: 'false_positive', label: 'Ложные' },
  { id: 'all', label: 'Все' },
];

const CHECKS: Record<string, string[]> = {
  R1: ['Не совпадает ли источник с легитимной интеграцией или мониторингом', 'Ограничить частоту запросов (rate limiting) для этого адреса'],
  R2: ['Какие пути вернули 200 — их нашёл сканер', 'Нет ли среди найденных служебных путей: /admin, /.git, /backup'],
  R3: ['Были ли успешные входы (200) с этого адреса после серии отказов', 'Ограничить частоту запросов к странице входа или заблокировать адрес'],
  R4: ['Какие коды получили запросы с совпадениями: 500 — повод проверить обработку параметров', 'Проверить параметризацию запросов и экранирование в затронутых эндпоинтах'],
  R5: ['Есть ли у этого источника другие инциденты', 'Для служебных клиентов (мониторинг, интеграции) — добавить адрес в белый список'],
  R6: ['Журналы приложения за это окно: причина ошибок', 'Нет ли одновременных инцидентов R4 — атака могла вызвать ошибки'],
  R7: ['Совпадает ли рост с плановыми работами или выгрузками', 'Нет ли одновременного роста ошибок клиента (коды 400–499) и сервера (500–599)'],
};

function thresholdText(a: AlertDetail): string {
  const p = a.details.params ?? {};
  switch (a.rule_code) {
    case 'R1': return `≥ ${p.threshold} запросов за ${p.window_seconds} с`;
    case 'R2': return `≥ ${p.threshold} ответов 404 за ${p.window_seconds} с`;
    case 'R3': return `≥ ${p.threshold} ответов ${(p.statuses as number[] | undefined)?.join('/') ?? '401/403'} за ${p.window_seconds} с`;
    case 'R4': return 'сигнатуры атак в декодированном URI';
    case 'R5': return 'сигнатуры сканеров и клиентов в User-Agent';
    case 'R6': return `доля ошибок сервера (коды 500–599) ≥ ${fmtPct(Number(p.min_share ?? 0), 0)} за ${p.window_seconds} с`;
    case 'R7': return `z-оценка ≥ ${p.z_threshold} к среднему за ${p.baseline_minutes} мин`;
    default: return '—';
  }
}

/** Точки графика инцидента: интервалы правила с заполненными пропусками. */
function incidentPoints(a: AlertDetail): { t: number; v: number }[] {
  const buckets = Object.entries(a.details.buckets ?? {}).map(([k, v]) => ({ t: Date.parse(k), v }));
  if (!buckets.length) return [];
  buckets.sort((x, y) => x.t - y.t);
  const windowS = Number(a.details.params?.window_seconds ?? 60);
  const step = (['R1', 'R2', 'R3', 'R6'].includes(a.rule_code) ? windowS : 60) * 1000;
  const byTime = new Map(buckets.map((b) => [b.t, b.v]));
  const points: { t: number; v: number }[] = [];
  for (let t = buckets[0].t - step; t <= buckets[buckets.length - 1].t + step && points.length < 60; t += step) {
    points.push({ t, v: byTime.get(t) ?? 0 });
  }
  return points.slice(-40);
}

function codeTone(code: number | null): string {
  if (code == null) return 'muted';
  if (code >= 500) return 'bad';
  if (code >= 400) return 'warn';
  return 'muted';
}

const BAR_COLOR: Record<string, string> = {
  R1: 'var(--c2)', R2: 'var(--c4)', R3: 'var(--c4)', R4: '#5B6475', R5: '#5B6475', R6: 'var(--c5)', R7: 'var(--c2)',
};

function Actions({ alert, onDone }: { alert: AlertDetail; onDone: () => void }) {
  const [comment, setComment] = useState('');
  const [whitelist, setWhitelist] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function change(status: AlertStatus) {
    setBusy(true);
    setError(null);
    try {
      await api(`/alerts/${alert.id}`, {
        method: 'PATCH',
        body: { status, comment: comment || null, whitelist_source: status === 'false_positive' && whitelist },
      });
      setComment('');
      setWhitelist(false);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const open = alert.status === 'new' || alert.status === 'in_progress';
  return (
    <div className="section" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <label className="field">
        Комментарий (необязательно)
        <textarea className="textarea" rows={2} maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} />
      </label>
      {open && alert.src_ip && (
        <label className="check">
          <input type="checkbox" checked={whitelist} onChange={(e) => setWhitelist(e.target.checked)} />
          <span>При ложном срабатывании добавить <span className="mono">{alert.src_ip}</span> в белый список</span>
        </label>
      )}
      <ErrorBox error={error} />
      <div className="btn-row">
        {alert.status === 'new' && <button type="button" className="btn btn-primary" disabled={busy} onClick={() => change('in_progress')}>Взять в работу</button>}
        {open && (
          <button type="button" className={`btn ${alert.status === 'in_progress' ? 'btn-primary' : ''}`} disabled={busy} onClick={() => change('closed')}>Закрыть</button>
        )}
        {open && <button type="button" className="btn" disabled={busy} onClick={() => change('false_positive')}>Ложное срабатывание</button>}
        {!open && <button type="button" className="btn" disabled={busy} onClick={() => change('new')}>Открыть снова</button>}
        {comment.trim() && <button type="button" className="btn" disabled={busy} onClick={() => change(alert.status)}>Только комментарий</button>}
      </div>
    </div>
  );
}

type PanelTab = 'summary' | 'requests' | 'handling';

function AlertPanel({ id, refresh, onChanged }: { id: number; refresh: number; onChanged: () => void }) {
  const { user } = useAuth();
  const [version, setVersion] = useState(0);
  const [tab, setTab] = useState<PanelTab>('summary');
  const detail = useApi<AlertDetail>(`/alerts/${id}`, undefined, `${refresh}:${version}`);
  const a = detail.data;
  if (detail.error && !a) return <aside className="card side-col"><div className="card-body"><ErrorBox error={detail.error} /></div></aside>;
  if (!a || a.id !== id) return <aside className="card side-col"><Empty>Загрузка…</Empty></aside>;

  const points = incidentPoints(a);
  const p = a.details.params ?? {};
  const threshold = ['R1', 'R2', 'R3'].includes(a.rule_code) ? Number(p.threshold) : undefined;
  const samples = [...(a.details.samples ?? [])].reverse();
  const matches = Object.entries(a.details.matches ?? {}).sort((x, y) => y[1] - x[1]);
  const peak = a.rule_code === 'R7' ? Object.values(a.details.per_bucket ?? {}).sort((x, y) => (y.z ?? 0) - (x.z ?? 0))[0] : undefined;
  // Один столбец ничего не показывает — график нужен, когда есть порог или несколько интервалов
  const showChart = threshold !== undefined ? points.length > 0 : points.filter((x) => x.v > 0).length > 1;
  const tabs: { id: PanelTab; label: string; count?: number }[] = [
    { id: 'summary', label: 'Сводка' },
    { id: 'requests', label: 'Запросы', count: a.events_count },
    { id: 'handling', label: 'Статус и журнал', count: a.log.length },
  ];

  return (
    <aside className="card side-col incident-panel" aria-label="Карточка инцидента">
      <div className="card-head">
        <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span className="mono strong">#{a.id}</span>
          <span className="mono muted">{a.rule_code}</span>
          <Sev level={a.severity} suffix=" уровень" />
        </span>
        <StatusTag status={a.status} full />
      </div>
      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 4, paddingBottom: 8 }}>
        <h2 style={{ fontSize: 16, fontWeight: 600, letterSpacing: '-0.01em' }}>{a.rule_name}</h2>
        <p style={{ margin: 0, color: 'var(--text-2)' }}>{a.description}</p>
      </div>
      <div className="tabs" role="group" aria-label="Разделы карточки" style={{ padding: '0 16px' }}>
        {tabs.map((t) => (
          <button key={t.id} type="button" aria-pressed={t.id === tab} onClick={() => setTab(t.id)}>
            {t.label}{t.count !== undefined && <span className="count">{fmtInt(t.count)}</span>}
          </button>
        ))}
      </div>

      <div className="panel-scroll">
        {tab === 'summary' && (
          <>
            <dl className="props">
              <dt>Источник</dt><dd>{a.src_ip ?? 'весь трафик'}</dd>
              {a.details.user_agent !== undefined && <><dt>User-Agent</dt><dd>{a.details.user_agent ?? '—'}</dd></>}
              <dt>Окно</dt><dd>{fmtRange(a.window_start, a.window_end)}</dd>
              <dt>События</dt><dd>{fmtInt(a.events_count)}</dd>
              <dt>Условие</dt><dd className="plain">{thresholdText(a)}</dd>
              {peak && <><dt>Пик</dt><dd className="plain">{fmtInt(peak.count)} запросов/мин при среднем {fmtInt(Math.round(peak.mean))}, z = {String(peak.z).replace('.', ',')}</dd></>}
            </dl>
            {matches.length > 0 && (
              <div className="section">
                <div className="section-title">Совпадения</div>
                <div className="btn-row">
                  {matches.map(([k, n]) => (
                    <span key={k} className="code code-4" style={{ fontWeight: 400 }}>{CATEGORY_NAMES[k] ?? k} · {fmtInt(n)}</span>
                  ))}
                </div>
              </div>
            )}
            {showChart && (
              <div className="section">
                <div className="section-title">События по интервалам</div>
                <IncidentBars points={points} threshold={threshold} color={BAR_COLOR[a.rule_code] ?? 'var(--c2)'}
                  thresholdLabel={threshold !== undefined ? `порог ${threshold}` : undefined} />
              </div>
            )}
            <div className="section">
              <div className="section-title">Что проверить</div>
              <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 3, color: '#2F3540' }}>
                {(CHECKS[a.rule_code] ?? []).map((c) => <li key={c}>{c}</li>)}
              </ul>
            </div>
          </>
        )}

        {tab === 'requests' && (
          <div className="section">
            <div className="section-title">
              <span>{samples.length ? `Последние ${samples.length} из ${fmtInt(a.events_count)}` : 'Примеры запросов'}</span>
              <Link to={`/requests${queryString(a.events_filter)}`}>
                {a.src_ip ? `Все ${fmtInt(a.events_count)} ${plural(a.events_count, 'запрос', 'запроса', 'запросов')}` : 'Запросы за окно'} →
              </Link>
            </div>
            {samples.length ? (
              <div className="samples">
                {samples.map((s) => {
                  const m = s.matches?.[0];
                  const text = s.decoded ?? s.uri ?? '—';
                  return (
                    <div key={s.id} className="sample" title={s.uri ?? ''}>
                      <span className="muted">{fmtTime(s.ts, true)}</span>
                      <span style={{ color: 'var(--text-2)' }}>{s.method ?? '—'}</span>
                      <span style={{ overflowWrap: 'anywhere' }}><Highlight text={text} fragment={m?.fragment} /></span>
                      <span className={`right ${codeTone(s.status_code)}`}>{s.status_code ?? '—'}</span>
                    </div>
                  );
                })}
              </div>
            ) : <div className="muted" style={{ fontSize: 13.5 }}>Аномалия по общему объёму трафика — отдельные запросы не выделяются.</div>}
          </div>
        )}

        {tab === 'handling' && (
          <>
            {user?.role === 'admin' ? (
              <Actions alert={a} onDone={() => { setVersion((v) => v + 1); onChanged(); }} />
            ) : (
              <div className="section muted" style={{ fontSize: 13.5 }}>Статус инцидента меняет администратор.</div>
            )}
            <div className="section" style={{ paddingBottom: 16 }}>
              <div className="section-title">Журнал</div>
              <div className="journal">
                {a.log.map((l, i) => (
                  <div key={i} style={{ display: 'contents' }}>
                    <span className="mono muted" title={fmtDateTime(l.ts)}>{fmtTime(l.ts)}</span>
                    <span>{l.actor === 'detector' ? '' : <span className="strong">{l.actor}: </span>}{l.message}</span>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </aside>
  );
}

export default function Alerts() {
  const [sp, setSp] = useSearchParams();
  const tab = (TABS.find((t) => t.id === sp.get('tab'))?.id ?? 'open') as Tab;
  const tick = useTick(15_000);
  const [changed, setChanged] = useState(0);
  const list = useApi<AlertPage>('/alerts', { status: tab, size: 200 }, `${tick}:${changed}`);
  const items = list.data?.items ?? [];
  const counts = list.data?.counts ?? {};
  const requested = Number(sp.get('id')) || null;
  const selectedId = requested ?? items[0]?.id ?? null;

  const select = (id: number) => {
    const next = new URLSearchParams(sp);
    next.set('id', String(id));
    setSp(next, { replace: true });
  };
  const setTab = (id: Tab) => setSp(id === 'open' ? {} : { tab: id }, { replace: true });

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Инциденты</h1>
          <div className="page-sub">Срабатывания детектора аномалий · правила R1–R7</div>
        </div>
        <Link to="/rules" className="btn" style={{ textDecoration: 'none', color: 'var(--text)' }}>Настроить правила</Link>
      </header>
      <ErrorBox error={list.error} />

      <div className="tabs" role="group" aria-label="Фильтр по статусу">
        {TABS.map((t) => (
          <button key={t.id} type="button" aria-pressed={t.id === tab} onClick={() => setTab(t.id)}>
            {t.label}<span className="count">{fmtInt(counts[t.id] ?? 0)}</span>
          </button>
        ))}
      </div>

      <div className="cols top">
        <section className="card main-col" aria-label="Список инцидентов">
          <div className="table-wrap">
            <table className="data fixed" style={{ minWidth: 600 }}>
              <colgroup>
                <col style={{ width: 100 }} /><col /><col style={{ width: 170 }} />
                <col style={{ width: 84 }} /><col style={{ width: 96 }} />
              </colgroup>
              <thead>
                <tr><th>Уровень</th><th>Инцидент</th><th>Источник, время</th><th className="right">События</th><th>Статус</th></tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id} className="clickable" aria-selected={a.id === selectedId} tabIndex={0}
                    onClick={() => select(a.id)}
                    onKeyDown={(k) => { if (k.key === 'Enter' || k.key === ' ') { k.preventDefault(); select(a.id); } }}>
                    <td><Sev level={a.severity} /></td>
                    <td className="wrap">
                      <div className="ellipsis" style={{ fontWeight: 500 }}>{a.rule_name}</div>
                      <div className="ellipsis muted" style={{ fontSize: 13 }}>#{a.id} · {a.rule_code} · {a.description}</div>
                    </td>
                    <td className="wrap">
                      <div className="mono ellipsis">{a.src_ip ?? 'весь трафик'}</div>
                      <div className="mono ellipsis muted" title={fmtRange(a.window_start, a.window_end)}>{fmtShortRange(a.window_start, a.window_end)}</div>
                    </td>
                    <td className="mono right">{fmtInt(a.events_count)}</td>
                    <td><StatusTag status={a.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!items.length && !list.loading && <Empty>В этой категории инцидентов нет.</Empty>}
          </div>
          {items.length > 0 && (
            <div className="card-foot">
              <span>{fmtInt(list.data?.total ?? 0)} {plural(list.data?.total ?? 0, 'инцидент', 'инцидента', 'инцидентов')} · {STATUS_NAMES[tab] ?? TABS.find((t) => t.id === tab)?.label}</span>
              <span>Обновляется каждые 15 с</span>
            </div>
          )}
        </section>

        {selectedId ? (
          <AlertPanel key={selectedId} id={selectedId} refresh={tick} onChanged={() => setChanged((c) => c + 1)} />
        ) : (
          <aside className="card side-col"><Empty>Выберите инцидент</Empty></aside>
        )}
      </div>
    </>
  );
}
