import { FormEvent, useEffect, useState } from 'react';
import { api, Rule, Severity, WhitelistEntry } from '../api';
import { useAuth } from '../auth';
import { Card, Empty, ErrorBox } from '../components/ui';
import { CATEGORY_NAMES, fmtDateTime, SEVERITY_NAMES } from '../format';
import { useApi } from '../hooks';

const PARAM_LABELS: Record<string, string> = {
  window_seconds: 'Окно, с',
  threshold: 'Порог, событий за окно',
  statuses: 'Коды ответа',
  categories: 'Категории сигнатур',
  scanners: 'Сканеры: подстроки User-Agent',
  clients: 'Консольные клиенты: начало User-Agent',
  flag_empty: 'Отмечать пустой User-Agent',
  min_share: 'Порог доли ошибок, %',
  min_requests: 'Мин. число запросов',
  z_threshold: 'Порог z-оценки',
  baseline_minutes: 'Базовый период, мин',
  min_baseline_minutes: 'Мин. накопленная история, мин',
};

type Draft = { enabled: boolean; severity: Severity; params: Record<string, string | boolean | string[]> };

/** Доли (0–1) в форме показываются в процентах: 0.2 → 20. */
const PERCENT_PARAMS = new Set(['min_share']);
const toPercent = (v: unknown) => String(Math.round(Number(v) * 10000) / 100);

/** Условие срабатывания правила обычными словами — по значениям, которые сейчас в форме. */
function triggerText(rule: Rule, p: Draft['params']): string | null {
  const v = (k: string) => String(p[k] ?? '').trim() || '?';
  switch (rule.code) {
    case 'R1': return `с одного IP-адреса пришло ${v('threshold')} и более запросов за ${v('window_seconds')} с`;
    case 'R2': return `один IP-адрес получил ${v('threshold')} и более ответов 404 за ${v('window_seconds')} с`;
    case 'R3': return `один IP-адрес получил ${v('threshold')} и более ответов с кодами ${v('statuses')} за ${v('window_seconds')} с`;
    case 'R4': {
      const selected = (p.categories as string[] | undefined)?.length ?? 0;
      const total = (rule.defaults.categories as string[] | undefined)?.length ?? selected;
      return selected ? `в URI запроса найдена сигнатура атаки из отмеченных категорий (отмечено ${selected} из ${total})` : null;
    }
    case 'R5': return `User-Agent запроса содержит название сканера из списка или начинается с имени консольного клиента${p.flag_empty ? ', либо User-Agent пустой' : ''}`;
    case 'R6': return `за ${v('window_seconds')} с пришло не меньше ${v('min_requests')} запросов и ошибки сервера (коды 500–599) составили ${v('min_share')} % и больше`;
    case 'R7': return `z-оценка числа запросов за минуту — ${v('z_threshold')} и выше относительно среднего за последние ${v('baseline_minutes')} мин. `
      + `Учитываются минуты, в которых не меньше ${v('min_requests')} запросов, после ${v('min_baseline_minutes')} мин накопленной истории`;
    default: return null;
  }
}

function toDraft(rule: Rule): Draft {
  const params: Draft['params'] = {};
  for (const [k, v] of Object.entries(rule.params)) {
    if (typeof v === 'boolean') params[k] = v;
    else if (PERCENT_PARAMS.has(k)) params[k] = toPercent(v);
    else if (k === 'categories') params[k] = v as string[];
    else if (Array.isArray(v)) params[k] = v.join(', ');
    else params[k] = String(v);
  }
  return { enabled: rule.enabled, severity: rule.severity, params };
}

function fromDraft(rule: Rule, draft: Draft): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, def] of Object.entries(rule.defaults)) {
    const v = draft.params[k];
    if (typeof def === 'boolean' || k === 'categories') out[k] = v;
    else if (Array.isArray(def)) {
      const items = String(v).split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
      out[k] = typeof def[0] === 'number' ? items.map(Number) : items;
    } else {
      const n = Number(String(v).replace(',', '.'));
      out[k] = PERCENT_PARAMS.has(k) ? n / 100 : n;
    }
  }
  return out;
}

function RuleCard({ rule, canEdit, wide, onSaved }: { rule: Rule; canEdit: boolean; wide: boolean; onSaved: (r: Rule) => void }) {
  const [draft, setDraft] = useState<Draft>(() => toDraft(rule));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => setDraft(toDraft(rule)), [rule]);

  const dirty = JSON.stringify(draft) !== JSON.stringify(toDraft(rule));
  const isDefault = rule.enabled && rule.severity === rule.default_severity
    && JSON.stringify(rule.params) === JSON.stringify(rule.defaults);

  async function save(body: Record<string, unknown>) {
    setBusy(true);
    setError(null);
    try {
      onSaved(await api<Rule>(`/rules/${rule.code}`, { method: 'PATCH', body }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const trigger = triggerText(rule, draft.params);
  const setParam = (k: string, v: string | boolean | string[]) => setDraft({ ...draft, params: { ...draft.params, [k]: v } });

  return (
    <section className={`card rule-card${wide ? ' rule-card-last' : ''}`} aria-label={`Правило ${rule.code}`} style={{ opacity: draft.enabled ? 1 : 0.75 }}>
      <div className="card-head">
        <h2><span className="mono muted" style={{ marginRight: 8 }}>{rule.code}</span>{rule.name}</h2>
        <div className="btn-row">
          <label className="check">
            <input type="checkbox" checked={draft.enabled} disabled={!canEdit} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
            Включено
          </label>
          <select className="select" style={{ width: 110, height: 30 }} value={draft.severity} disabled={!canEdit}
            aria-label="Уровень" onChange={(e) => setDraft({ ...draft, severity: e.target.value as Severity })}>
            {(['high', 'medium', 'low'] as const).map((s) => <option key={s} value={s}>{SEVERITY_NAMES[s]}</option>)}
          </select>
        </div>
      </div>
      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <p style={{ margin: 0, color: 'var(--text-2)' }}>{rule.description}</p>
        <div className="form-grid">
          {Object.entries(rule.defaults).map(([k, def]) => {
            const v = draft.params[k];
            const changed = JSON.stringify(rule.params[k]) !== JSON.stringify(def);
            const shown = PERCENT_PARAMS.has(k) ? toPercent(def) : Array.isArray(def) ? def.join(', ') : String(def);
            const hint = changed ? `по умолчанию: ${shown}` : null;
            if (typeof def === 'boolean') {
              return (
                <label key={k} className="check" style={{ flex: '1 1 100%' }}>
                  <input type="checkbox" checked={Boolean(v)} disabled={!canEdit} onChange={(e) => setParam(k, e.target.checked)} />
                  {PARAM_LABELS[k] ?? k}
                </label>
              );
            }
            if (k === 'categories') {
              const selected = new Set(v as string[]);
              return (
                <fieldset key={k} className="field" style={{ flex: '1 1 100%', border: 0, padding: 0, margin: 0 }}>
                  <legend style={{ marginBottom: 4 }}>{PARAM_LABELS[k]}</legend>
                  <div className="btn-row">
                    {(def as string[]).map((c) => (
                      <label key={c} className="check">
                        <input type="checkbox" checked={selected.has(c)} disabled={!canEdit}
                          onChange={(e) => {
                            const next = new Set(selected);
                            if (e.target.checked) next.add(c);
                            else next.delete(c);
                            setParam(k, (def as string[]).filter((x) => next.has(x)));
                          }} />
                        {CATEGORY_NAMES[c] ?? c}
                      </label>
                    ))}
                  </div>
                </fieldset>
              );
            }
            if (Array.isArray(def) && typeof def[0] === 'number') {
              return (
                <label key={k} className="field" style={{ flex: '1 1 150px' }}>
                  {PARAM_LABELS[k] ?? k}
                  <input className="input mono" value={String(v)} disabled={!canEdit} onChange={(e) => setParam(k, e.target.value)} />
                  {hint && <span className="faint">{hint}</span>}
                </label>
              );
            }
            if (Array.isArray(def)) {
              return (
                <label key={k} className="field" style={{ flex: '1 1 100%' }}>
                  {PARAM_LABELS[k] ?? k} {hint && <span className="faint">· {hint}</span>}
                  <textarea className="textarea mono" rows={2} value={String(v)} disabled={!canEdit} onChange={(e) => setParam(k, e.target.value)} />
                </label>
              );
            }
            return (
              <label key={k} className="field" style={{ flex: '1 1 150px' }}>
                {PARAM_LABELS[k] ?? k}
                <input className="input mono" inputMode="decimal" value={String(v)} disabled={!canEdit} onChange={(e) => setParam(k, e.target.value)} />
                {hint && <span className="faint">{hint}</span>}
              </label>
            );
          })}
        </div>
        {trigger && <div className="rule-trigger">Инцидент создаётся, если {trigger}.</div>}
        <ErrorBox error={error} />
      </div>
      {canEdit && (
        <div className="card-foot">
          <div className="btn-row">
            <button type="button" className="btn btn-primary" disabled={!dirty || busy}
              onClick={() => save({ enabled: draft.enabled, severity: draft.severity, params: fromDraft(rule, draft) })}>Сохранить</button>
            {dirty && <button type="button" className="btn" disabled={busy} onClick={() => setDraft(toDraft(rule))}>Отменить</button>}
            {!isDefault && !dirty && <button type="button" className="btn" disabled={busy} onClick={() => save({ reset: true })}>Вернуть по умолчанию</button>}
          </div>
          {dirty && <span>есть несохранённые изменения</span>}
        </div>
      )}
    </section>
  );
}

function Whitelist({ canEdit }: { canEdit: boolean }) {
  const list = useApi<WhitelistEntry[]>('/whitelist');
  const [cidr, setCidr] = useState('');
  const [comment, setComment] = useState('');
  const [error, setError] = useState<string | null>(null);

  async function add(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api('/whitelist', { method: 'POST', body: { cidr, comment } });
      setCidr('');
      setComment('');
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function remove(id: number) {
    setError(null);
    try {
      await api(`/whitelist/${id}`, { method: 'DELETE' });
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <Card className="whitelist" title="Белый список" meta="правила R1–R5 не создают инцидентов для этих адресов">
      <div className="table-wrap">
        <table className="data" style={{ minWidth: 520 }}>
          <thead><tr><th>Адрес или подсеть</th><th>Комментарий</th><th>Добавил</th><th>Когда</th>{canEdit && <th />}</tr></thead>
          <tbody>
            {(list.data ?? []).map((w) => (
              <tr key={w.id}>
                <td className="mono">{w.cidr}</td>
                <td>{w.comment || <span className="faint">—</span>}</td>
                <td>{w.created_by}</td>
                <td className="mono muted">{fmtDateTime(w.created_at)}</td>
                {canEdit && <td className="right"><button type="button" className="btn btn-sm" onClick={() => remove(w.id)}>Удалить</button></td>}
              </tr>
            ))}
          </tbody>
        </table>
        {!list.data?.length && <Empty>Белый список пуст</Empty>}
      </div>
      {canEdit && (
        <form className="section form-grid" onSubmit={add}>
          <label className="field"><span>IP-адрес или подсеть</span>
            <input className="input mono" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="10.0.6.12 или 192.168.0.0/24" required />
          </label>
          <label className="field" style={{ flex: '2 1 220px' }}><span>Комментарий</span>
            <input className="input" value={comment} maxLength={300} onChange={(e) => setComment(e.target.value)} placeholder="например, система мониторинга" />
          </label>
          <button type="submit" className="btn" style={{ height: 34, flex: 'none' }}>Добавить</button>
        </form>
      )}
      {error && <div className="card-body"><ErrorBox error={error} /></div>}
    </Card>
  );
}

export default function Rules() {
  const { user } = useAuth();
  const canEdit = user?.role === 'admin';
  const rules = useApi<Rule[]>('/rules');
  const [items, setItems] = useState<Rule[]>([]);
  useEffect(() => setItems(rules.data ?? []), [rules.data]);

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Правила детектора</h1>
          <div className="page-sub">Изменения вступают в силу при следующей проверке (каждые 10 с) и действуют на новые события</div>
        </div>
      </header>
      <ErrorBox error={rules.error} />
      {!canEdit && <div className="notice">Настройки доступны только для просмотра. Изменять правила может администратор.</div>}
      <div className="rules-grid">
        {items.map((r, i) => (
          <RuleCard key={r.code} rule={r} canEdit={canEdit} wide={i === items.length - 1 && items.length % 2 === 1}
            onSaved={(saved) => setItems((list) => list.map((x) => (x.code === saved.code ? saved : x)))} />
        ))}
        <Whitelist canEdit={canEdit} />
      </div>
    </>
  );
}
