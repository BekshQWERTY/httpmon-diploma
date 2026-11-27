/** Графики на обычной разметке: столбцы по времени и столбцы инцидента. */
import { Link } from 'react-router';
import { CODE_CLASSES, fmtDate, fmtHM, fmtInt, fmtTime } from '../format';

export interface Bar {
  t: number;
  c2: number;
  c3: number;
  c4: number;
  c5: number;
  other: number;
}

export interface Band {
  id: number;
  start: number;
  end: number;
  label: string;
  severity: string;
}

/** Шаг шкалы: 1, 2, 2.5, 5 × 10ⁿ, чтобы на оси было 3–4 «круглых» деления. */
export function niceScale(max: number): { top: number; ticks: number[] } {
  if (max <= 0) return { top: 4, ticks: [0, 1, 2, 3, 4] };
  const raw = max / 3;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((k) => k * mag).find((s) => s >= raw) ?? 10 * mag;
  const top = Math.max(step, Math.ceil(max / step) * step);
  const ticks: number[] = [];
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(Math.round(v * 100) / 100);
  return { top, ticks };
}

const SEGMENTS: { key: keyof Omit<Bar, 't'>; color: string; label: string }[] = [
  { key: 'c5', color: 'var(--c5)', label: CODE_CLASSES.c5.name },
  { key: 'c4', color: 'var(--c4)', label: CODE_CLASSES.c4.name },
  { key: 'other', color: 'var(--c-other)', label: 'без ответа' },
  { key: 'c3', color: 'var(--c3)', label: CODE_CLASSES.c3.name },
  { key: 'c2', color: 'var(--c2)', label: CODE_CLASSES.c2.name },
];

const BAND_STYLE: Record<string, { fill: string; line: string; bg: string; fg: string }> = {
  high: { fill: 'rgba(194,38,27,.06)', line: 'rgba(194,38,27,.45)', bg: 'var(--err-bg)', fg: 'var(--err-fg)' },
  medium: { fill: 'rgba(227,139,34,.08)', line: 'rgba(227,139,34,.55)', bg: 'var(--warn-bg)', fg: 'var(--warn-fg)' },
  low: { fill: 'rgba(138,146,163,.08)', line: 'rgba(138,146,163,.5)', bg: '#EEF0F3', fg: 'var(--text-2)' },
};

export function TrafficChart({ bars, stepMs, bands }: { bars: Bar[]; stepMs: number; bands: Band[] }) {
  const n = bars.length;
  if (!n) return null;
  const from = bars[0].t;
  const to = bars[n - 1].t + stepMs;
  const total = (b: Bar) => b.c2 + b.c3 + b.c4 + b.c5 + b.other;
  const { top, ticks } = niceScale(Math.max(...bars.map(total)));
  const multiDay = to - from > 86_400_000;
  const xLabel = (t: number) => (multiDay ? `${fmtDate(t).slice(0, 5)} ${fmtHM(t)}` : fmtHM(t));
  const xTicks = Array.from({ length: Math.min(6, n) }, (_, k) => Math.round(((k + 0.5) * n) / Math.min(6, n) - 0.5));
  const pct = (t: number) => Math.min(100, Math.max(0, ((t - from) / (to - from)) * 100));
  const visibleBands = bands.filter((b) => b.end >= from && b.start <= to).slice(0, 12);
  const plotTop = 24;
  const plotHeight = 172;

  return (
    <div className="chart" style={{ height: plotTop + plotHeight + 28 }}>
      <div style={{ position: 'absolute', left: 0, right: 0, top: plotTop, height: plotHeight }}>
        {ticks.map((v) => (
          <div key={v}>
            <div className="chart-grid-line" style={{ bottom: `${(v / top) * 100}%`, borderColor: v === 0 ? 'var(--control)' : undefined }} />
            <span className="chart-y" style={{ bottom: `${(v / top) * 100}%` }}>{fmtInt(v)}</span>
          </div>
        ))}
      </div>
      <div style={{ position: 'absolute', left: 40, right: 0, top: 0, height: plotTop + plotHeight }}>
        {visibleBands.map((b) => {
          const st = BAND_STYLE[b.severity] ?? BAND_STYLE.low;
          const left = pct(b.start);
          const width = Math.max(pct(b.end) - left, 100 / n);
          return (
            <div key={b.id} className="chart-band" style={{ left: `${left}%`, width: `${width}%` }}>
              <div className="chart-band-fill" style={{ background: st.fill, borderLeft: `1px dashed ${st.line}`, borderRight: `1px dashed ${st.line}` }} />
              <Link className="chart-band-label" to={`/alerts?id=${b.id}`} style={{ background: st.bg, color: st.fg }}>{b.label}</Link>
            </div>
          );
        })}
      </div>
      <div className="chart-bars" style={{ top: plotTop, height: plotHeight }}>
        {bars.map((b) => {
          const sum = total(b);
          const parts = (['c2', 'c3', 'c4', 'c5'] as const).map((k) => `${CODE_CLASSES[k].name.toLowerCase()} ${fmtInt(b[k])}`);
          const title = `${multiDay ? fmtDate(b.t) + ' ' : ''}${fmtTime(b.t)} — всего ${fmtInt(sum)}: ${parts.join(' · ')}${b.other ? ` · без ответа ${b.other}` : ''}`;
          return (
            <div key={b.t} className="chart-bar" title={title}>
              {SEGMENTS.map((s) => (b[s.key] > 0 ? <div key={s.key} style={{ height: `${(b[s.key] / top) * 100}%`, background: s.color }} /> : null))}
            </div>
          );
        })}
      </div>
      <div style={{ position: 'absolute', left: 40, right: 0, top: plotTop + plotHeight + 8, height: 16 }}>
        {xTicks.map((i) => (
          <span key={i} className="chart-x" style={{ left: `${((i + 0.5) / n) * 100}%` }}>{xLabel(bars[i].t)}</span>
        ))}
      </div>
    </div>
  );
}

export function Legend({ totals }: { totals: Record<'c2' | 'c3' | 'c4' | 'c5', number> }) {
  const items = (['c2', 'c3', 'c4', 'c5'] as const).map((k) => ({ ...CODE_CLASSES[k], color: `var(--${k})`, n: totals[k] }));
  return (
    <div className="legend">
      {items.map((i) => (
        <span key={i.id} title={`коды ответа ${i.range}`}><i style={{ background: i.color }} />{i.name}<span className="mono muted">{fmtInt(i.n)}</span></span>
      ))}
      <span><i style={{ background: 'var(--err-bg)', border: '1px dashed var(--sev-high)' }} />окно инцидента</span>
    </div>
  );
}

/** Столбцы инцидента: события по интервалам и линия порога. */
export function IncidentBars({ points, threshold, color, thresholdLabel }: {
  points: { t: number; v: number }[]; threshold?: number; color: string; thresholdLabel?: string;
}) {
  if (!points.length) return null;
  const max = Math.max(...points.map((p) => p.v), threshold ?? 0) * 1.18 || 1;
  return (
    <div>
      {threshold !== undefined && (
        <div className="section-title" style={{ justifyContent: 'flex-end' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <span style={{ width: 14, borderTop: '1px dashed var(--c5)' }} />{thresholdLabel}
          </span>
        </div>
      )}
      <div style={{ position: 'relative', height: 112 }}>
        {threshold !== undefined && (
          <div style={{ position: 'absolute', left: 0, right: 0, bottom: `${(threshold / max) * 100}%`, borderTop: '1px dashed var(--c5)', zIndex: 1 }} />
        )}
        <div style={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'flex-end', gap: 4, borderBottom: '1px solid var(--control)' }}>
          {points.map((p) => (
            <div key={p.t} title={`${fmtTime(p.t)} — ${fmtInt(p.v)}`}
              style={{ flex: '1 1 0', minWidth: 0, height: '100%', display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', alignItems: 'center', gap: 2 }}>
              <span className="mono muted" style={{ fontSize: 11.5 }}>{p.v > 0 ? fmtInt(p.v) : ''}</span>
              <div style={{ width: '100%', height: `${(p.v / max) * 100}%`, background: color, borderRadius: '1px 1px 0 0' }} />
            </div>
          ))}
        </div>
      </div>
      <div className="mono muted" style={{ display: 'flex', justifyContent: 'space-between', marginTop: 4, fontSize: 12 }}>
        <span>{fmtTime(points[0].t)}</span><span>{fmtTime(points[points.length - 1].t)}</span>
      </div>
    </div>
  );
}
