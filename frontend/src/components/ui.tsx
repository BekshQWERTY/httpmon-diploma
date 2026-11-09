/** Небольшие общие компоненты. */
import { ReactNode } from 'react';
import { codeClass, SEVERITY_NAMES, STATUS_SHORT } from '../format';
import { IconClose } from './Icons';

export function Code({ code }: { code: number | null | undefined }) {
  return <span className={codeClass(code)}>{code ?? '—'}</span>;
}

export function Sev({ level, suffix = '' }: { level: string; suffix?: string }) {
  return <span className={`sev sev-${level}`}>{SEVERITY_NAMES[level] ?? level}{suffix}</span>;
}

export function StatusTag({ status, full = false }: { status: string; full?: boolean }) {
  const names: Record<string, string> = full ? { ...STATUS_SHORT, false_positive: 'Ложное срабатывание' } : STATUS_SHORT;
  return <span className={`tag tag-${status}`}>{names[status] ?? status}</span>;
}

export function Card({ title, meta, children, className = '' }: {
  title?: ReactNode; meta?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {title !== undefined && (
        <div className="card-head">
          <h2>{title}</h2>
          {meta !== undefined && <span className="card-meta">{meta}</span>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function ErrorBox({ error }: { error: string | null }) {
  if (!error) return null;
  return <div className="error-box" role="alert">{error}</div>;
}

export function FilterTag({ children, onRemove, label }: { children: ReactNode; onRemove: () => void; label: string }) {
  return (
    <span className="filter-tag">
      {children}
      <button type="button" onClick={onRemove} aria-label={`Убрать фильтр: ${label}`}><IconClose /></button>
    </span>
  );
}

export function Segmented<T extends string>({ value, options, onChange, label }: {
  value: T; options: { id: T; label: string }[]; onChange: (id: T) => void; label: string;
}) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.id} type="button" aria-pressed={o.id === value} onClick={() => onChange(o.id)}>{o.label}</button>
      ))}
    </div>
  );
}

export function MiniBar({ share, color = 'var(--c2)', width = 60 }: { share: number; color?: string; width?: number }) {
  return (
    <span className="minibar" style={{ width }}>
      <span style={{ width: `${Math.max(2, Math.min(100, share * 100))}%`, background: color }} />
    </span>
  );
}

/** Подсветка найденного фрагмента в строке (без HTML — только текст). */
export function Highlight({ text, fragment }: { text: string; fragment?: string }) {
  if (!fragment) return <>{text}</>;
  const i = text.toLowerCase().indexOf(fragment.toLowerCase());
  if (i < 0) return <>{text}</>;
  return (
    <>
      {text.slice(0, i)}<mark>{text.slice(i, i + fragment.length)}</mark>{text.slice(i + fragment.length)}
    </>
  );
}
