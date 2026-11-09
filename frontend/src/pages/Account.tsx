import { FormEvent, useState } from 'react';
import { api, TokenOut } from '../api';
import { useAuth } from '../auth';
import { Card, ErrorBox } from '../components/ui';
import { fmtDateTime } from '../format';

export default function Account() {
  const { user, logout, replaceSession } = useAuth();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setDone(false);
    if (next !== repeat) {
      setError('новые пароли не совпадают');
      return;
    }
    setBusy(true);
    try {
      const res = await api<TokenOut>('/auth/password', { method: 'POST', body: { current_password: current, new_password: next } });
      replaceSession(res);
      setCurrent('');
      setNext('');
      setRepeat('');
      setDone(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Учётная запись</h1>
          <div className="page-sub">
            <span className="mono">{user?.login}</span> · {user?.role === 'admin' ? 'администратор' : 'наблюдатель'}
            {user?.last_login_at ? ` · последний вход ${fmtDateTime(user.last_login_at)}` : ''}
          </div>
        </div>
        <button type="button" className="btn" onClick={logout}>Выйти на всех устройствах</button>
      </header>
      <Card title="Смена пароля" meta="после смены вход на других устройствах будет сброшен">
        <form className="card-body" onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 420 }}>
          <label className="field">Текущий пароль
            <input className="input" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
          </label>
          <label className="field">Новый пароль
            <input className="input" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required />
          </label>
          <label className="field">Повторите новый пароль
            <input className="input" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} required />
          </label>
          <div className="muted" style={{ fontSize: 12 }}>От 10 символов, без логина, не из списков популярных паролей.</div>
          <ErrorBox error={error} />
          {done && <div className="notice" role="status">Пароль изменён. Остальные сеансы завершены.</div>}
          <div><button type="submit" className="btn btn-primary" disabled={busy}>Сменить пароль</button></div>
        </form>
      </Card>
    </>
  );
}
