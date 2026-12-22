import { FormEvent, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router';
import { api, DEMO } from '../api';
import { useAuth } from '../auth';
import { Logo } from '../components/Icons';
import { ErrorBox } from '../components/ui';
import { useApi } from '../hooks';

/** Возврат после входа только на свою страницу: «//evil.com», «/\\evil.com», «https://…» отбрасываются. */
function safePath(path: string | undefined): string {
  if (!path || !path.startsWith('/') || path.startsWith('//') || path.includes('\\') || /[\u0000-\u001f]/.test(path)) return '/';
  return path;
}

export default function Login() {
  const { user, ready, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = safePath((location.state as { from?: string } | null)?.from);
  const config = useApi<{ self_registration: boolean }>('/auth/config');

  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (ready && user) return <Navigate to={from} replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (mode === 'register' && password !== repeat) {
      setError('пароли не совпадают');
      return;
    }
    setBusy(true);
    try {
      if (mode === 'register') {
        await api('/auth/register', { method: 'POST', body: { login: name, password } });
      }
      await login(name, password);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const register = mode === 'register';
  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="brand" style={{ padding: 0 }}>
          <Logo size={30} />
          <span><span className="brand-name">HTTP-монитор</span><span className="brand-sub">мониторинг HTTP-трафика на базе Zeek</span></span>
        </div>
        <h1 style={{ fontSize: 18, fontWeight: 600 }}>{register ? 'Регистрация' : 'Вход в систему'}</h1>
        {DEMO && (
          <div className="notice" role="note">
            Демо-версия без сервера: логин <span className="mono">admin</span>, пароль любой.
          </div>
        )}
        <form onSubmit={submit}>
          <label className="field">
            Логин
            <input className="input" autoComplete="username" value={name} onChange={(e) => setName(e.target.value)} required autoFocus />
          </label>
          <label className="field">
            Пароль
            <input className="input" type="password" autoComplete={register ? 'new-password' : 'current-password'}
              value={password} onChange={(e) => setPassword(e.target.value)} required />
          </label>
          {register && (
            <>
              <label className="field">
                Повторите пароль
                <input className="input" type="password" autoComplete="new-password" value={repeat}
                  onChange={(e) => setRepeat(e.target.value)} required />
              </label>
              <div className="muted" style={{ fontSize: 13 }}>
                Пароль — от 10 символов и не должен содержать логин. Новый пользователь получает роль наблюдателя.
              </div>
            </>
          )}
          <ErrorBox error={error} />
          <button className="btn btn-primary" type="submit" disabled={busy}>
            {busy ? 'Подождите…' : register ? 'Зарегистрироваться и войти' : 'Войти'}
          </button>
        </form>
        {config.data?.self_registration ? (
          <button type="button" className="btn-link" onClick={() => { setMode(register ? 'login' : 'register'); setError(null); }}>
            {register ? 'Уже есть учётная запись — войти' : 'Нет учётной записи — зарегистрироваться'}
          </button>
        ) : (
          <div className="muted" style={{ fontSize: 13 }}>Учётные записи выдаёт администратор системы.</div>
        )}
      </div>
    </div>
  );
}
