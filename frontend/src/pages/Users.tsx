import { FormEvent, useState } from 'react';
import { api, Role, User } from '../api';
import { useAuth } from '../auth';
import { Card, Empty, ErrorBox } from '../components/ui';
import { fmtDateTime } from '../format';
import { useApi } from '../hooks';

const ROLE_NAMES: Record<Role, string> = { admin: 'Администратор', viewer: 'Наблюдатель' };

/** Что разрешено каждой роли. Администратору разрешено всё. */
const PERMISSIONS: { action: string; viewer: boolean }[] = [
  { action: 'Просмотр обзора, запросов и инцидентов', viewer: true },
  { action: 'Просмотр правил детектора и белого списка', viewer: true },
  { action: 'Выгрузка запросов в CSV', viewer: true },
  { action: 'Смена своего пароля', viewer: true },
  { action: 'Смена статуса инцидента и комментарии', viewer: false },
  { action: 'Настройка правил и белого списка', viewer: false },
  { action: 'Добавление пользователей и назначение ролей', viewer: false },
  { action: 'Отключение учётных записей и сброс паролей', viewer: false },
];

function Allowed({ yes }: { yes: boolean }) {
  return yes
    ? <span className="perm-yes" aria-label="разрешено">✓</span>
    : <span className="perm-no" aria-label="запрещено">—</span>;
}

function RegisterForm({ onCreated }: { onCreated: () => void }) {
  const [login, setLogin] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setDone(null);
    if (password !== repeat) {
      setError('пароли не совпадают');
      return;
    }
    setBusy(true);
    try {
      const user = await api<User>('/auth/register', { method: 'POST', body: { login, password, role } });
      setDone(`Пользователь ${user.login} зарегистрирован`);
      setLogin('');
      setPassword('');
      setRepeat('');
      setRole('viewer');
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Регистрация пользователя" meta="логин 3–64 символа: a–z 0–9 . _ - · пароль от 10 символов, без логина">
      <form className="card-body" onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="form-grid">
          <label className="field">Логин
            <input className="input mono" autoComplete="off" value={login} onChange={(e) => setLogin(e.target.value)} required />
          </label>
          <label className="field">Пароль
            <input className="input" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </label>
          <label className="field">Повторите пароль
            <input className="input" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} required />
          </label>
          <label className="field">Роль
            <select className="select" value={role} onChange={(e) => setRole(e.target.value as Role)}>
              <option value="viewer">{ROLE_NAMES.viewer}</option>
              <option value="admin">{ROLE_NAMES.admin}</option>
            </select>
          </label>
          <button type="submit" className="btn btn-primary" style={{ height: 34, flex: 'none' }} disabled={busy}>Зарегистрировать</button>
        </div>
        <ErrorBox error={error} />
        {done && <div className="notice" role="status">{done}</div>}
      </form>
    </Card>
  );
}

export default function Users() {
  const { user: me } = useAuth();
  const users = useApi<User[]>('/auth/users');
  const config = useApi<{ self_registration: boolean }>('/auth/config');
  const [error, setError] = useState<string | null>(null);

  async function update(id: number, body: { role?: Role; is_active?: boolean }) {
    setError(null);
    try {
      await api(`/auth/users/${id}`, { method: 'PATCH', body });
      users.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Пользователи</h1>
          <div className="page-sub">Учётные записи и права доступа к системе</div>
        </div>
      </header>
      <Card title="Роли и права доступа">
        <div className="table-wrap">
          <table className="data perm-table">
            <thead>
              <tr><th>Действие</th><th className="perm">{ROLE_NAMES.viewer}</th><th className="perm">{ROLE_NAMES.admin}</th></tr>
            </thead>
            <tbody>
              {PERMISSIONS.map((row) => (
                <tr key={row.action}>
                  <td>{row.action}</td>
                  <td className="perm"><Allowed yes={row.viewer} /></td>
                  <td className="perm"><Allowed yes /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="card-foot" style={{ justifyContent: 'flex-start', color: 'var(--text-2)' }}>
          {config.data?.self_registration
            ? 'Регистрация на странице входа открыта: новая учётная запись получает роль «Наблюдатель».'
            : 'Регистрация на странице входа выключена. Новых пользователей добавляет администратор в форме «Регистрация пользователя» ниже.'}
        </div>
      </Card>
      <ErrorBox error={error ?? users.error} />
      <Card title="Учётные записи" meta={`${users.data?.length ?? 0} всего`}>
        <div className="table-wrap">
          <table className="data" style={{ minWidth: 640 }}>
            <thead><tr><th>Логин</th><th>Роль</th><th>Доступ</th><th>Создан</th><th>Последний вход</th></tr></thead>
            <tbody>
              {(users.data ?? []).map((u) => {
                const self = u.id === me?.id;
                return (
                  <tr key={u.id}>
                    <td className="mono">{u.login}{self && <span className="muted" style={{ fontFamily: 'var(--font)' }}> · вы</span>}</td>
                    <td>
                      <select className="select" style={{ width: 160, height: 28 }} value={u.role} disabled={self}
                        aria-label={`Роль ${u.login}`} onChange={(e) => update(u.id, { role: e.target.value as Role })}>
                        <option value="viewer">{ROLE_NAMES.viewer}</option>
                        <option value="admin">{ROLE_NAMES.admin}</option>
                      </select>
                    </td>
                    <td>
                      <label className="check">
                        <input type="checkbox" checked={u.is_active} disabled={self} onChange={(e) => update(u.id, { is_active: e.target.checked })} />
                        {u.is_active ? 'активен' : 'отключён'}
                      </label>
                    </td>
                    <td className="mono muted">{fmtDateTime(u.created_at)}</td>
                    <td className="mono muted">{u.last_login_at ? fmtDateTime(u.last_login_at) : '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!users.data?.length && <Empty>Пользователей нет</Empty>}
        </div>
      </Card>
      <RegisterForm onCreated={users.reload} />
      <ResetPasswordForm users={(users.data ?? []).filter((u) => u.id !== me?.id)} />
    </>
  );
}

function ResetPasswordForm({ users }: { users: User[] }) {
  const [userId, setUserId] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setDone(null);
    if (password !== repeat) {
      setError('пароли не совпадают');
      return;
    }
    try {
      const user = await api<User>(`/auth/users/${userId}`, { method: 'PATCH', body: { password } });
      setDone(`Пароль пользователя ${user.login} сброшен, его активные сеансы завершены`);
      setPassword('');
      setRepeat('');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  if (!users.length) return null;
  return (
    <Card title="Сброс пароля" meta="свой пароль меняется на странице учётной записи">
      <form className="card-body" onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="form-grid">
          <label className="field">Пользователь
            <select className="select" value={userId} onChange={(e) => setUserId(e.target.value)} required>
              <option value="" disabled>Выберите…</option>
              {users.map((u) => <option key={u.id} value={u.id}>{u.login}</option>)}
            </select>
          </label>
          <label className="field">Новый пароль
            <input className="input" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </label>
          <label className="field">Повторите пароль
            <input className="input" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} required />
          </label>
          <button type="submit" className="btn" style={{ height: 34, flex: 'none' }}>Сбросить пароль</button>
        </div>
        <ErrorBox error={error} />
        {done && <div className="notice" role="status">{done}</div>}
      </form>
    </Card>
  );
}
