import { useEffect, useState } from 'react';
import { NavLink, Outlet } from 'react-router';
import { AlertPage, DEMO, HttpEvent, Page } from '../api';
import { useAuth } from '../auth';
import { fmtAgo, fmtDate } from '../format';
import { useApi, useTick } from '../hooks';
import { IconAlert, IconOverview, IconRequests, IconRules, IconUsers, Logo } from './Icons';

const STALE_MS = 5 * 60_000;

function SensorStatus({ tick }: { tick: number }) {
  const last = useApi<Page<HttpEvent>>('/events', { size: 1 }, tick);
  const event = last.data?.items[0];
  const fresh = event ? Date.now() - Date.parse(event.ts) < STALE_MS : false;
  return (
    <div className="sensor" aria-live="polite">
      <div className="sensor-name">
        <span className="dot" style={{ background: fresh ? 'var(--ok)' : 'var(--sev-low)' }} />
        <span className="mono">{event?.sensor ?? 'сенсор'}</span>
      </div>
      <div className="muted" style={{ fontSize: 13, marginTop: 2 }}>
        {last.error ? 'нет связи с API' : event ? `${fresh ? 'Принимает данные' : 'Нет новых событий'} · ${fmtAgo(event.ts)}` : 'Событий пока нет'}
      </div>
    </div>
  );
}

/** Плашка демо-версии: зритель должен понимать, что данные записаны заранее, а не идут с сенсора. */
function DemoNotice() {
  const [recorded, setRecorded] = useState<string | null>(null);
  useEffect(() => {
    import('../demo').then((d) => d.demoRecordedAt()).then(setRecorded).catch(() => undefined);
  }, []);
  return (
    <div className="notice" role="note">
      <b>Демо-версия без сервера.</b> Показаны данные стенда, записанные{recorded ? ` ${fmtDate(recorded)}` : ' заранее'};
      время сдвинуто так, что последний запрос пришёлся на текущую минуту. Изменения действуют до перезагрузки страницы.
    </div>
  );
}

export default function Layout() {
  const { user, logout } = useAuth();
  const tick = useTick(30_000);
  const open = useApi<AlertPage>('/alerts', { status: 'open', size: 1 }, tick);
  const openCount = open.data?.counts.open ?? 0;

  return (
    <div className="layout">
      <nav className="sidebar" aria-label="Основное меню">
        <NavLink to="/" className="brand" end>
          <Logo />
          <span><span className="brand-name">HTTP-монитор</span><span className="brand-sub">на базе Zeek</span></span>
        </NavLink>
        <div className="nav">
          <NavLink to="/" end><IconOverview />Обзор</NavLink>
          <NavLink to="/requests"><IconRequests />Запросы</NavLink>
          <NavLink to="/alerts">
            <IconAlert />Инциденты
            {openCount > 0 && <span className="badge" aria-label={`открытых: ${openCount}`}>{openCount}</span>}
          </NavLink>
          <NavLink to="/rules"><IconRules />Правила</NavLink>
          {user?.role === 'admin' && <NavLink to="/users"><IconUsers />Пользователи</NavLink>}
        </div>
        <div className="sidebar-foot">
          <SensorStatus tick={tick} />
          <div className="user-row">
            <NavLink to="/account" className="user-link" title="Учётная запись и смена пароля">
              <span className="mono ellipsis">{user?.login}</span>
              <span className="muted">{user?.role === 'admin' ? 'администратор' : 'наблюдатель'}</span>
            </NavLink>
            <button type="button" className="btn-link" style={{ color: 'var(--text-3)', fontSize: 13 }} onClick={logout}>Выйти</button>
          </div>
        </div>
      </nav>
      <main className="main">
        {DEMO && <DemoNotice />}
        <Outlet />
      </main>
    </div>
  );
}
