import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { Navigate, useLocation } from 'react-router';
import { api, getToken, setToken, setUnauthorizedHandler, TokenOut, User } from './api';

interface AuthState {
  user: User | null;
  ready: boolean;
  login: (login: string, password: string) => Promise<void>;
  logout: () => void;
  replaceSession: (res: TokenOut) => void;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);

  // Локальный сброс (токен уже недействителен) и полноценный выход с отзывом токена на сервере
  const dropSession = useCallback(() => {
    setToken(null);
    setUser(null);
  }, []);
  const logout = useCallback(() => {
    api('/auth/logout', { method: 'POST' }).catch(() => undefined).finally(dropSession);
  }, [dropSession]);

  useEffect(() => setUnauthorizedHandler(dropSession), [dropSession]);

  useEffect(() => {
    if (!getToken()) {
      setReady(true);
      return;
    }
    api<User>('/auth/me')
      .then(setUser)
      .catch(() => setToken(null))
      .finally(() => setReady(true));
  }, []);

  const login = useCallback(async (name: string, password: string) => {
    const res = await api<TokenOut>('/auth/login', { method: 'POST', body: { login: name, password } });
    setToken(res.access_token);
    setUser(res.user);
  }, []);

  const replaceSession = useCallback((res: TokenOut) => {
    setToken(res.access_token);
    setUser(res.user);
  }, []);

  const value = useMemo(() => ({ user, ready, login, logout, replaceSession }), [user, ready, login, logout, replaceSession]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth вне AuthProvider');
  return ctx;
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, ready } = useAuth();
  const location = useLocation();
  if (!ready) return null;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return <>{children}</>;
}

export function RequireAdmin({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  if (user?.role !== 'admin') {
    return (
      <div className="card">
        <div className="empty">Раздел доступен только администратору.</div>
      </div>
    );
  }
  return <>{children}</>;
}
