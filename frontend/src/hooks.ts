import { useEffect, useRef, useState } from 'react';
import { api, Params } from './api';

export interface Loadable<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
}

/**
 * Загрузка данных из API. Перезапрашивает при смене пути, параметров или refreshKey.
 * Пока идёт новый запрос, показываются прежние данные — без мигания интерфейса.
 */
export function useApi<T>(path: string | null, params?: Params, refreshKey: unknown = 0): Loadable<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(Boolean(path));
  const [version, setVersion] = useState(0);
  const key = path ? `${path}${JSON.stringify(params ?? {})}` : null;
  const paramsRef = useRef(params);
  paramsRef.current = params;

  useEffect(() => {
    if (!path) {
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    api<T>(path, { params: paramsRef.current })
      .then((result) => {
        if (!alive) return;
        setData(result);
        setError(null);
      })
      .catch((err: unknown) => {
        if (alive) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, version, refreshKey]);

  return { data, error, loading, reload: () => setVersion((v) => v + 1) };
}

export function useInterval(callback: () => void, ms: number): void {
  const saved = useRef(callback);
  saved.current = callback;
  useEffect(() => {
    const id = window.setInterval(() => saved.current(), ms);
    return () => window.clearInterval(id);
  }, [ms]);
}

/** Счётчик для периодического обновления данных. */
export function useTick(ms: number): number {
  const [tick, setTick] = useState(0);
  useInterval(() => {
    if (document.visibilityState === 'visible') setTick((t) => t + 1);
  }, ms);
  return tick;
}

export function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return debounced;
}
