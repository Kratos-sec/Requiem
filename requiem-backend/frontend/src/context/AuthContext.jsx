import { createContext, useState, useEffect, useRef, useCallback } from 'react';
import { normalizeRole } from '../utils/roleAccess';

export const AuthContext = createContext();

const RENEW_EARLY_MS = 60_000;
const RETRY_MS = 15_000;
const SESSION_EVENT = 'requiem.session.event';

function decodeJwtPayload(token) {
  try {
    if (typeof token !== 'string' || token.split('.').length !== 3) return null;
    const payload = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = payload.padEnd(Math.ceil(payload.length / 4) * 4, '=');
    return JSON.parse(atob(padded));
  } catch {
    return null;
  }
}

function announceSessionChange() {
  try {
    localStorage.setItem(SESSION_EVENT, String(Date.now()));
  } catch {
    // Session cookies can still work with local storage disabled.
  }
}

export function AuthProvider({ children }) {
  const [accessToken, setAccessToken] = useState(null);
  const [isReady, setIsReady] = useState(false);
  const refreshInFlight = useRef(null);
  const signOutInFlight = useRef(null);
  const generation = useRef(0);

  const silentRefresh = useCallback(() => {
    if (signOutInFlight.current) return Promise.resolve('retry');
    if (refreshInFlight.current) return refreshInFlight.current;
    const started = generation.current;
    const operation = (async () => {
      try {
        const response = await fetch('/auth/refresh', { method: 'POST', credentials: 'same-origin' });
        if (started !== generation.current) return 'outdated';
        if (response.status === 401) {
          setAccessToken(null);
          return 'expired';
        }
        if (!response.ok) return 'retry';
        const { access_token } = await response.json();
        if (started !== generation.current) return 'outdated';
        if (!decodeJwtPayload(access_token)?.sub) return 'retry';
        setAccessToken(access_token);
        return 'refreshed';
      } catch {
        return 'retry';
      } finally {
        if (started === generation.current) setIsReady(true);
      }
    })();
    refreshInFlight.current = operation;
    void operation.then(() => {
      if (refreshInFlight.current === operation) refreshInFlight.current = null;
    });
    return operation;
  }, []);

  const login = useCallback(token => {
    generation.current += 1;
    refreshInFlight.current = null;
    setAccessToken(token);
    setIsReady(true);
    announceSessionChange();
  }, []);

  const logout = useCallback(() => {
    if (signOutInFlight.current) return signOutInFlight.current;
    generation.current += 1;
    refreshInFlight.current = null;
    const operation = (async () => {
      try {
        const response = await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' });
        if (!response.ok) return false;
        setAccessToken(null);
        setIsReady(true);
        announceSessionChange();
        return true;
      } catch {
        return false;
      }
    })();
    signOutInFlight.current = operation;
    void operation.then(() => {
      if (signOutInFlight.current === operation) signOutInFlight.current = null;
    });
    return operation;
  }, []);

  useEffect(() => {
    try {
      localStorage.removeItem('refresh_token');
    } catch {
      // This removes credentials from older releases only.
    }
    void silentRefresh();
    const onStorage = event => {
      if (event.key === SESSION_EVENT) {
        generation.current += 1;
        refreshInFlight.current = null;
        void silentRefresh();
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [silentRefresh]);

  useEffect(() => {
    if (!accessToken) return;
    const expiry = decodeJwtPayload(accessToken)?.exp * 1000;
    if (!Number.isFinite(expiry)) return;
    let timer;
    let active = true;

    async function renew() {
      const result = await silentRefresh();
      if (!active || result !== 'retry') return;
      const remaining = expiry - Date.now();
      if (remaining <= 0 && !signOutInFlight.current) {
        setAccessToken(null);
      } else {
        clearTimeout(timer);
        timer = setTimeout(renew, Math.max(1_000, Math.min(RETRY_MS, remaining)));
      }
    }

    function onVisible() {
      if (document.visibilityState === 'visible' && expiry - RENEW_EARLY_MS <= Date.now()) {
        clearTimeout(timer);
        void renew();
      }
    }

    // A token issued shortly before the absolute session limit may be valid
    // for under a minute. Avoid repeatedly refreshing such a token.
    const remaining = expiry - Date.now();
    timer = setTimeout(renew, Math.max(1_000, remaining > RENEW_EARLY_MS ? remaining - RENEW_EARLY_MS : remaining));
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      active = false;
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [accessToken, silentRefresh]);

  const claims = decodeJwtPayload(accessToken);
  const user = claims?.sub ? { email: claims.sub, role: normalizeRole(claims.role) } : null;
  return (
    <AuthContext.Provider value={{ token: accessToken, user, role: user?.role || null, login, logout, silentRefresh, isAuthenticated: !!user, isReady }}>
      {children}
    </AuthContext.Provider>
  );
}
