'use client';

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import {
  ApiError,
  clearAuthStorage,
  getStoredToken,
  getStoredUser,
  sentinelApi,
  setStoredToken,
  setStoredUser,
} from '@/lib/api';
import type { User, UserRole } from '@/lib/types';

interface AuthContextValue {
  user: User | null;
  token: string | null;
  isLoading: boolean;
  login: (email: string, password: string) => Promise<User>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

function parseJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const decoded = atob(padded);
    return JSON.parse(decoded) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function isTokenExpired(token: string): boolean {
  const payload = parseJwtPayload(token);
  if (!payload || typeof payload.exp !== 'number') return false;
  return payload.exp * 1000 <= Date.now();
}

function deriveUserFromToken(token: string, fallbackEmail?: string): User | null {
  const payload = parseJwtPayload(token);
  if (!payload) return null;
  const email =
    (typeof payload.email === 'string' && payload.email) ||
    (typeof payload.sub === 'string' && payload.sub.includes('@') ? payload.sub : '') ||
    fallbackEmail ||
    'analyst@sentinelx.io';
  const roleRaw = String(payload.role ?? 'analyst').toLowerCase();
  const role: UserRole =
    roleRaw === 'admin' || roleRaw === 'analyst' || roleRaw === 'viewer' ? roleRaw : 'analyst';
  const fullName =
    (typeof payload.full_name === 'string' && payload.full_name) ||
    (typeof payload.name === 'string' && payload.name) ||
    email.split('@')[0];

  return {
    id: String(payload.sub ?? payload.user_id ?? email),
    email,
    full_name: fullName,
    role,
  };
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const logout = useCallback(() => {
    clearAuthStorage();
    setToken(null);
    setUser(null);
    router.replace('/login');
  }, [router]);

  const login = useCallback(async (email: string, password: string): Promise<User> => {
    const response = await sentinelApi.login(email, password);
    const nextToken = response.access_token || response.token;
    if (!nextToken) {
      throw new ApiError(500, 'Authentication response did not include an access token.');
    }

    setStoredToken(nextToken);
    setToken(nextToken);

    let nextUser: User | null = response.user ?? null;
    if (!nextUser) {
      try {
        nextUser = await sentinelApi.getMe();
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          clearAuthStorage();
          setToken(null);
          throw err;
        }
        nextUser = deriveUserFromToken(nextToken, email) ?? {
          id: email,
          email,
          full_name: email.split('@')[0],
          role: 'analyst',
        };
      }
    }

    setStoredUser(nextUser);
    setUser(nextUser);
    return nextUser;
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function hydrateSession() {
      const storedToken = getStoredToken();
      if (!storedToken || isTokenExpired(storedToken)) {
        clearAuthStorage();
        if (!cancelled) {
          setToken(null);
          setUser(null);
          setIsLoading(false);
          if (pathname !== '/login') {
            router.replace('/login');
          }
        }
        return;
      }

      if (!cancelled) {
        setToken(storedToken);
      }

      const cachedUser = getStoredUser() ?? deriveUserFromToken(storedToken);
      if (cachedUser && !cancelled) {
        setUser(cachedUser);
      }

      try {
        const me = await sentinelApi.getMe();
        if (!cancelled) {
          setStoredUser(me);
          setUser(me);
          setIsLoading(false);
        }
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) {
          clearAuthStorage();
          setToken(null);
          setUser(null);
          setIsLoading(false);
          if (pathname !== '/login') {
            router.replace('/login');
          }
          return;
        }
        // Keep cached/JWT-derived user if backend /me is unavailable or temporarily unreachable
        if (!cachedUser) {
          clearAuthStorage();
          setToken(null);
          setUser(null);
          if (pathname !== '/login') {
            router.replace('/login');
          }
        }
        setIsLoading(false);
      }
    }

    hydrateSession();

    return () => {
      cancelled = true;
    };
  }, [pathname, router]);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      token,
      isLoading,
      login,
      logout,
    }),
    [user, token, isLoading, login, logout]
  );

  return React.createElement(AuthContext.Provider, { value }, children);
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
