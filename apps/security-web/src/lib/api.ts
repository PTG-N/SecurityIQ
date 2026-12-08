'use client';

const BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const TOKEN_KEY = 'securityiq.token';

export function getToken(): string | null {
  if (typeof window === 'undefined') return null;
  return window.localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string) {
  window.localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  window.localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  constructor(public status: number, public problem: any) {
    super(problem?.title || problem?.detail || `Request failed (${status})`);
  }
}

export async function api<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init.headers || {}),
    },
  });

  const text = await res.text();
  const body = text ? JSON.parse(text) : null;

  if (!res.ok) {
    // 401 means the dev token expired or was never issued; send them to sign in
    // rather than rendering an empty dashboard that looks like "no data".
    if (res.status === 401 && typeof window !== 'undefined') {
      clearToken();
      window.location.href = '/login';
    }
    throw new ApiError(res.status, body);
  }
  return body as T;
}

export async function login(email: string) {
  const res = await fetch(`${BASE}/api/v1/auth/dev-login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email }),
  });
  if (!res.ok) throw new ApiError(res.status, await res.json().catch(() => null));
  const data = await res.json();
  setToken(data.token);
  return data;
}
