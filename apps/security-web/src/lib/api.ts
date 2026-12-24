'use client';

const BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const TOKEN_KEY = 'securityiq.token';
/** Set while an identity-provider session (HttpOnly cookie) is live; not a secret (lane idp). */
const SESSION_KEY = 'securityiq.session';
let csrfToken: string | null = null;

export function getToken(): string | null {
  if (typeof window === 'undefined') return null;
  return window.localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string) {
  window.localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  window.localStorage.removeItem(TOKEN_KEY);
  window.localStorage.removeItem(SESSION_KEY);
  csrfToken = null;
}

/** Signed in with a development token (pilot mode) or an identity-provider session. */
export function isSignedIn(): boolean {
  if (typeof window === 'undefined') return false;
  return !!getToken() || window.localStorage.getItem(SESSION_KEY) === '1';
}

/** Authorization header for a development token; sessions use the cookie. */
export function authHeaders(): Record<string, string> {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

/** How to sign in (GET /auth/config): identity provider, pilot dev sign-in, or nothing. */
export async function authConfig(): Promise<any> {
  const res = await fetch(`${BASE}/auth/config`, { credentials: 'include', cache: 'no-store' });
  if (!res.ok) throw new ApiError(res.status, await res.json().catch(() => null));
  return res.json();
}

/** The identity-provider session, if any; also loads the CSRF token. */
export async function loadSession(): Promise<any | null> {
  if (typeof window === 'undefined') return null;
  const res = await fetch(`${BASE}/auth/session`, { credentials: 'include', cache: 'no-store' }).catch(() => null);
  if (!res || !res.ok) {
    window.localStorage.removeItem(SESSION_KEY);
    csrfToken = null;
    return null;
  }
  const data = await res.json();
  csrfToken = data.csrf_token ?? null;
  window.localStorage.setItem(SESSION_KEY, '1');
  return data;
}

/** Send the browser to the identity provider (authorization code + PKCE, server side). */
export function startSignIn(returnTo = '/') {
  window.location.href = `${BASE}/auth/login?return_to=${encodeURIComponent(returnTo)}`;
}

/** End the session (or forget the development token); returns the provider's sign-out URL, if any. */
export async function signOut(): Promise<string | null> {
  if (getToken()) {
    clearToken();
    return null;
  }
  if (!csrfToken) await loadSession();
  const res = await fetch(`${BASE}/auth/logout`, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}) },
  }).catch(() => null);
  const data = res && res.ok ? await res.json().catch(() => null) : null;
  clearToken();
  return data?.idp_logout_url ?? null;
}

export class ApiError extends Error {
  constructor(public status: number, public problem: any) {
    super(problem?.title || problem?.detail || `Request failed (${status})`);
  }
}

export async function api<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const method = (init.method ?? 'GET').toUpperCase();
  if (!token && method !== 'GET' && method !== 'HEAD' && !csrfToken) await loadSession();
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(!token && csrfToken && method !== 'GET' && method !== 'HEAD' ? { 'X-CSRF-Token': csrfToken } : {}),
      ...(init.headers || {}),
    },
  });

  const text = await res.text();
  const body = text ? JSON.parse(text) : null;

  if (!res.ok) {
    // 401 means the session or dev token ended or never existed; send them to
    // sign in rather than rendering an empty dashboard that looks like "no data".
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
