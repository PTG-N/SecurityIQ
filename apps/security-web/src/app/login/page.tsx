'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { authConfig, login, startSignIn } from '@/lib/api';

/**
 * Sign-in (lane idp, docs/agent/IDENTITY.md 3).
 *
 * Production: one button, "Sign in with <provider>", which sends the browser
 * to the identity provider (OIDC code + PKCE, MFA required, done by the API).
 * Pilot mode only (AUTH_MODE=dev, never in production): the development
 * users below as well; the API refuses that sign-in otherwise.
 */
const ERRORS: Record<string, string> = {
  mfa_required: 'Sign-in refused: multi-factor authentication is required. Sign in again and complete MFA.',
  no_role: 'Sign-in refused: your account has no SecurityIQ role. Ask an administrator to assign one.',
  user_disabled: 'Sign-in refused: your SecurityIQ account is disabled.',
  signin_not_configured: 'Sign-in through the identity provider is not configured on this server.',
  expired_or_used_state: 'The sign-in took too long or was already used. Try again.',
  browser_mismatch: 'The sign-in was started in another browser. Try again.',
  provider_error: 'The identity provider refused the sign-in.',
};
const SEED_USERS = [
  { email: 'analyst@securityiq.dev', role: 'SOC Analyst' },
  { email: 'endpoint@securityiq.dev', role: 'Endpoint Security' },
  { email: 'agentowner@securityiq.dev', role: 'AI-Agent Owner' },
  { email: 'detection@securityiq.dev', role: 'Detection Engineering' },
  { email: 'ciso@securityiq.dev', role: 'CISO / Risk' },
  { email: 'audit@securityiq.dev', role: 'Compliance / Audit' },
  { email: 'itops@securityiq.dev', role: 'IT Operations' },
  { email: 'admin@securityiq.dev', role: 'Platform Admin' },
];

/**
 * Local pilot stack only (deploy/local-pilot): its two seeded users are
 * listed first when the console is built with NEXT_PUBLIC_LOCAL_PILOT=1.
 * Sign-in itself is still the API's development sign-in, which the API
 * refuses outside development.
 */
const LOCAL_PILOT_USERS = process.env.NEXT_PUBLIC_LOCAL_PILOT === '1' ? [
  { email: 'pilot-admin@securityiq.dev', role: 'Local pilot: Admin (fleet, propose, execute, release, revoke)' },
  { email: 'pilot-approver@securityiq.dev', role: 'Local pilot: Approver (approves response actions)' },
] : [];

export default function LoginPage() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [cfg, setCfg] = useState<any>(null);
  const [cfgError, setCfgError] = useState(false);

  useEffect(() => {
    const code = new URLSearchParams(window.location.search).get('error');
    if (code) setError(ERRORS[code] ?? `Sign-in refused (${code}).`);
    authConfig().then(setCfg).catch(() => setCfgError(true));
  }, []);

  // Pilot mode lists the development users; without /auth/config (an older
  // API) the local pilot build still shows them, as before.
  const showDev = cfg ? cfg.dev_login === true : (cfgError || process.env.NEXT_PUBLIC_LOCAL_PILOT === '1');

  async function signIn(email: string) {
    setBusy(email);
    setError(null);
    try {
      await login(email);
      router.replace('/');
    } catch (err: any) {
      setError(err.message ?? 'Sign-in failed');
      setBusy(null);
    }
  }

  return (
    <div className="min-h-screen bg-ink flex items-center justify-center p-6">
      <div className="w-full max-w-lg">
        <div className="text-center mb-8">
          <div className="text-2xl font-semibold text-white tracking-tight">
            Security<span className="text-sky-400">IQ</span>
          </div>
          <p className="text-slate-400 text-sm mt-1">Endpoint + AI Agent Security Intelligence</p>
        </div>

        {cfg?.oidc?.enabled && (
          <div className="bg-white rounded-lg shadow-xl overflow-hidden mb-6">
            <div className="px-6 py-5">
              <h2 className="text-sm font-semibold">Sign in</h2>
              <p className="text-xs text-slate-500 mt-1">
                With your organisation account. Multi-factor authentication is required.
              </p>
              <button
                onClick={() => { setBusy('oidc'); startSignIn('/'); }}
                disabled={!!busy}
                className="mt-4 w-full rounded-md bg-sky-600 hover:bg-sky-700 disabled:opacity-50 text-white text-sm font-medium py-2.5"
              >
                {busy === 'oidc' ? 'Redirecting…' : `Sign in with ${cfg.oidc.provider_name}`}
              </button>
            </div>
          </div>
        )}

        {cfg && !cfg.oidc?.enabled && !cfg.dev_login && (
          <div className="bg-white rounded-lg shadow-xl px-6 py-5 text-sm text-slate-700 mb-6">
            Sign-in is not configured on this server{cfg.oidc?.reason ? ` (${cfg.oidc.reason})` : ''}.
            An administrator must set up the identity provider (docs/agent/IDENTITY.md).
          </div>
        )}

        {error && !showDev && (
          <div className="px-6 py-3 mb-6 rounded-md bg-red-50 border border-red-200 text-sm text-red-700">{error}</div>
        )}

        {showDev && (
        <div className="bg-white rounded-lg shadow-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold">Development sign-in (pilot mode)</h2>
            <p className="text-xs text-slate-500 mt-1">
              Choose a role to see how capabilities change what is visible and what is permitted.
            </p>
          </div>

          <div className="divide-y divide-slate-100 max-h-[26rem] overflow-y-auto">
            {[...LOCAL_PILOT_USERS, ...SEED_USERS].map((u) => (
              <button
                key={u.email}
                onClick={() => signIn(u.email)}
                disabled={!!busy}
                className="w-full px-6 py-3 flex items-center justify-between hover:bg-slate-50 disabled:opacity-50 text-left transition-colors"
              >
                <div>
                  <div className="text-sm font-medium">{u.role}</div>
                  <div className="text-xs text-slate-500 mono">{u.email}</div>
                </div>
                <span className="text-xs text-slate-400">
                  {busy === u.email ? 'signing in…' : 'sign in →'}
                </span>
              </button>
            ))}
          </div>

          {error && (
            <div className="px-6 py-3 bg-red-50 border-t border-red-200 text-sm text-red-700">
              {error}
              <div className="text-xs mt-1 text-red-600">
                Is the API running on port 8000, and has <span className="mono">npm run seed</span> been run?
              </div>
            </div>
          )}
        </div>
        )}

        {showDev && (
          <p className="text-center text-xs text-slate-500 mt-6">
            Development sign-in: local pilot only (AUTH_MODE=dev). Refused when NODE_ENV=production.
          </p>
        )}
      </div>
    </div>
  );
}
