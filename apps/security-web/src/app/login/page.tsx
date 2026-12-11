'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { login } from '@/lib/api';

/**
 * Development sign-in.
 *
 * There is no password because there is none to have: the API mints a local
 * token so the stack runs without an Entra tenant, and refuses to do so outside
 * development. Production replaces this screen with an MSAL redirect.
 */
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

        <div className="bg-white rounded-lg shadow-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold">Development sign-in</h2>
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

        <p className="text-center text-xs text-slate-500 mt-6">
          Development authentication only. Disabled when NODE_ENV=production.
        </p>
      </div>
    </div>
  );
}
