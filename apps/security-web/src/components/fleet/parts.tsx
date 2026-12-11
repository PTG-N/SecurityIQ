'use client';

import { useEffect, useId, useRef, useState } from 'react';
import { Empty, Loading } from '@/components/ui';
import {
  DEVICE_STATE_LABELS, type DeviceState, errorMessage, errorStatus, healthTone, isRouteMissing,
} from '@/lib/fleet-core';

export const btn = 'text-sm px-3 py-1.5 rounded border border-slate-300 hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500';
export const btnPrimary = 'text-sm px-3 py-1.5 rounded bg-slate-900 text-white hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500';
export const btnDanger = 'text-sm px-3 py-1.5 rounded bg-red-600 text-white hover:bg-red-700 disabled:opacity-40 disabled:cursor-not-allowed focus:outline-none focus-visible:ring-2 focus-visible:ring-red-500';
export const input = 'w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded focus:outline-none focus:ring-2 focus:ring-sky-500';
export const labelCls = 'text-xs text-slate-500 uppercase tracking-wide';

export function Notice({ tone = 'info', title, children }: {
  tone?: 'info' | 'warn' | 'bad' | 'good'; title?: string; children?: React.ReactNode;
}) {
  const cls = {
    info: 'border-sky-300 bg-sky-50 text-sky-900',
    warn: 'border-amber-300 bg-amber-50 text-amber-900',
    bad: 'border-red-300 bg-red-50 text-red-800',
    good: 'border-emerald-300 bg-emerald-50 text-emerald-900',
  }[tone];
  return (
    <div className={`card px-5 py-3 text-sm ${cls}`} role={tone === 'bad' ? 'alert' : 'status'}>
      {title && <strong className="mr-1">{title}</strong>}
      {children}
    </div>
  );
}

/** Shown when a route the page needs is not on the server yet. */
export function ApiPending({ route, what }: { route: string; what: string }) {
  return (
    <div className="card border-dashed border-slate-300 bg-slate-50 px-5 py-6 text-sm text-slate-600">
      <div className="flex items-center gap-2">
        <span className="pill bg-slate-200 text-slate-700">API pending</span>
        <span className="mono">{route}</span>
      </div>
      <p className="mt-2">{what}</p>
      <p className="mt-1 text-xs text-slate-500">
        Proposed in <span className="mono">docs/agent/proposals/console-missing-apis.md</span>; this view fills in once the
        control-plane lane ships the route.
      </p>
    </div>
  );
}

/**
 * Loading / missing route / permission / error, in that order. Returns null
 * when the query has data and the caller should render it.
 */
export function QueryState({ q, route, pendingWhat, capability, emptyHint }: {
  q: { isLoading: boolean; isError: boolean; error: unknown };
  route: string; pendingWhat?: string; capability?: string; emptyHint?: string;
}) {
  if (q.isLoading) return <Loading />;
  if (!q.isError) return null;
  if (isRouteMissing(q.error)) return <ApiPending route={route} what={pendingWhat ?? 'This view needs a server route that does not exist yet.'} />;
  if (errorStatus(q.error) === 403) {
    return <Empty message={capability ? `Your role does not hold ${capability}.` : 'Permission denied.'}
      hint={emptyHint ?? 'This is a permission boundary, not an empty fleet.'} />;
  }
  return <Notice tone="bad" title="Could not load.">{errorMessage(q.error)}</Notice>;
}

export function ErrorText({ error }: { error: unknown }) {
  if (!error) return null;
  return <p role="alert" className="text-sm text-red-700 mt-2">{errorMessage(error)}</p>;
}

export function Problems({ errors, warnings }: { errors?: string[]; warnings?: string[] }) {
  if (!errors?.length && !warnings?.length) return null;
  return (
    <div className="space-y-1 mt-2">
      {errors?.map((e) => <p key={e} role="alert" className="text-sm text-red-700">{e}</p>)}
      {warnings?.map((w) => <p key={w} className="text-sm text-amber-700">{w}</p>)}
    </div>
  );
}

const STATE_CLASS: Record<DeviceState, string> = {
  online: 'bg-emerald-50 text-emerald-700',
  stale: 'bg-amber-50 text-amber-700',
  isolated: 'bg-orange-50 text-orange-700',
  revoked: 'bg-slate-200 text-slate-700',
  reenrolment_needed: 'bg-red-50 text-red-700',
};
export function StatePill({ state }: { state: DeviceState }) {
  return <span className={`pill ${STATE_CLASS[state]}`}>{DEVICE_STATE_LABELS[state]}</span>;
}

export function HealthPill({ state, title }: { state: string; title?: string }) {
  const cls = {
    good: 'bg-emerald-50 text-emerald-700', warn: 'bg-amber-50 text-amber-700',
    bad: 'bg-red-50 text-red-700', muted: 'bg-slate-100 text-slate-600',
  }[healthTone(state)];
  return <span className={`pill ${cls}`} title={title}>{state}</span>;
}

const STATUS_CLASS: Record<string, string> = {
  queued: 'bg-slate-100 text-slate-600', delivered: 'bg-sky-50 text-sky-700', accepted: 'bg-indigo-50 text-indigo-700',
  succeeded: 'bg-emerald-50 text-emerald-700', failed: 'bg-red-50 text-red-700', rejected: 'bg-red-50 text-red-700',
  unsupported: 'bg-amber-50 text-amber-700', expired: 'bg-slate-200 text-slate-600',
  active: 'bg-emerald-50 text-emerald-700', revoked: 'bg-slate-200 text-slate-700', used: 'bg-slate-100 text-slate-600',
  exhausted: 'bg-amber-50 text-amber-700', complete: 'bg-emerald-50 text-emerald-700', completed: 'bg-emerald-50 text-emerald-700',
};
export function StatusPill({ status }: { status: string }) {
  return <span className={`pill ${STATUS_CLASS[status] ?? 'bg-slate-100 text-slate-600'}`}>{status}</span>;
}

/**
 * Modal dialog: labelled, focus moves in on open and back to the opener on
 * close, Escape cancels, Tab stays inside.
 */
export function Dialog({ open, title, onClose, children }: {
  open: boolean; title: string; onClose: () => void; children: React.ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  // Kept in a ref so a new onClose each render does not re-run the effect
  // (which would move focus back to the first field while typing).
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement as HTMLElement | null;
    const node = ref.current;
    const focusables = () => Array.from(node?.querySelectorAll<HTMLElement>(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])') ?? []).filter((e) => !e.hasAttribute('disabled'));
    (focusables()[0] ?? node)?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.preventDefault(); close.current(); return; }
      if (e.key !== 'Tab') return;
      const f = focusables();
      if (!f.length) return;
      const first = f[0];
      const last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('keydown', onKey); opener?.focus?.(); };
  }, [open]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink/50 p-4" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={ref} role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1}
        className="card w-full max-w-lg max-h-[90vh] overflow-y-auto focus:outline-none">
        <div className="card-header"><h2 id={titleId} className="card-title">{title}</h2></div>
        <div className="card-body">{children}</div>
      </div>
    </div>
  );
}

/** Plaintext secret shown once, with copy. Never logged, never stored. */
export function SecretOnce({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState<'idle' | 'ok' | 'failed'>('idle');
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className={labelCls}>{label}</label>
      <div className="flex gap-2 mt-1">
        <input id={id} readOnly value={value} className={`${input} mt-0 mono`} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" className={btn} onClick={async () => {
          try { await navigator.clipboard.writeText(value); setCopied('ok'); } catch { setCopied('failed'); }
        }}>Copy</button>
      </div>
      <p className="text-xs mt-1 text-slate-500" aria-live="polite">
        {copied === 'ok' ? 'Copied.' : copied === 'failed' ? 'Copy failed: select the field and copy by hand.' : ''}
      </p>
    </div>
  );
}

/** A disabled action with the reason as its accessible description. */
export function Gate({ allowed, capability, children }: { allowed: boolean; capability: string; children: React.ReactNode }) {
  if (allowed) return <>{children}</>;
  return <span className="text-xs text-slate-400" title={`Requires ${capability}`}>Requires <span className="mono">{capability}</span></span>;
}
