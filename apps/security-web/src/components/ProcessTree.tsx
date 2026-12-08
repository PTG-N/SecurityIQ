'use client';

import { useState } from 'react';

export const DATA_NOT_AVAILABLE = 'Data not available from current telemetry';

/**
 * Process tree (Phase 7).
 *
 * ── THE ONE RULE ─────────────────────────────────────────────────────────────
 * A field the telemetry did not supply renders as the literal sentence
 * "Data not available from current telemetry", greyed and italic — never as a
 * blank cell, an em dash, or a plausible-looking guess. A blank reads as
 * "there was nothing there", which is a different claim entirely, and an
 * analyst who cannot tell the two apart will act on the wrong one.
 */
function Unavailable() {
  return (
    <span className="text-slate-400 italic text-xs">{DATA_NOT_AVAILABLE}</span>
  );
}

function Field({ label, value }: { label: string; value: any }) {
  const missing = value === undefined || value === null || value === '' || value === DATA_NOT_AVAILABLE;
  return (
    <div>
      <div className="text-xs text-slate-500 uppercase tracking-wide">{label}</div>
      <div className="text-sm mt-0.5 break-all">
        {missing ? <Unavailable /> : <span className="font-mono text-xs">{String(value)}</span>}
      </div>
    </div>
  );
}

function Node({ node, depth, selected, onSelect }: {
  node: any; depth: number; selected: string | null; onSelect: (n: any) => void;
}) {
  const [expanded, setExpanded] = useState(depth < 2);
  const hasChildren = node.children?.length > 0;
  const isSelected = selected === String(node.pid);

  return (
    <div>
      <div
        className={`flex items-center gap-2 py-1 px-2 rounded cursor-pointer text-sm ${
          isSelected ? 'bg-sky-50 border border-sky-200' : 'hover:bg-slate-50 border border-transparent'
        }`}
        style={{ marginLeft: depth * 18 }}
        onClick={() => onSelect(node)}
      >
        {hasChildren ? (
          <button
            onClick={(e) => { e.stopPropagation(); setExpanded((v) => !v); }}
            className="text-slate-400 hover:text-slate-700 w-4 text-xs"
          >
            {expanded ? '▾' : '▸'}
          </button>
        ) : <span className="w-4" />}

        <span className="font-mono text-xs text-slate-500">{node.pid}</span>
        <span className="font-medium">{node.name}</span>

        {!node.parentKnown && (
          <span
            className="pill bg-amber-50 text-amber-800 border border-amber-200"
            title="The parent process was never observed. This branch is rooted where collection began, not where execution began."
          >
            parent not observed
          </span>
        )}
        {hasChildren && (
          <span className="text-xs text-slate-400">{node.children.length}</span>
        )}
      </div>

      {expanded && hasChildren && node.children.map((c: any) => (
        <Node key={c.pid} node={c} depth={depth + 1} selected={selected} onSelect={onSelect} />
      ))}
    </div>
  );
}

export function ProcessTree({ tree, note, telemetryNote }: {
  tree: any[]; note?: string | null; telemetryNote?: string;
}) {
  const [selected, setSelected] = useState<any>(null);

  if (!tree?.length) {
    return (
      <div className="text-center py-10">
        <p className="text-sm text-slate-500">No process telemetry for this endpoint.</p>
        {note && <p className="text-xs text-slate-400 mt-2 max-w-lg mx-auto">{note}</p>}
      </div>
    );
  }

  return (
    <div>
      {telemetryNote && (
        <p className="text-xs text-slate-500 bg-slate-50 border border-slate-200 rounded px-3 py-2 mb-3">
          {telemetryNote}
        </p>
      )}
      {note && (
        <p className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded px-3 py-2 mb-3">
          {note}
        </p>
      )}

      <div className="grid grid-cols-2 gap-5">
        <div className="max-h-[26rem] overflow-y-auto pr-2 border-r border-slate-100">
          {tree.map((n) => (
            <Node
              key={n.pid} node={n} depth={0}
              selected={selected ? String(selected.pid) : null}
              onSelect={setSelected}
            />
          ))}
        </div>

        <div>
          {selected ? (
            <div className="space-y-3">
              <div className="text-sm font-semibold">{selected.name}</div>
              <div className="grid grid-cols-2 gap-3">
                <Field label="PID" value={selected.pid} />
                <Field label="Parent PID" value={selected.ppid} />
              </div>
              <Field label="Executable" value={selected.path} />
              <Field label="Command line" value={selected.commandLine} />
              <div className="grid grid-cols-2 gap-3">
                <Field label="User" value={selected.user} />
                <Field label="Hash" value={selected.hash} />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Start time" value={selected.startTime} />
                <Field label="Endpoint" value={selected.endpoint} />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <Field label="First observed" value={new Date(selected.firstObservedAt).toLocaleString()} />
                <Field label="Last observed" value={new Date(selected.lastObservedAt).toLocaleString()} />
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-400 py-8 text-center">
              Select a process to see its detail.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
