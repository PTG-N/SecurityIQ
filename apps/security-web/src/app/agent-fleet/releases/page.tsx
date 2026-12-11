'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { Gate, Notice, Problems, QueryState, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import {
  ADMIN, ARCHES, ARTIFACT_KIND_LABELS, ARTIFACT_MAX_BYTES, CAP, PLATFORMS, PUSHED_ARTIFACT_KINDS, type PushedArtifactKind,
  compareArtifactVersions, errorMessage, errorStatus, formatBytes, formatTime, highestByKind, shortSha, validateReleaseForm,
} from '@/lib/fleet-core';

export default function AgentFleetReleasesPage() {
  const { can } = useCaps();
  const qc = useQueryClient();
  const releases = useQuery({ queryKey: ['fleet', 'releases'], queryFn: fleet.listReleases, retry: false });
  const highest = releases.data ? highestByKind(releases.data) : {};

  const [kind, setKind] = useState<PushedArtifactKind>('ARTIFACT_KIND_RULE_BUNDLE');
  const [version, setVersion] = useState('');
  const [platform, setPlatform] = useState('any');
  const [arch, setArch] = useState('any');
  const [file, setFile] = useState<File | null>(null);
  const [errors, setErrors] = useState<string[]>([]);
  const [fileKey, setFileKey] = useState(0);

  const publish = useMutation({
    mutationFn: (v: { kind: string; version: string; platform: string; arch: string; file: File }) =>
      fleet.publishRelease(v.kind, v.version, v.platform, v.arch, v.file),
    onSuccess: () => { setFile(null); setFileKey((k) => k + 1); setVersion(''); qc.invalidateQueries({ queryKey: ['fleet', 'releases'] }); },
  });

  const form = { kind, version, platform, arch, fileSize: file ? file.size : null };
  const preview = validateReleaseForm(form, highest[kind]);
  const rows = (releases.data ?? []).slice().sort((a, b) => a.kind.localeCompare(b.kind) || compareArtifactVersions(b.version, a.version));

  return (
    <FleetShell title="Agent Fleet · Releases"
      subtitle="Pushed artefacts: rule bundles, YARA sets, hash sets, catalogues and agent binaries. Devices are told on their next poll and refuse any downgrade.">
      <Card title="Current version per kind">
        <QueryState q={releases} route={`GET ${ADMIN}/artifacts`} capability={CAP.read}
          pendingWhat="Every published release (kind, version, platform, arch, size, SHA-256). Until it exists, publishing still works and the server enforces increasing versions." />
        {releases.data && (
          <>
            <div className="grid grid-cols-6 gap-3 mb-4">
              {PUSHED_ARTIFACT_KINDS.map((k) => (
                <div key={k} className="card px-4 py-3">
                  <div className="text-xs text-slate-500 uppercase tracking-wide">{ARTIFACT_KIND_LABELS[k]}</div>
                  <div className="mono text-sm mt-1">{highest[k] ?? '—'}</div>
                </div>
              ))}
            </div>
            {!rows.length ? <Empty message="No releases published yet." /> : (
              <table className="data">
                <thead><tr><th>Kind</th><th>Version</th><th>Build</th><th>Size</th><th>SHA-256</th><th>Published</th></tr></thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={`${r.kind}/${r.version}/${r.platform}-${r.arch}`}>
                      <td>{ARTIFACT_KIND_LABELS[r.kind as PushedArtifactKind] ?? r.kind}</td>
                      <td className="mono">{r.version}</td>
                      <td className="mono">{r.platform}-{r.arch}</td>
                      <td className="text-xs">{formatBytes(r.size)}</td>
                      <td className="mono" title={r.sha256}>{shortSha(r.sha256)}</td>
                      <td className="text-xs text-slate-500">{formatTime(r.created_at)}{r.created_by ? <div>{r.created_by}</div> : null}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </Card>

      <Card title="Publish a release">
        <Gate allowed={can(CAP.manage)} capability={CAP.manage}>
          <form className="space-y-3" onSubmit={(e) => {
            e.preventDefault();
            const v = validateReleaseForm(form, highest[kind]);
            if (!v.ok || !file) { setErrors(v.ok ? ['Choose a file.'] : v.errors); return; }
            setErrors([]);
            publish.mutate({ kind, version: v.value.version, platform, arch, file });
          }}>
            <div className="grid grid-cols-5 gap-3">
              <div>
                <label htmlFor="r-kind" className={labelCls}>Kind</label>
                <select id="r-kind" className={input} value={kind} onChange={(e) => setKind(e.target.value as PushedArtifactKind)}>
                  {PUSHED_ARTIFACT_KINDS.map((k) => <option key={k} value={k}>{ARTIFACT_KIND_LABELS[k]}</option>)}
                </select>
                <p className="text-xs text-slate-400 mt-1">Max {formatBytes(ARTIFACT_MAX_BYTES[kind])}</p>
              </div>
              <div>
                <label htmlFor="r-version" className={labelCls}>Version</label>
                <input id="r-version" className={`${input} mono`} value={version} onChange={(e) => setVersion(e.target.value)}
                  placeholder="2026.12.11.1" aria-describedby="r-version-hint" />
                <p id="r-version-hint" className="text-xs text-slate-400 mt-1">
                  Dotted numeric{highest[kind] ? `, above ${highest[kind]}` : ', higher than any published'}.
                </p>
              </div>
              <div>
                <label htmlFor="r-platform" className={labelCls}>Platform</label>
                <select id="r-platform" className={input} value={platform} onChange={(e) => setPlatform(e.target.value)}>
                  {PLATFORMS.map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="r-arch" className={labelCls}>Arch</label>
                <select id="r-arch" className={input} value={arch} onChange={(e) => setArch(e.target.value)}>
                  {ARCHES.map((a) => <option key={a} value={a}>{a}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="r-file" className={labelCls}>File</label>
                <input key={fileKey} id="r-file" type="file" className="mt-1 text-sm w-full" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
                {file && <p className="text-xs text-slate-400 mt-1">{formatBytes(file.size)}</p>}
              </div>
            </div>
            <Problems errors={errors} warnings={preview.warnings} />
            <p className="text-xs text-slate-500">
              The file is streamed as-is; the server computes its size and SHA-256 and signs it at delivery. Formats:
              <span className="mono"> agent/securityiq-agent/rules/prevent-bundles.md</span>.
            </p>
            <button type="submit" className={btnPrimary} disabled={publish.isPending}>{publish.isPending ? 'Uploading…' : 'Publish release'}</button>
            {publish.isError && (
              <Notice tone="bad" title={errorStatus(publish.error) === 409 ? 'Refused: version not higher.' : 'Publish failed.'}>
                {errorMessage(publish.error)}
              </Notice>
            )}
            {publish.data && (
              <Notice tone="good">
                Published {ARTIFACT_KIND_LABELS[publish.data.kind as PushedArtifactKind] ?? publish.data.kind}{' '}
                <span className="mono">{publish.data.version}</span> ({publish.data.platform}-{publish.data.arch}),{' '}
                {formatBytes(publish.data.size)}, SHA-256 <span className="mono">{publish.data.sha256}</span>.
              </Notice>
            )}
          </form>
        </Gate>
      </Card>
    </FleetShell>
  );
}
