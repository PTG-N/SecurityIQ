'use client';

import { useQuery } from '@tanstack/react-query';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading } from '@/components/ui';
import { ProcessTree, DATA_NOT_AVAILABLE } from '@/components/ProcessTree';

function Value({ value }: { value: any }) {
  if (value === undefined || value === null || value === '' || value === DATA_NOT_AVAILABLE) {
    return <span className="text-slate-400 italic text-xs">{DATA_NOT_AVAILABLE}</span>;
  }
  return <span>{String(value)}</span>;
}

function Detail({ label, value, mono }: { label: string; value: any; mono?: boolean }) {
  return (
    <div>
      <div className="text-xs text-slate-500 uppercase tracking-wide">{label}</div>
      <div className={`text-sm mt-0.5 break-all ${mono ? 'font-mono text-xs' : ''}`}>
        <Value value={value} />
      </div>
    </div>
  );
}

/**
 * The EDR incident view (Phase 6).
 *
 * Sections follow the analyst's questions in order — WHAT, WHEN, WHERE, WHO,
 * HOW, which process, which files, which connections, which technique, what
 * response — rather than following the shape of the underlying tables.
 */
export default function DetectionIncidentPage() {
  const { detectionKey } = useParams<{ detectionKey: string }>();

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['detection-context', detectionKey],
    queryFn: () => api(`/api/v1/endpoint-security/detections/${encodeURIComponent(detectionKey)}/context`),
    retry: false,
  });

  const tree = useQuery({
    queryKey: ['process-tree', data?.endpoint?.deviceId],
    queryFn: () => api(`/api/v1/endpoint-security/endpoints/${data.endpoint.deviceId}/process-tree`),
    enabled: !!data?.endpoint?.deviceId,
    retry: false,
  });

  if (isLoading) return <Shell><Loading /></Shell>;
  if (isError) {
    return (
      <Shell>
        <PageHeader title="Detection" />
        <div className="p-8">
          <Empty
            message={(error as any)?.status === 404 ? 'Detection not found.' : 'Could not load this detection.'}
            hint={String((error as any)?.message ?? '')}
          />
        </div>
      </Shell>
    );
  }

  const d = data.detection;

  return (
    <Shell>
      <PageHeader title={d.name} subtitle={d.explanation}>
        <Link href="/endpoint-security" className="text-sm text-sky-700 hover:underline">
          ← Endpoint Security
        </Link>
      </PageHeader>

      <div className="p-8 space-y-6">
        {/* WHAT / WHEN */}
        <Card title="Detection">
          <div className="grid grid-cols-4 gap-5">
            <div>
              <div className="text-xs text-slate-500 uppercase tracking-wide">Severity</div>
              <div className="mt-1"><Band value={d.severity} scale="state" /></div>
            </div>
            <Detail label="Confidence" value={d.confidence} />
            <Detail label="Status" value={d.status} />
            <Detail label="Detected at" value={new Date(d.detectedAt).toLocaleString()} />
            <Detail label="Rule" value={`${d.ruleId} v${d.ruleVersion}`} mono />
            <Detail label="Behaviour category" value={d.technique} />
            <Detail label="Actionable" value={d.actionable ? 'yes' : 'no (shadow rule)'} />
            <Detail label="Detection key" value={d.detectionKey} mono />
          </div>
          <p className="text-xs text-slate-500 border-t border-slate-100 mt-4 pt-3">
            {d.confidenceNote}
          </p>
        </Card>

        {/* WHERE / WHO */}
        <div className="grid grid-cols-2 gap-6">
          <Card title="Endpoint">
            {data.endpoint ? (
              <div className="grid grid-cols-2 gap-4">
                <Detail label="Hostname" value={data.endpoint.hostname} />
                <Detail label="Device id" value={data.endpoint.deviceId} mono />
                <Detail label="Platform" value={data.endpoint.platform} />
                <Detail label="OS version" value={data.endpoint.osVersion} />
                <Detail label="Owner" value={data.endpoint.primaryOwner} />
                <Detail label="Network zone" value={data.endpoint.networkZone} />
                <div>
                  <div className="text-xs text-slate-500 uppercase tracking-wide">Criticality</div>
                  <div className="mt-1"><Band value={data.endpoint.businessCriticality} scale="state" /></div>
                </div>
                <div>
                  <div className="text-xs text-slate-500 uppercase tracking-wide">Identity confidence</div>
                  <div className="mt-1 flex items-center gap-2">
                    <span className="font-semibold">{data.endpoint.identityConfidence}</span>
                    <Band value={data.endpoint.confidenceBand} scale="identity" />
                  </div>
                </div>
              </div>
            ) : <Empty message="No endpoint record resolved for this detection." />}
          </Card>

          <Card title="Users">
            {data.users?.length ? (
              <table className="data">
                <thead>
                  <tr><th>User</th><th>Session</th><th>Remote host</th><th>Last seen</th></tr>
                </thead>
                <tbody>
                  {data.users.map((u: any, i: number) => (
                    <tr key={i}>
                      <td className="font-medium">{u.user}</td>
                      <td className="text-slate-600">{u.sessionType}</td>
                      <td className="text-slate-600"><Value value={u.remoteHost} /></td>
                      <td className="text-slate-500 text-xs">
                        {new Date(u.lastObservedAt).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No session telemetry." hint={data.usersNote} />}
          </Card>
        </div>

        {/* MITRE */}
        <Card title="MITRE ATT&CK">
          {data.mitre?.tactic ? (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-sm">
                <span className="pill bg-slate-100 text-slate-700 border border-slate-200">
                  {data.mitre.tactic.name}
                </span>
                <span className="text-slate-400">→</span>
                <span className="mono font-medium">
                  {data.mitre.technique?.techniqueId} {data.mitre.technique?.name}
                </span>
                {data.mitre.subtechnique && (
                  <>
                    <span className="text-slate-400">→</span>
                    <span className="mono font-medium text-sky-700">
                      {data.mitre.subtechnique.techniqueId} {data.mitre.subtechnique.name}
                    </span>
                  </>
                )}
              </div>
              {data.mitre.description && (
                <p className="text-sm text-slate-600">{data.mitre.description}</p>
              )}
              <p className="text-xs text-slate-500">
                Mapping taken from the seeded ATT&CK reference data and the source system&apos;s own
                tags. Nothing here was inferred.
              </p>
            </div>
          ) : (
            <Empty message="No MITRE mapping." hint={data.mitre?.note} />
          )}
        </Card>

        {/* HOW — process tree */}
        <Card title="Process tree">
          {tree.isLoading ? <Loading /> : (
            <ProcessTree
              tree={tree.data?.tree ?? data.processTree ?? []}
              note={tree.data?.note ?? data.processNote}
              telemetryNote={tree.data?.telemetryNote}
            />
          )}
        </Card>

        {/* Files and network */}
        <div className="grid grid-cols-2 gap-6">
          <Card title="Files">
            {data.files?.length ? (
              <table className="data">
                <thead><tr><th>Path</th><th>Hash</th><th>Event</th></tr></thead>
                <tbody>
                  {data.files.slice(0, 25).map((f: any, i: number) => (
                    <tr key={i}>
                      <td className="mono break-all"><Value value={f.path} /></td>
                      <td className="mono text-slate-500 break-all">
                        {f.hash === DATA_NOT_AVAILABLE
                          ? <Value value={f.hash} />
                          : String(f.hash).slice(0, 16) + '…'}
                      </td>
                      <td className="text-slate-600 text-xs">{f.eventType}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No file activity." hint={data.filesNote} />}
          </Card>

          <Card title="Network activity">
            {data.network?.length ? (
              <table className="data">
                <thead>
                  <tr><th>Process</th><th>Destination</th><th>Port</th><th>Action</th></tr>
                </thead>
                <tbody>
                  {data.network.slice(0, 25).map((n: any, i: number) => (
                    <tr key={i}>
                      <td className="text-slate-700"><Value value={n.process} /></td>
                      <td className="mono"><Value value={n.destinationIp} /></td>
                      <td className="mono text-slate-600"><Value value={n.destinationPort} /></td>
                      <td className="text-slate-600 text-xs"><Value value={n.action} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No network activity." hint={data.networkNote} />}
          </Card>
        </div>

        {/* Timeline */}
        <Card
          title="Timeline"
          action={
            <span className="text-xs text-slate-500">
              {data.isMultiSource ? `${data.contributors?.length} sources` : 'single source'}
            </span>
          }
        >
          {data.timeline?.length ? (
            <div className="max-h-96 overflow-y-auto">
              <table className="data">
                <thead>
                  <tr><th>When</th><th>Source</th><th>Kind</th><th>What</th><th>Severity</th></tr>
                </thead>
                <tbody>
                  {data.timeline.map((t: any, i: number) => (
                    <tr key={i}>
                      <td className="text-slate-500 text-xs whitespace-nowrap">
                        {new Date(t.at).toLocaleString()}
                      </td>
                      <td className="mono text-slate-600">{t.source}</td>
                      <td className="text-slate-600 text-xs">{t.kind}</td>
                      <td>{t.title}</td>
                      <td>{t.severity ? <Band value={t.severity} scale="state" /> : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <Empty message="No timeline entries." />}
          <p className="text-xs text-slate-500 border-t border-slate-100 mt-3 pt-3">
            Entries are grouped because they share a device identifier — an observed fact. No causal
            relationship between them is asserted.
          </p>
        </Card>

        {/* Evidence and response */}
        <div className="grid grid-cols-2 gap-6">
          <Card title="Evidence">
            {data.evidence?.length ? (
              <table className="data">
                <thead><tr><th>Type</th><th>Source</th><th>Authority</th><th>Observed</th></tr></thead>
                <tbody>
                  {data.evidence.slice(0, 15).map((e: any) => (
                    <tr key={e.id}>
                      <td className="text-slate-700">{e.evidenceType}</td>
                      <td className="mono text-slate-600">{e.sourceSystem}</td>
                      <td className="text-slate-600 text-xs">{e.authority}</td>
                      <td className="text-slate-500 text-xs">
                        {new Date(e.observedAt).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No evidence records." />}
          </Card>

          <Card title="Response actions">
            {data.responseActions?.length ? (
              <table className="data">
                <thead><tr><th>Action</th><th>Status</th><th>Requested by</th><th>Outcome</th></tr></thead>
                <tbody>
                  {data.responseActions.map((a: any) => (
                    <tr key={a.actionKey}>
                      <td className="mono">{a.actionType}</td>
                      <td className="text-slate-600">{a.status}</td>
                      <td className="text-slate-600 text-xs">{a.requestedBy}</td>
                      <td className="text-slate-500 text-xs">
                        {a.outcome?.detail ?? a.failureReason ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty
                message="No response actions."
                hint="Response is proposed, gated and executed from the Risk Cases workflow, which is the only path through the eight decision gates."
              />
            )}
          </Card>
        </div>

        {data.malwareScans?.length > 0 && (
          <Card title="Malware scans" action={
            <span className="text-xs text-slate-500">Open-source, signature-based</span>
          }>
            <table className="data">
              <thead><tr><th>File</th><th>Verdict</th><th>Malware</th><th>Action</th><th>Scanner</th></tr></thead>
              <tbody>
                {data.malwareScans.map((s: any) => (
                  <tr key={s.id}>
                    <td className="mono break-all"><Value value={s.filePath} /></td>
                    <td>
                      <span className={`pill ${
                        s.verdict === 'infected' ? 'bg-red-50 text-red-700 border border-red-200'
                        : s.verdict === 'error' ? 'bg-amber-50 text-amber-800 border border-amber-200'
                        : 'bg-emerald-50 text-emerald-700 border border-emerald-200'}`}>
                        {s.verdict}
                      </span>
                    </td>
                    <td><Value value={s.malwareName} /></td>
                    <td className="text-slate-600 text-xs">{s.action}</td>
                    <td className="text-slate-600 text-xs">{s.scanner}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        )}
      </div>
    </Shell>
  );
}
