'use client';

import { useQuery } from '@tanstack/react-query';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading } from '@/components/ui';
import { AgentPill } from '@/components/AgentPill';

function Field({ label, value }: { label: string; value: any }) {
  const missing = value === null || value === undefined || value === '';
  return (
    <div>
      <div className="text-xs text-slate-500 uppercase tracking-wide">{label}</div>
      <div className="text-sm mt-0.5 break-all">
        {missing
          ? <span className="text-slate-400 italic text-xs">Not recorded</span>
          : String(value)}
      </div>
    </div>
  );
}

export default function EndpointManagementDetailPage() {
  const { deviceId } = useParams<{ deviceId: string }>();

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['em-detail', deviceId],
    queryFn: () => api(`/api/v1/endpoint-management/endpoints/${encodeURIComponent(deviceId)}`),
    retry: false,
  });

  if (isLoading) return <Shell><Loading /></Shell>;
  if (isError) {
    return (
      <Shell>
        <PageHeader title="Endpoint" />
        <div className="p-8">
          <Empty
            message={(error as any)?.status === 404 ? 'Endpoint not found.' : 'Could not load this endpoint.'}
            hint={String((error as any)?.message ?? '')}
          />
        </div>
      </Shell>
    );
  }

  const { employee, device, management, agent, posture } = data;
  const modules: any[] = agent?.moduleHealth ?? [];

  return (
    <Shell>
      <PageHeader title={device.hostname} subtitle={device.deviceId}>
        <div className="flex items-center gap-3">
          {agent && (
            <Link href={`/agent-fleet/devices/${encodeURIComponent(device.deviceId)}`} className="text-sm text-sky-700 hover:underline">
              Agent Fleet device →
            </Link>
          )}
          <Link href="/endpoint-management" className="text-sm text-sky-700 hover:underline">
            ← Endpoint Management
          </Link>
        </div>
      </PageHeader>

      <div className="p-8 space-y-6">
        {!management.protected && (
          <div className="card border-red-300 bg-red-50 px-5 py-3 text-sm text-red-800">
            <strong>Not protected.</strong> {management.reason}
          </div>
        )}

        <div className="grid grid-cols-3 gap-6">
          <Card title="Employee">
            {employee ? (
              <div className="space-y-3">
                <Field label="Name" value={employee.displayName} />
                <Field label="Email" value={employee.email} />
                <Field label="Department" value={employee.department} />
                <div>
                  <div className="text-xs text-slate-500 uppercase tracking-wide">Directory status</div>
                  <div className="mt-1"><Band value={employee.status} scale="state" /></div>
                </div>
                {employee.groups?.length > 0 && (
                  <Field label="Groups" value={employee.groups.join(', ')} />
                )}
              </div>
            ) : (
              <Empty message="No linked employee." hint={data.employeeNote} />
            )}
          </Card>

          <Card title="Device">
            <div className="grid grid-cols-2 gap-3">
              <Field label="Device class" value={device.deviceClass} />
              <Field label="Platform" value={device.platform} />
              <Field label="OS version" value={device.osVersion} />
              <Field label="Serial" value={device.serial} />
              <Field label="IP address" value={device.ipAddress} />
              <Field label="MAC address" value={device.macAddress} />
              <Field label="Location" value={device.location?.name} />
              <Field label="Network zone" value={device.networkZone} />
              <div>
                <div className="text-xs text-slate-500 uppercase tracking-wide">Criticality</div>
                <div className="mt-1"><Band value={device.businessCriticality} scale="state" /></div>
              </div>
              <Field label="Data class" value={device.dataClassification} />
            </div>
          </Card>

          <Card title="Agent status">
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <AgentPill status={management.agentStatus} />
                {management.protected
                  ? <span className="text-xs text-emerald-600">protected</span>
                  : <span className="text-xs text-red-600">not protected</span>}
              </div>
              <p className="text-xs text-slate-600">{management.reason}</p>
              <Field label="Offline threshold" value={`${management.thresholds.offlineAfterMinutes} minutes without a heartbeat`} />
              <div>
                <div className="text-xs text-slate-500 uppercase tracking-wide">Minimum agent version</div>
                <div className="text-sm mt-0.5">
                  {management.thresholds.minimumAgentVersion ?? (
                    <span className="text-amber-700 text-xs">
                      Not configured: version compliance is unmeasured, not compliant.
                    </span>
                  )}
                </div>
              </div>
            </div>
          </Card>
        </div>

        <div className="grid grid-cols-2 gap-6">
          <Card title="SecurityIQ agent">
            {agent ? (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Version" value={agent.agentVersion} />
                <Field label="Record status" value={agent.recordStatus} />
                <Field label="Device group" value={agent.deviceGroup ?? '(tenant default)'} />
                <Field label="Key backend" value={agent.keyBackend} />
                <Field label="Enrolled" value={agent.enrolledAt ? new Date(agent.enrolledAt).toLocaleString() : null} />
                <Field label="Last heartbeat" value={agent.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).toLocaleString() : null} />
                <Field label="Policy applied" value={agent.policyVersionApplied ? `v${agent.policyVersionApplied}` : null} />
                <Field label="Isolation"
                  value={agent.isolated ? `isolated${agent.isolationMethod ? ` (${agent.isolationMethod})` : ''}${agent.isolatedSince ? ` since ${new Date(agent.isolatedSince).toLocaleString()}` : ''}` : 'not isolated'} />
                <Field label="CPU" value={agent.cpuPercent === null ? null : `${Number(agent.cpuPercent).toFixed(2)}%`} />
                <Field label="Memory" value={agent.rssBytes === null ? null : `${Math.round(Number(agent.rssBytes) / 1048576)} MB`} />
              </div>
            ) : (
              <Empty message="No SecurityIQ agent enrolled." hint={data.agentNote} />
            )}
          </Card>

          <Card title="Module health" action={<span className="text-xs text-slate-500">as last reported</span>}>
            {modules.length ? (
              <table className="data">
                <thead><tr><th>Module</th><th>State</th><th>Detail</th></tr></thead>
                <tbody>
                  {modules.map((m: any) => (
                    <tr key={m.module}>
                      <td className="mono">{m.module}</td>
                      <td>
                        <span className={`pill ${m.state === 'healthy' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          : ['disabled', 'unsupported'].includes(m.state) ? 'bg-slate-100 text-slate-600 border border-slate-200'
                            : 'bg-amber-50 text-amber-800 border border-amber-200'}`}>{m.state}</span>
                      </td>
                      <td className="text-xs text-slate-500 break-all">{m.detail || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No module health reported." hint={agent ? 'Module health arrives with the heartbeat.' : undefined} />}
          </Card>
        </div>

        {data.otherDevicesForEmployee?.length > 0 && (
          <Card title={`Other devices used by ${employee?.displayName ?? 'this employee'}`}>
            <table className="data">
              <thead>
                <tr><th>Device</th><th>Class</th><th>Platform</th></tr>
              </thead>
              <tbody>
                {data.otherDevicesForEmployee.map((d: any) => (
                  <tr key={d.deviceId}>
                    <td>
                      <Link href={`/endpoint-management/${encodeURIComponent(d.deviceId)}`}
                        className="text-sky-700 hover:underline">{d.hostname}</Link>
                    </td>
                    <td className="text-slate-600">{d.deviceClass}</td>
                    <td className="text-slate-600">{d.platform}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        )}

        <div className="grid grid-cols-3 gap-6">
          <Card title="Security posture">
            <div className="space-y-3">
              <div>
                <div className="text-xs text-slate-500 uppercase tracking-wide">Identity confidence</div>
                <div className="mt-1 flex items-center gap-2">
                  <span className="text-2xl font-semibold">{posture.identityConfidence ?? '—'}</span>
                  <Band value={posture.confidenceBand} scale="identity" />
                </div>
              </div>
              <Field label="Identity state" value={posture.identityState} />
              <Field label="Posture rules evaluated" value={posture.rulesEvaluated} />
            </div>
          </Card>

          <Card title="Failing posture rules" action={<span className="text-xs text-slate-500">{posture.failures.length}</span>}>
            {posture.failures.length ? (
              <table className="data">
                <thead><tr><th>Rule</th><th>Severity</th><th>State</th></tr></thead>
                <tbody>
                  {posture.failures.slice(0, 10).map((r: any) => (
                    <tr key={r.ruleId}>
                      <td><div className="text-sm">{r.name}</div><div className="mono text-slate-400">{r.ruleId}</div></td>
                      <td><Band value={r.severity} scale="state" /></td>
                      <td className="text-xs text-slate-600">{r.state}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty
                message={posture.rulesEvaluated ? 'No failing posture rules.' : 'No posture report yet.'}
                hint={management.protected ? undefined : 'Without a reporting agent this is absence of visibility, not compliance.'}
              />
            )}
          </Card>

          <Card title="Detections and responses" action={
            <span className="text-xs text-slate-500">{data.agentDetections.length + data.detections.length}</span>
          }>
            {data.agentDetections.length || data.detections.length ? (
              <table className="data">
                <thead><tr><th>Event</th><th>Severity</th><th>When</th></tr></thead>
                <tbody>
                  {data.agentDetections.slice(0, 8).map((d: any) => (
                    <tr key={d.eventKey}>
                      <td>
                        <div className="text-sm">{d.ruleId ?? d.ruleDescription ?? d.eventType}</div>
                        <div className="text-xs text-slate-400">
                          {d.eventType === 'response_action' ? `response: ${d.responseStatus ?? '—'}` : 'agent detection'}
                          {d.filePath ? ` · ${d.filePath}` : ''}
                        </div>
                      </td>
                      <td><Band value={d.severity} scale="state" /></td>
                      <td className="text-xs text-slate-500">{new Date(d.occurredAt).toLocaleString()}</td>
                    </tr>
                  ))}
                  {data.detections.slice(0, 8).map((d: any) => (
                    <tr key={d.id}>
                      <td>
                        <Link href={`/endpoint-security/detections/${encodeURIComponent(d.detectionKey)}`}
                          className="text-sm text-sky-700 hover:underline">{d.name}</Link>
                        <div className="text-xs text-slate-400">detection engine</div>
                      </td>
                      <td><Band value={d.severity} scale="state" /></td>
                      <td className="text-xs text-slate-500">{new Date(d.detectedAt).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty message="No detections." hint={management.protected ? undefined : 'Nothing is watching this device.'} />
            )}
          </Card>
        </div>
      </div>
    </Shell>
  );
}
