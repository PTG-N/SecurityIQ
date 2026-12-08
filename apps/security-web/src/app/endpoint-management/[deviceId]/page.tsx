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

  const { employee, device, management, agents, posture } = data;

  return (
    <Shell>
      <PageHeader title={device.hostname} subtitle={device.deviceId}>
        <Link href="/endpoint-management" className="text-sm text-sky-700 hover:underline">
          ← Endpoint Management
        </Link>
      </PageHeader>

      <div className="p-8 space-y-6">
        {agents.note && (
          <div className="card border-red-300 bg-red-50 px-5 py-3 text-sm text-red-800">
            <strong>Unprotected.</strong> {agents.note}
          </div>
        )}

        <div className="grid grid-cols-3 gap-6">
          {/* Employee */}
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

          {/* Device */}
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

          {/* Management */}
          <Card title="Management">
            <div className="space-y-3">
              <div>
                <div className="text-xs text-slate-500 uppercase tracking-wide">Agent lifecycle</div>
                <div className="mt-1 flex items-center gap-2">
                  <AgentPill state={management.agentLifecycleState} />
                  {management.protected
                    ? <span className="text-xs text-emerald-600">protected</span>
                    : <span className="text-xs text-red-600">not protected</span>}
                </div>
              </div>
              <Field label="Management state" value={management.managementState} />
              <Field label="Enrollment" value={management.enrollmentStatus} />
              <Field label="Offline threshold" value={`${management.offlineAfterMinutes} minutes`} />
              <div>
                <div className="text-xs text-slate-500 uppercase tracking-wide">Minimum agent version</div>
                <div className="text-sm mt-0.5">
                  {management.minimumAgentVersion ?? (
                    <span className="text-amber-700 text-xs">
                      Not configured — version compliance is unmeasured, not compliant.
                    </span>
                  )}
                </div>
              </div>
            </div>
          </Card>
        </div>

        {/* Agents */}
        <div className="grid grid-cols-2 gap-6">
          <Card title="Wazuh agent">
            {agents.wazuh ? (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Agent ID" value={agents.wazuh.agentId} />
                <Field label="Version" value={agents.wazuh.version} />
                <Field label="Wazuh status" value={agents.wazuh.status} />
                <Field label="Last keepalive"
                  value={agents.wazuh.lastKeepalive
                    ? new Date(agents.wazuh.lastKeepalive).toLocaleString() : null} />
                <Field label="Groups" value={agents.wazuh.groups?.join(', ')} />
                <Field label="Projection synced"
                  value={agents.wazuh.syncedAt
                    ? new Date(agents.wazuh.syncedAt).toLocaleString() : null} />
              </div>
            ) : <Empty message="No Wazuh agent enrolled on this device." />}
          </Card>

          <Card title="SecurityIQ agent">
            {agents.securityIq ? (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Version" value={agents.securityIq.agentVersion} />
                <Field label="Status" value={agents.securityIq.status} />
                <Field label="Key backend" value={agents.securityIq.keyBackend} />
                <Field label="Enrolled"
                  value={new Date(agents.securityIq.enrolledAt).toLocaleString()} />
                <Field label="Last heartbeat"
                  value={agents.securityIq.lastHeartbeatAt
                    ? new Date(agents.securityIq.lastHeartbeatAt).toLocaleString() : null} />
              </div>
            ) : (
              <Empty
                message="No SecurityIQ agent enrolled."
                hint="For the PTG estate Wazuh is the one agent per endpoint; the SecurityIQ agent covers hosts where a Wazuh agent cannot be installed."
              />
            )}
          </Card>
        </div>

        {/* Other devices for this employee — the one-to-many §3 asks for */}
        {data.otherDevicesForEmployee?.length > 0 && (
          <Card title={`Other devices used by ${employee?.displayName ?? 'this employee'}`}>
            <table className="data">
              <thead>
                <tr><th>Device</th><th>Class</th><th>Platform</th><th>Management</th><th>Agent</th></tr>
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
                    <td className="text-slate-600">{d.managementState}</td>
                    <td><AgentPill state={d.agentLifecycleState} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        )}

        {/* Posture and findings */}
        <div className="grid grid-cols-3 gap-6">
          <Card title="Security posture">
            <div className="space-y-3">
              <div>
                <div className="text-xs text-slate-500 uppercase tracking-wide">Identity confidence</div>
                <div className="mt-1 flex items-center gap-2">
                  <span className="text-2xl font-semibold">{posture.identityConfidence}</span>
                  <Band value={posture.confidenceBand} scale="identity" />
                </div>
              </div>
              <Field label="Identity state" value={posture.identityState} />
            </div>
          </Card>

          <Card title="Vulnerabilities" action={
            <span className="text-xs text-slate-500">{data.vulnerabilities.length}</span>
          }>
            {data.vulnerabilities.length ? (
              <table className="data">
                <thead><tr><th>CVE</th><th>Severity</th><th className="text-right">CVSS</th></tr></thead>
                <tbody>
                  {data.vulnerabilities.slice(0, 8).map((v: any) => (
                    <tr key={v.id}>
                      <td className="mono">{v.cve}</td>
                      <td><Band value={v.severity} scale="state" /></td>
                      <td className="text-right">{v.cvss}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty
                message="No vulnerabilities recorded."
                hint={management.protected ? undefined
                  : 'This device has no reporting agent — read this as absence of visibility, not absence of vulnerabilities.'}
              />
            )}
          </Card>

          <Card title="Detections" action={
            <span className="text-xs text-slate-500">{data.detections.length}</span>
          }>
            {data.detections.length ? (
              <table className="data">
                <thead><tr><th>Detection</th><th>Severity</th></tr></thead>
                <tbody>
                  {data.detections.slice(0, 8).map((d: any) => (
                    <tr key={d.id}>
                      <td>
                        <Link href={`/endpoint-security/detections/${encodeURIComponent(d.detectionKey)}`}
                          className="text-sky-700 hover:underline">{d.name}</Link>
                      </td>
                      <td><Band value={d.severity} scale="state" /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty
                message="No detections."
                hint={management.protected ? undefined
                  : 'Nothing is watching this device.'}
              />
            )}
          </Card>
        </div>
      </div>
    </Shell>
  );
}
