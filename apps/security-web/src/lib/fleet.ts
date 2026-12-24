'use client';

/**
 * Agent Fleet API wrappers: the requests of fleet-core.ts sent through the
 * app's own client (`api()`: bearer token, problem+json errors, 401 → login).
 * Typed from the agent-control admin controller's responses.
 *
 * The session token is read by `api()`/`getToken()` and only ever placed in
 * the Authorization header. Never log it, and never log an enrolment token.
 */
import { ApiError, api, getToken } from '@/lib/api';
import {
  type CreatedToken, type DeviceArtefact, type DeviceCommand, type DeviceDetail, type DeviceRevoked,
  type EnrolmentToken, type FleetDeviceList, type FleetOverview, type FleetRequest, type KeyRotationList,
  type KeyRotationView, type PolicyDocument, type PolicyPublished, type PolicySummary, type ReadinessReport,
  type ReleasePublished, type ReleaseRow, type ReversalIssued, type RotationPendingDevice, type SoftwareMeta,
  type SoftwarePackage, type SoftwarePublished, type TokenRequestBody, type TokenUse,
  fleetRequests as R, itemsOf, toFetchInit,
} from '@/lib/fleet-core';

const BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';

function send<T>(r: FleetRequest): Promise<T> {
  return api<T>(r.path, toFetchInit(r) as RequestInit);
}

export const fleet = {
  readiness: () => send<ReadinessReport>(R.readiness()),

  listTokens: async (includeInactive = true) => itemsOf<EnrolmentToken>(await send(R.listTokens(includeInactive))),
  createToken: (body: TokenRequestBody) => send<CreatedToken>(R.createToken(body)),
  tokenUses: async (id: string) => itemsOf<TokenUse>(await send(R.tokenUses(id))),
  revokeToken: (id: string) => send<{ revoked: true }>(R.revokeToken(id)),

  device: (deviceId: string) => send<DeviceDetail>(R.device(deviceId)),
  deviceCommands: async (deviceId: string, limit = 100) => itemsOf<DeviceCommand>(await send(R.deviceCommands(deviceId, limit))),
  deviceArtefacts: async (deviceId: string, limit = 100) => itemsOf<DeviceArtefact>(await send(R.deviceArtefacts(deviceId, limit))),
  revokeDevice: (deviceId: string, reason: string) => send<DeviceRevoked>(R.revokeDevice(deviceId, reason)),
  reverse: (deviceId: string, key: string, reason: string) => send<ReversalIssued>(R.reverse(deviceId, key, reason)),

  listPolicies: async (limit = 50) => itemsOf<PolicySummary>(await send(R.listPolicies(limit))),
  publishPolicy: (sections: Record<string, unknown>, group: string | null) => send<PolicyPublished>(R.publishPolicy(sections, group)),

  publishRelease: (kind: string, version: string, platform: string, arch: string, file: Blob) =>
    send<ReleasePublished>(R.publishRelease(kind, version, platform, arch, file)),
  uploadSoftware: (meta: SoftwareMeta, file: Blob) => send<SoftwarePublished>(R.uploadSoftware(meta, file)),

  listRotations: (limit = 20) => send<KeyRotationList>(R.listRotations(limit)),
  startRotation: (notBeforeInSeconds?: number) => send<KeyRotationView>(R.startRotation(notBeforeInSeconds)),

  responseActions: () => send<unknown>(R.responseActions()),

  // PENDING routes (docs/agent/proposals/console-missing-apis.md)
  fleetOverview: () => send<FleetOverview>(R.fleetOverview()),
  listDevices: (f: Parameters<typeof R.listDevices>[0]) => send<FleetDeviceList>(R.listDevices(f)),
  policy: (version: string) => send<PolicyDocument>(R.policy(version)),
  listReleases: async () => itemsOf<ReleaseRow>(await send(R.listReleases())),
  listSoftware: async () => itemsOf<SoftwarePackage>(await send(R.listSoftware())),
  rotationPendingDevices: async () => itemsOf<RotationPendingDevice>(await send(R.rotationPendingDevices())),
};

/**
 * Download an uploaded evidence bundle. `api()` parses JSON, so this one
 * fetches the bytes itself with the same bearer token and saves them via an
 * object URL. The server audits the download before sending a byte.
 */
export async function downloadArtefact(artefactRef: string, fileName: string): Promise<{ sha256: string | null }> {
  const r = R.downloadArtefact(artefactRef);
  const token = getToken();
  const res = await fetch(`${BASE}${r.path}`, {
    method: 'GET',
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    credentials: 'include',
    cache: 'no-store',
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    let problem: unknown = null;
    try { problem = text ? JSON.parse(text) : null; } catch { problem = { title: text.slice(0, 200) }; }
    throw new ApiError(res.status, problem);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
  return { sha256: res.headers.get('X-SecurityIQ-Artefact-Sha256') };
}
