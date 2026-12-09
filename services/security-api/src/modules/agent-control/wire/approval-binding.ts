/**
 * SR-02: an approval authorises exactly the parameters that were approved.
 * Both sides are reduced to the agent's own parameter strings (the values
 * the command signature covers) for the parameters the agent declares for
 * the type, then compared exactly. Lists (`patchIds`) are compared entry by
 * entry after trimming, in order: a different set or order is a different
 * command. Dependency-free (self-check and specs share it).
 */
import { AGENT_COMMAND_CATALOGUE, toAgentParams } from './catalogue';
import type { AgentCommandType } from './catalogue';

export function canonicalApprovalParams(type: string, params: Record<string, unknown> | null | undefined): string | null {
  const spec = (AGENT_COMMAND_CATALOGUE as Record<string, { params: Array<{ name: string; kind: string }> }>)[type];
  if (!spec) return null;
  const strings = toAgentParams(params);
  const declared = new Set(spec.params.map((p) => p.name));
  if (Object.keys(strings).some((k) => !declared.has(k))) return null; // undeclared parameter: never matches
  const out: Array<[string, string]> = [];
  for (const p of spec.params) {
    const v = strings[p.name];
    if (v === undefined) continue;
    out.push([p.name, p.kind === 'catalog_id_list' ? v.split(',').map((x) => x.trim()).join(',') : v.trim()]);
  }
  return JSON.stringify(out);
}

/** True only when the command's parameters are exactly the approved action's. */
export function approvalParamsMatch(type: AgentCommandType | string, approved: unknown, command: Record<string, unknown>): boolean {
  if (approved !== null && approved !== undefined && (typeof approved !== 'object' || Array.isArray(approved))) return false;
  const a = canonicalApprovalParams(type, approved as Record<string, unknown> | null);
  const c = canonicalApprovalParams(type, command);
  return a !== null && c !== null && a === c;
}
