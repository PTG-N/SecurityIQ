import { IsArray, IsInt, IsObject, IsOptional, IsString } from 'class-validator';

export class EnrolDto {
  @IsString() device_id: string;
  @IsString() public_key: string;
  @IsString() hostname: string;
  @IsString() platform: string;
  @IsString() agent_version: string;
  @IsString() enrolment_token: string;
  @IsOptional() @IsString() key_backend?: string;
}

export class ReportBatchDto {
  @IsString() device_id: string;
  @IsArray() reports: AgentReport[];
}

/** Wire format produced by the Go agent's supervisor. */
export interface AgentReport {
  device_id: string;
  tenant_id?: string;
  hostname: string;
  platform: string;
  agent_version: string;
  schema_version: string;
  key_backend: string;
  collected_at: string;
  snapshot: {
    tables: Record<string, { name: string; rows: any[]; supported: boolean; error?: string; duration_ms: number }>;
    clock_skew_ms?: number;
  };
  rule_results: AgentRuleResult[];
  summary: {
    total: number; pass: number; fail: number; error: number;
    not_applicable: number; failing_active: number;
  };
  rule_bundle_id: string;
  rule_bundle_version: string;
}

export interface AgentRuleResult {
  rule_id: string;
  rule_version: string;
  name: string;
  severity: string;
  domain: string;
  rule_status: string;
  state: 'pass' | 'fail' | 'error' | 'not_applicable';
  reason: string;
  evidence: unknown[];
  evaluated_at: string;
  duration_ms: number;
  actionable: boolean;
}
