import { ArrayMaxSize, IsArray, IsBoolean, IsIn, IsInt, IsNumber, IsObject, IsOptional, IsString, Max, MaxLength, Min, MinLength, ValidateIf } from 'class-validator';
import { INDICATOR_TYPES } from './threat-intel/indicators';
import { SEVERITIES, TLPS } from './util';

/**
 * Request bodies. The global ValidationPipe (whitelist) drops undeclared
 * fields; the services validate again (types, ranges, existence) so a
 * route is safe even when called without the pipe, as in the specs.
 */

export class AssignAlertDto {
  @ValidateIf((_o, v) => v !== null) @IsString() @MaxLength(320) assignee!: string | null;
  @IsOptional() @IsString() @MaxLength(1000) note?: string;
}

export class BulkAssignDto {
  @IsArray() @ArrayMaxSize(500) @IsString({ each: true }) ids!: string[];
  @ValidateIf((_o, v) => v !== null) @IsString() @MaxLength(320) assignee!: string | null;
}

export class GenerationDto {
  @IsOptional() @IsIn(['all', 'rule']) scope?: 'all' | 'rule';
  @IsOptional() @IsString() @MaxLength(200) rule_id?: string;
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
}

export class AcknowledgeGroupDto {
  @IsString() @MaxLength(200) rule_id!: string;
  @IsOptional() @IsString() @MaxLength(128) device_id?: string;
  @IsOptional() @IsString() @MaxLength(1000) note?: string;
}

export class VulnPolicyDto {
  @IsBoolean() enabled!: boolean;
  @IsOptional() @IsIn(['critical', 'high', 'medium', 'low']) min_severity?: string;
  @IsOptional() @IsBoolean() kev_always?: boolean;
  @IsOptional() @ValidateIf((_o, v) => v !== null) @IsNumber() @Min(0) @Max(10) min_cvss?: number | null;
}

export class CreateIncidentDto {
  @IsString() @MinLength(3) @MaxLength(200) title!: string;
  @IsOptional() @IsString() @MaxLength(4000) description?: string;
  @IsOptional() @IsIn(SEVERITIES as unknown as string[]) severity?: string;
  @IsArray() @ArrayMaxSize(500) @IsString({ each: true }) alert_ids!: string[];
  @IsOptional() @IsArray() @ArrayMaxSize(20) @IsString({ each: true }) tags?: string[];
}

export class IncidentAlertsDto {
  @IsArray() @ArrayMaxSize(500) @IsString({ each: true }) alert_ids!: string[];
  @IsOptional() @IsString() @MaxLength(500) reason?: string;
}

export class IncidentAssignDto {
  @ValidateIf((_o, v) => v !== null) @IsString() @MaxLength(320) assignee!: string | null;
}

export class IncidentNoteDto {
  @IsString() @MinLength(1) @MaxLength(8000) body!: string;
}

export class IncidentStatusDto {
  @IsIn(['new', 'investigating', 'contained', 'resolved', 'closed']) status!: string;
  @IsOptional() @IsString() @MaxLength(2000) resolution?: string;
}

export class IncidentTagsDto {
  @IsArray() @ArrayMaxSize(20) @IsString({ each: true }) tags!: string[];
}

export class SyncDto {
  @IsOptional() @IsArray() @ArrayMaxSize(50) @IsString({ each: true }) feeds?: string[];
  @IsOptional() @IsString() @MaxLength(128) bundle?: string;
  /** { manifest: base64, signature: base64, files: [{ path, data: base64 }] } */
  @IsOptional() @IsObject() upload?: Record<string, unknown>;
}

export class BundleKeyDto {
  @IsString() @MaxLength(64) public_key!: string;
  @IsString() @MinLength(3) @MaxLength(100) label!: string;
}

export class TlpClearanceDto {
  @IsIn(TLPS as unknown as string[]) max_tlp!: string;
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
}

export class IndicatorDto {
  @IsOptional() @IsIn(INDICATOR_TYPES as unknown as string[]) type?: string;
  @IsString() @MaxLength(2048) value!: string;
  @IsOptional() @IsInt() @Min(0) @Max(100) confidence?: number;
  @IsOptional() @IsIn(SEVERITIES as unknown as string[]) severity?: string;
  @IsOptional() @IsIn(TLPS as unknown as string[]) tlp?: string;
  @IsOptional() @IsString() @MaxLength(2000) description?: string;
  @IsOptional() @IsArray() @ArrayMaxSize(20) @IsString({ each: true }) tags?: string[];
  @IsOptional() @IsInt() @Min(1) @Max(365) valid_days?: number;
  @IsOptional() @IsString() campaign_id?: string;
  @IsOptional() @IsString() actor_id?: string;
}

export class RevokeDto {
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
}

export class CampaignDto {
  @IsString() @MinLength(2) @MaxLength(200) name!: string;
  @IsOptional() @IsArray() @ArrayMaxSize(20) @IsString({ each: true }) aliases?: string[];
  @IsOptional() @IsString() @MaxLength(4000) description?: string;
  @IsOptional() @IsString() @MaxLength(500) objective?: string;
  @IsOptional() @IsString() actor_id?: string;
  @IsOptional() @IsIn(TLPS as unknown as string[]) tlp?: string;
  @IsOptional() @IsString() first_seen?: string;
  @IsOptional() @IsString() last_seen?: string;
}

export class ThreatActorDto {
  @IsString() @MinLength(2) @MaxLength(200) name!: string;
  @IsOptional() @IsArray() @ArrayMaxSize(20) @IsString({ each: true }) aliases?: string[];
  @IsOptional() @IsString() @MaxLength(4000) description?: string;
  @IsOptional() @IsString() @MaxLength(100) motivation?: string;
  @IsOptional() @IsString() @MaxLength(100) sophistication?: string;
  @IsOptional() @IsIn(TLPS as unknown as string[]) tlp?: string;
  @IsOptional() @IsString() first_seen?: string;
  @IsOptional() @IsString() last_seen?: string;
}

export class RetroHuntDto {
  @IsOptional() @IsArray() @ArrayMaxSize(1000) @IsString({ each: true }) hashes?: string[];
  @IsOptional() @IsBoolean() all_active_indicators?: boolean;
  @IsOptional() @IsInt() @Min(1) @Max(90) lookback_days?: number;
}
