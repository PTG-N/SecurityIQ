import { IsBoolean, IsIn, IsInt, IsObject, IsOptional, IsString, Max, MaxLength, Min, MinLength, ValidateIf } from 'class-validator';


/** Request bodies (the global ValidationPipe drops undeclared fields; ti.service.ts validates again). */

export class FeedSettingsDto {
  @IsOptional() @IsBoolean() enabled?: boolean;
  @IsOptional() @ValidateIf((_o, v) => v !== null) @IsInt() @Min(0) @Max(100) confidence?: number | null;
  @IsOptional() @IsBoolean() licence_ack?: boolean;
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
}

export class ReasonDto {
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
}

export class FalsePositiveDto {
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
  @IsOptional() @IsBoolean() allow?: boolean;
}

export class BulkDto {
  @IsIn(['expire', 'revoke']) action!: string;
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
  @IsObject() filter!: Record<string, unknown>;
}

export class AllowDto {
  @IsOptional() @IsIn(['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'ipv6', 'cidr']) type?: string;
  @IsString() @MaxLength(253) value!: string;
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
  @IsOptional() @ValidateIf((_o, v) => v !== null) @IsInt() @Min(1) @Max(3650) expires_days?: number | null;
}

class LayerDto {
  @IsOptional() @IsIn(['off', 'audit', 'block']) mode?: string;
  @IsOptional() @IsInt() @Min(0) @Max(100) min_confidence?: number;
}

export class ProtectionDto {
  @IsOptional() @IsObject() hash?: LayerDto;
  @IsOptional() @IsObject() domain?: LayerDto;
  @IsOptional() @IsObject() ip?: LayerDto;
  @IsOptional() @IsInt() @Min(0) @Max(500000) max_hashes?: number;
  @IsOptional() @IsInt() @Min(0) @Max(200000) max_domains?: number;
  @IsOptional() @IsInt() @Min(0) @Max(100000) max_ips?: number;
  @IsOptional() @IsBoolean() auto_publish?: boolean;
  @IsString() @MinLength(10) @MaxLength(500) reason!: string;
}

export class PublishDto {
  @IsOptional() @IsString() @MaxLength(500) reason?: string;
  @IsOptional() @IsBoolean() force?: boolean;
}

