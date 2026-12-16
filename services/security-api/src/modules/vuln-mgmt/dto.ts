import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { ArrayMaxSize, ArrayMinSize, IsArray, IsIn, IsInt, IsISO8601, IsOptional, IsString, Length, Matches, Max, MaxLength, Min, ValidateIf } from 'class-validator';
import { DISPOSITIONS } from './findings.service';

export class DispositionDto {
  @ApiProperty({ enum: DISPOSITIONS }) @IsIn(DISPOSITIONS as unknown as string[])
  disposition!: string;

  @ApiProperty({ minLength: 5, maxLength: 2048 }) @IsString() @Length(5, 2048)
  reason!: string;

  @ApiPropertyOptional({ description: 'RFC 3339; required for accepted_risk, optional for false_positive' })
  @IsOptional() @IsISO8601()
  expires_at?: string;
}

export class ValidationSlaDto {
  @ApiProperty() @IsInt() @Min(1) @Max(8760) critical_hours!: number;
  @ApiProperty() @IsInt() @Min(1) @Max(8760) high_hours!: number;
  @ApiProperty() @IsInt() @Min(1) @Max(8760) medium_hours!: number;
  @ApiProperty() @IsInt() @Min(1) @Max(8760) low_hours!: number;
}

export class ScanTargetDto {
  @ApiProperty({ nullable: true, description: 'One IP address or DNS name; null clears it' })
  @ValidateIf((o) => o.scan_target !== null) @IsString() @MaxLength(253)
  scan_target!: string | null;
}

export class ContainerScanDto {
  @ApiProperty() @IsString() @Matches(/^[A-Za-z0-9._:-]{1,256}$/)
  device_id!: string;

  @ApiPropertyOptional() @IsOptional() @IsString() @MaxLength(500)
  reason?: string;
}

export class CancelDto {
  @ApiPropertyOptional() @IsOptional() @IsString() @MaxLength(500)
  reason?: string;

  @ApiPropertyOptional() @IsOptional() @IsString() @MaxLength(500)
  note?: string;
}

export class SyncDto {
  @ApiPropertyOptional({ type: [String], description: 'osv, nvd, msrc, kev, epss' })
  @IsOptional() @IsArray() @ArrayMaxSize(5) @IsIn(['osv', 'nvd', 'msrc', 'kev', 'epss'], { each: true })
  feeds?: string[];

  @ApiPropertyOptional({ description: 'An offline bundle name in VULN_FEED_BUNDLE_DIR' })
  @IsOptional() @IsString() @MaxLength(128)
  bundle?: string;
}

export class PerEndpointScanDto {
  @ApiProperty({ type: [String] }) @IsArray() @ArrayMinSize(1) @ArrayMaxSize(256) @IsString({ each: true })
  device_ids!: string[];

  @ApiProperty() @IsString() @Matches(/^DEV-[0-9A-F]{16}$/)
  scanner_id!: string;

  @ApiPropertyOptional({ enum: ['discovery', 'standard', 'tls-only', 'web'] }) @IsOptional() @IsIn(['discovery', 'standard', 'tls-only', 'web'])
  profile?: string;

  @ApiPropertyOptional() @IsOptional() @IsString() @MaxLength(500) reason?: string;
  @ApiPropertyOptional() @IsOptional() @IsInt() max_probes_per_second?: number;
  @ApiPropertyOptional() @IsOptional() @IsInt() max_probes_per_host_per_second?: number;
  @ApiPropertyOptional() @IsOptional() @IsInt() max_concurrency?: number;
  @ApiPropertyOptional() @IsOptional() @IsInt() top_ports?: number;
  @ApiPropertyOptional() @IsOptional() @IsInt() window_minutes?: number;
  @ApiPropertyOptional() @IsOptional() @IsISO8601() starts_at?: string;
}
