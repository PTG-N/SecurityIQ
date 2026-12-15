import { Module } from '@nestjs/common';
import { VulnIntelController } from './vuln-intel.controller';
import { VulnIntelService } from './vuln-intel.service';

/** Agent-based CVE matching (decision 14, batch V1). */
@Module({
  controllers: [VulnIntelController],
  providers: [VulnIntelService],
  exports: [VulnIntelService],
})
export class VulnIntelModule {}
