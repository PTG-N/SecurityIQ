import { Global, Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { OutboxEvent } from '../entities/outbox-event.entity';
import { AuditService } from './audit/audit.service';
import { OutboxService } from './outbox/outbox.service';

@Global()
@Module({
  imports: [TypeOrmModule.forFeature([OutboxEvent])],
  providers: [AuditService, OutboxService],
  exports: [AuditService, OutboxService, TypeOrmModule],
})
export class CommonModule {}
