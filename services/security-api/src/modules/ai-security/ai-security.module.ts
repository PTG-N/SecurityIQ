import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { AiAgent, AiAgentAction, Endpoint, PolicyDecision } from '../../entities';
import { DataSecurityModule } from '../data-security/data-security.module';
import { AiSecurityController } from './ai-security.controller';
import { AiSecurityService } from './ai-security.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([AiAgent, AiAgentAction, Endpoint, PolicyDecision]),
    DataSecurityModule,
  ],
  controllers: [AiSecurityController],
  providers: [AiSecurityService],
  exports: [AiSecurityService],
})
export class AiSecurityModule {}
