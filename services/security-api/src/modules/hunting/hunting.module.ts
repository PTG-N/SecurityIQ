import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { Alert, Endpoint, SecurityEvent, Vulnerability } from '../../entities';
import { HuntingController } from './hunting.controller';
import { HuntingService } from './hunting.service';

@Module({
  imports: [TypeOrmModule.forFeature([Alert, Endpoint, SecurityEvent, Vulnerability])],
  controllers: [HuntingController],
  providers: [HuntingService],
  exports: [HuntingService],
})
export class HuntingModule {}
