import { Module } from '@nestjs/common';
import { NotificationsService } from './notifications.service';

/**
 * OutboxService and ScheduleModule are both global (CommonModule, AppModule),
 * so nothing beyond the provider itself needs importing here.
 */
@Module({
  providers: [NotificationsService],
})
export class NotificationsModule {}
