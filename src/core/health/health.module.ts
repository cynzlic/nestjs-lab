import { Module } from '@nestjs/common';
import { TerminusModule } from '@nestjs/terminus';
import { AuthorizationModule } from '@/modules/authorization/authorization.module';
import { UsersModule } from '@/modules/users/users.module';

import { HealthController } from './health.controller';
import { HealthService } from './health.service';

@Module({
  imports: [TerminusModule, AuthorizationModule, UsersModule],
  controllers: [HealthController],
  providers: [HealthService],
})
export class HealthModule {}
