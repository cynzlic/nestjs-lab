import { Module } from '@nestjs/common';

import { ConfigModule } from '@/core/config/config.module';
import { DatabaseModule } from '@/core/database/database.module';
import { HealthModule } from '@/core/health/health.module';
import { ThrottlerModule } from '@/core/throttler/throttler.module';

import {
  AUTH_CONFIG,
  AuthKeysReadinessIndicator,
  AuthModule,
} from '@/modules/auth';
import { RbacModule } from '@/modules/rbac';
import { UsersModule } from '@/modules/users';

@Module({
  imports: [
    ConfigModule.forRoot({ extensions: [AUTH_CONFIG] }),
    DatabaseModule,
    HealthModule.forRoot({
      imports: [AuthModule],
      indicators: [AuthKeysReadinessIndicator],
    }),
    ThrottlerModule,
    UsersModule,
    RbacModule,
    AuthModule,
  ],
})
export class AppModule {}
