import {
  type MiddlewareConsumer,
  Module,
  type NestModule,
  RequestMethod,
} from '@nestjs/common';
import { APP_FILTER } from '@nestjs/core';
import { ConfigService } from '@/core/config/config.service';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { PHOTO_STORAGE_PORT } from './application/ports/photo-storage.port';
import { USER_PROFILE_READER_PORT } from './application/ports/user-profile-reader.port';
import { USER_READ_LIMITER_PORT } from './application/ports/user-read-limiter.port';
import { USERS_AUDIT_PORT } from './application/ports/users-audit.port';
import { PhotoStorageHealthService } from './application/services/photo-storage-health.service';
import { PhotoStreamService } from './application/services/photo-stream.service';
import { UserProfileService } from './application/services/user-profile.service';
import { UserReadAccessService } from './application/services/user-read-access.service';
import { StructuredUsersAuditLogger } from './infrastructure/audit/structured-users-audit.logger';
import { TypeormUserProfileReader } from './infrastructure/persistence/typeorm-user-profile.reader';
import { InMemoryUserReadLimiter } from './infrastructure/rate-limit/in-memory-user-read.limiter';
import { createPhotoStorage } from './infrastructure/storage/photo-storage.factory';
import { UsersExceptionFilter } from './presentation/http/filters/users-exception.filter';
import { UserIdFormatMiddleware } from './presentation/http/middleware/user-id-format.middleware';
import { UsersController } from './presentation/http/users.controller';

@Module({
  imports: [RbacModule],
  controllers: [UsersController],
  providers: [
    { provide: USER_PROFILE_READER_PORT, useClass: TypeormUserProfileReader },
    { provide: USER_READ_LIMITER_PORT, useClass: InMemoryUserReadLimiter },
    { provide: USERS_AUDIT_PORT, useClass: StructuredUsersAuditLogger },
    {
      provide: PHOTO_STORAGE_PORT,
      inject: [ConfigService],
      useFactory: createPhotoStorage,
    },
    UserReadAccessService,
    UserProfileService,
    PhotoStreamService,
    PhotoStorageHealthService,
    { provide: APP_FILTER, useClass: UsersExceptionFilter },
  ],
  exports: [PhotoStorageHealthService],
})
export class UsersModule implements NestModule {
  configure(consumer: MiddlewareConsumer): void {
    consumer
      .apply(UserIdFormatMiddleware)
      .forRoutes(
        { path: 'users/:userId', method: RequestMethod.ALL },
        { path: 'users/:userId/photo', method: RequestMethod.ALL },
      );
  }
}
