import { Inject, Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
import { isDatabaseUnavailableError } from '@/core/database/database-availability';
import {
  AUTH_AUDIT_EVENTS,
  AUTH_AUDIT_PORT,
  type AuthAuditPort,
} from '@auth/application/ports/auth-audit.port';
import { UserEntity } from '@auth/domain/entities/user.entity';
import {
  ServiceUnavailableError,
  UNAVAILABLE_DEPENDENCIES,
} from '@auth/domain/errors/auth.errors';

export type UserStatusView = Pick<UserEntity, 'id' | 'status'>;

@Injectable()
export class UserLookupService {
  constructor(
    private readonly dataSource: DataSource,
    @Inject(AUTH_AUDIT_PORT)
    private readonly audit: AuthAuditPort,
  ) {}

  findById(id: string): Promise<UserEntity | null> {
    return this.guard(() =>
      this.dataSource.getRepository(UserEntity).findOne({ where: { id } }),
    );
  }

  findStatusById(id: string): Promise<UserStatusView | null> {
    return this.guard(() =>
      this.dataSource.getRepository(UserEntity).findOne({
        where: { id },
        select: { id: true, status: true },
      }),
    );
  }

  findByEmail(email: string): Promise<UserEntity | null> {
    return this.guard(() =>
      this.dataSource.getRepository(UserEntity).findOne({ where: { email } }),
    );
  }

  private async guard<T>(read: () => Promise<T>): Promise<T> {
    try {
      return await read();
    } catch (error) {
      if (!isDatabaseUnavailableError(error)) {
        throw error;
      }
      this.audit.record(AUTH_AUDIT_EVENTS.DEPENDENCY_UNAVAILABLE, {
        dependency: UNAVAILABLE_DEPENDENCIES.DATABASE,
      });
      throw new ServiceUnavailableError(UNAVAILABLE_DEPENDENCIES.DATABASE);
    }
  }
}
