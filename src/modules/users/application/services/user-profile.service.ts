import { Inject, Injectable } from '@nestjs/common';
import type { Readable } from 'stream';
import { ConfigService } from '@/core/config/config.service';
import {
  PHOTO_STORAGE_PORT,
  type PhotoReadResult,
  type PhotoStoragePort,
} from '@/modules/users/application/ports/photo-storage.port';
import {
  USER_PROFILE_READER_PORT,
  type UserProfileReaderPort,
} from '@/modules/users/application/ports/user-profile-reader.port';
import {
  USERS_AUDIT_EVENTS,
  USERS_AUDIT_OUTCOMES,
  USERS_AUDIT_PORT,
  type UsersAuditPort,
} from '@/modules/users/application/ports/users-audit.port';
import {
  USERS_DEPENDENCIES,
  UserNotFoundError,
  UsersUnavailableError,
  type UsersDependency,
} from '@/modules/users/domain/errors/users.errors';
import { isSafePhotoKey } from '@/modules/users/domain/policies/photo-key.policy';
import { READ_SCOPES } from '@/modules/users/domain/policies/user-read.policy';
import {
  toPublicProfile,
  visiblePhotoKey,
  type PublicUserProfile,
} from '@/modules/users/domain/policies/user-profile.policy';
import {
  UserReadAccessService,
  elapsedSince,
  type AuthorizedRead,
  type UserReadContext,
} from './user-read-access.service';
import { PhotoStreamService } from './photo-stream.service';

export interface UserPhotoStream {
  readonly body: Readable | Buffer;
}

function positiveInteger(value: unknown): number {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error('PHOTO_MAX_BYTES must be a positive integer');
  }
  return parsed;
}

@Injectable()
export class UserProfileService {
  constructor(
    private readonly access: UserReadAccessService,
    @Inject(USER_PROFILE_READER_PORT)
    private readonly reader: UserProfileReaderPort,
    @Inject(PHOTO_STORAGE_PORT)
    private readonly storage: PhotoStoragePort,
    @Inject(USERS_AUDIT_PORT)
    private readonly audit: UsersAuditPort,
    private readonly config: ConfigService,
    private readonly streams: PhotoStreamService,
  ) {
    this.maxPhotoBytes = positiveInteger(config.get('PHOTO_MAX_BYTES'));
  }

  private readonly maxPhotoBytes: number;

  async getProfile(
    context: UserReadContext,
    userId: string,
  ): Promise<PublicUserProfile> {
    const read = await this.access.authorize(context, userId);
    const record = await this.load(context, read, () =>
      this.reader.findProfile(read.targetUserId),
    );
    if (record === null) {
      return this.notFound(context, read);
    }
    this.recordAllowed(context, read);
    return toPublicProfile(record, this.config.get('PUBLIC_API_BASE_URL'));
  }

  async getPhoto(
    context: UserReadContext,
    userId: string,
  ): Promise<UserPhotoStream> {
    const read = await this.access.authorize(context, userId);
    const record = await this.load(context, read, () =>
      this.reader.findPhotoRef(read.targetUserId),
    );
    const key = record === null ? null : visiblePhotoKey(record);
    if (key === null) {
      return this.notFound(context, read);
    }
    if (!isSafePhotoKey(key)) {
      return this.unavailable(
        context,
        read,
        USERS_DEPENDENCIES.PHOTO_KEY_INVALID,
      );
    }
    const result = await this.readPhoto(key);
    if (result.status === 'found') {
      const body = await this.streams.prime(
        result.body,
        this.maxPhotoBytes,
        () =>
          this.recordUnavailable(
            context,
            read,
            USERS_DEPENDENCIES.PHOTO_STREAM,
          ),
      );
      if (body === null) {
        return this.unavailable(
          context,
          read,
          USERS_DEPENDENCIES.PHOTO_STORAGE,
        );
      }
      this.recordAllowed(context, read);
      return { body };
    }
    if (result.status === 'not_found') {
      this.audit.record(USERS_AUDIT_EVENTS.PHOTO_MISMATCH, {
        ...read.audit,
        dependency: USERS_DEPENDENCIES.PHOTO_MISMATCH,
        outcome: USERS_AUDIT_OUTCOMES.UNAVAILABLE,
        durationMs: elapsedSince(context.startedAt),
      });
      throw new UsersUnavailableError(USERS_DEPENDENCIES.PHOTO_MISMATCH);
    }
    return this.unavailable(context, read, USERS_DEPENDENCIES.PHOTO_STORAGE);
  }

  private async readPhoto(key: string): Promise<PhotoReadResult> {
    try {
      return await this.storage.read(key);
    } catch {
      return { status: 'unavailable' };
    }
  }

  private async load<T>(
    context: UserReadContext,
    read: AuthorizedRead,
    query: () => Promise<T>,
  ): Promise<T> {
    try {
      return await query();
    } catch {
      return this.unavailable(context, read, USERS_DEPENDENCIES.USERS_DB);
    }
  }

  private recordAllowed(context: UserReadContext, read: AuthorizedRead): void {
    if (read.scope !== READ_SCOPES.FOREIGN) {
      return;
    }
    this.audit.record(USERS_AUDIT_EVENTS.READ_ALLOWED, {
      ...read.audit,
      outcome: USERS_AUDIT_OUTCOMES.ALLOWED,
      durationMs: elapsedSince(context.startedAt),
    });
  }

  private notFound(context: UserReadContext, read: AuthorizedRead): never {
    this.audit.record(USERS_AUDIT_EVENTS.NOT_FOUND, {
      ...read.audit,
      outcome: USERS_AUDIT_OUTCOMES.NOT_FOUND,
      durationMs: elapsedSince(context.startedAt),
    });
    throw new UserNotFoundError();
  }

  private unavailable(
    context: UserReadContext,
    read: AuthorizedRead,
    dependency: UsersDependency,
  ): never {
    this.recordUnavailable(context, read, dependency);
    throw new UsersUnavailableError(dependency);
  }

  private recordUnavailable(
    context: UserReadContext,
    read: AuthorizedRead,
    dependency: UsersDependency,
  ): void {
    this.audit.record(USERS_AUDIT_EVENTS.UNAVAILABLE, {
      ...read.audit,
      dependency,
      outcome: USERS_AUDIT_OUTCOMES.UNAVAILABLE,
      durationMs: elapsedSince(context.startedAt),
    });
  }
}
