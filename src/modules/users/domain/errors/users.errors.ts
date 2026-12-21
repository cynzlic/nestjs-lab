import type { ValueOf } from '@/common/types';

export const USERS_DEPENDENCIES = {
  USERS_DB: 'users_db',
  PHOTO_STORAGE: 'photo_storage',
  PHOTO_MISMATCH: 'photo_mismatch',
  PHOTO_KEY_INVALID: 'photo_key_invalid',
  PHOTO_STREAM: 'photo_stream',
} as const;

export type UsersDependency = ValueOf<typeof USERS_DEPENDENCIES>;

export class UsersError extends Error {
  constructor(
    public readonly code: string,
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = new.target.name;
  }
}

export class InvalidUserIdError extends UsersError {
  constructor() {
    super('invalid_user_id', 400, 'The user identifier is malformed.');
  }
}

export class UserNotFoundError extends UsersError {
  constructor() {
    super('not_found', 404, 'The requested resource was not found.');
  }
}

export class UsersRateLimitedError extends UsersError {
  constructor(public readonly retryAfterSeconds: number) {
    super('rate_limited', 429, 'Too many requests. Please retry later.');
  }
}

export class UsersUnavailableError extends UsersError {
  constructor(public readonly dependency: UsersDependency) {
    super(
      'service_unavailable',
      503,
      'The service is temporarily unavailable. Please retry later.',
    );
  }
}
