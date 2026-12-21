import {
  USER_STATUSES,
  type UserStatus,
} from '@auth/domain/entities/user.entity';

export interface UserProfileRecord {
  readonly id: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly photoKey: string | null;
  readonly status: UserStatus;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface UserPhotoRecord {
  readonly id: string;
  readonly status: UserStatus;
  readonly photoKey: string | null;
}

export interface PublicUserProfile {
  readonly id: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly photoUrl: string | null;
  readonly status: UserStatus;
  readonly createdAt: string;
  readonly updatedAt: string;
}

const PHOTO_HIDDEN_STATUSES: ReadonlySet<UserStatus> = new Set([
  USER_STATUSES.DELETING,
  USER_STATUSES.DELETED,
]);

export function visiblePhotoKey(
  record: Pick<UserPhotoRecord, 'status' | 'photoKey'>,
): string | null {
  if (record.photoKey === null || PHOTO_HIDDEN_STATUSES.has(record.status)) {
    return null;
  }
  return record.photoKey;
}

export function buildPhotoUrl(baseUrl: string, userId: string): string {
  const base = baseUrl.replace(/\/+$/, '');
  return `${base}/users/${encodeURIComponent(userId)}/photo`;
}

export function toPublicProfile(
  record: UserProfileRecord,
  publicBaseUrl: string,
): PublicUserProfile {
  return {
    id: record.id,
    email: record.email,
    displayName: record.displayName,
    photoUrl:
      visiblePhotoKey(record) === null
        ? null
        : buildPhotoUrl(publicBaseUrl, record.id),
    status: record.status,
    createdAt: record.createdAt.toISOString(),
    updatedAt: record.updatedAt.toISOString(),
  };
}
