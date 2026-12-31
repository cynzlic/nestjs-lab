import type { ValueOf } from '@/common/types';

export const USER_STATUSES = {
  ACTIVE: 'active',
  PENDING: 'pending',
  BLOCKED: 'blocked',
  DELETING: 'deleting',
  DELETED: 'deleted',
} as const;

export type UserStatus = ValueOf<typeof USER_STATUSES>;

export interface UserAccount {
  id: string;
  email: string;
  status: UserStatus;
}

export interface UserCredentials extends UserAccount {
  passwordHash: string;
}

export type NewUserStatus =
  | typeof USER_STATUSES.PENDING
  | typeof USER_STATUSES.ACTIVE;

export interface NewUser {
  email: string;
  passwordHash: string;
  status: NewUserStatus;
}

export interface UserActivation {
  account: UserAccount;
  activated: boolean;
}

export function isUserActive<T extends { status: UserStatus }>(
  user: T | null,
): user is T {
  return user !== null && user.status === USER_STATUSES.ACTIVE;
}
