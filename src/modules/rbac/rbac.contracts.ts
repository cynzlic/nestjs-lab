import type { ValueOf } from '@/common/types';

export const ROLES = {
  USER: 'user',
} as const;

export type RoleName = ValueOf<typeof ROLES>;

export const DEFAULT_ROLE: RoleName = ROLES.USER;

export interface RbacPrincipal {
  userId: string;
}

export interface RbacPrincipalRequest {
  auth?: RbacPrincipal;
}
