import type { ReadScope } from '@/modules/users/domain/policies/user-read.policy';

export const USER_READ_LIMITER_PORT = Symbol('USER_READ_LIMITER_PORT');

export type ReadLimitDecision =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly retryAfterSeconds: number };

export interface UserReadLimiterPort {
  consume(actorUserId: string, scope: ReadScope, now?: Date): ReadLimitDecision;
}
