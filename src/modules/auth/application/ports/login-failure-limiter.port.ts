export const LOGIN_FAILURE_LIMITER_PORT = Symbol('LOGIN_FAILURE_LIMITER_PORT');

export interface LoginFailureLimiterPort {
  retryAfterSeconds(email: string, ip: string, now?: Date): number;
  recordFailure(email: string, ip: string, now?: Date): void;
}
