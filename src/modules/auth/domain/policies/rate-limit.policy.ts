export const LOGIN_IP_RATE_LIMIT = { limit: 30, ttl: 60_000 } as const;
export const REFRESH_IP_RATE_LIMIT = { limit: 30, ttl: 60_000 } as const;
export const REGISTRATION_CONFIRM_RATE_LIMIT = {
  limit: 10,
  ttl: 60_000,
} as const;

export const LOGIN_FAILED_CHECKS_LIMIT = 5;
export const LOGIN_FAILED_CHECKS_WINDOW_SEC = 15 * 60;
