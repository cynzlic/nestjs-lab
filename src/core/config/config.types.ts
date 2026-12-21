export interface Config {
  PORT: number;
  NODE_ENV: 'development' | 'production';

  COOKIE_SECRET: string;

  HEALTH_CHECK_ENABLED?: boolean;
  OPENAPI_ENABLED?: boolean;

  THROTTLE_GLOBAL_TTL?: number;
  THROTTLE_GLOBAL_LIMIT?: number;

  POSTGRES_HOST: string;
  POSTGRES_PORT: number;
  POSTGRES_USER: string;
  POSTGRES_PASSWORD: string;
  POSTGRES_DB: string;
  POSTGRES_SYNCHRONIZE?: boolean;
  POSTGRES_LOGGING?: boolean;
  POSTGRES_MIGRATIONS_RUN?: boolean;

  REGISTRATION_CONFIRMATION_REQUIRED: boolean;
  REGISTRATION_CONFIRMATION_METHOD: 'otp' | 'magic_link';
  VERIFICATION_HMAC_SECRET: string;
  REGISTRATION_RATE_LIMIT: number;
  REGISTRATION_RATE_TTL_MS: number;

  JWT_ACCESS_SECRET: string;
  JWT_REFRESH_SECRET: string;
  LOGIN_CHALLENGE_HMAC_KEY: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
  AUTH_COOKIE_SAME_SITE: 'strict' | 'none';
  AUTH_TRUSTED_ORIGINS: string;

  LOGIN_EMAIL_CONFIRMATION_ENABLED: boolean;
  LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp' | 'magic_link';
  LOGIN_CONFIRM_PAGE_URL: string;

  MAIL_FROM: string;
  APP_PUBLIC_URL: string;
  SMTP_HOST: string;
  SMTP_PORT: number;

  RBAC_BOOTSTRAP_ADMIN_USER_ID?: string;
}
