export interface Config {
  PORT: number;
  NODE_ENV: 'development' | 'production';

  COOKIE_SECRET: string;

  HEALTH_CHECK_ENABLED?: boolean;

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

  MAIL_FROM: string;
  APP_PUBLIC_URL: string;
  SMTP_HOST: string;
  SMTP_PORT: number;
}
