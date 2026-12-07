export const MAIL_ENV_KEYS = {
  from: 'MAIL_FROM',
  publicUrl: 'APP_PUBLIC_URL',
  smtpHost: 'SMTP_HOST',
  smtpPort: 'SMTP_PORT',
} as const;

export const MAIL_DEFAULTS = {
  from: 'noreply@example.local',
  publicUrl: 'http://localhost:3000',
  smtpHost: 'localhost',
  smtpPort: 1025,
  smtpSecure: false,
} as const;
