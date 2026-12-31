export const MAIL_ENV_KEYS = {
  from: 'MAIL_FROM',
  publicUrl: 'APP_PUBLIC_URL',
  smtpHost: 'SMTP_HOST',
  smtpPort: 'SMTP_PORT',
  loginConfirmPageUrl: 'LOGIN_CONFIRM_PAGE_URL',
} as const;

export const MAIL_DEFAULTS = {
  from: 'noreply@example.local',
  publicUrl: 'http://localhost:3000',
  smtpHost: 'localhost',
  smtpPort: 1025,
  smtpSecure: false,
  loginConfirmPageUrl: 'http://localhost:4200/login/confirm',
} as const;
