import { SetMetadata } from '@nestjs/common';

export const REGISTRATION_RATE_LIMIT_KEY = 'auth:registration-rate-limit';

export const RegistrationRateLimit = () =>
  SetMetadata(REGISTRATION_RATE_LIMIT_KEY, true);
