import { Injectable } from '@nestjs/common';
import { ConfigService } from '@/core/config/config.service';
import { type VerificationAttemptEntity } from './verification-attempt.entity';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '@auth/shared/verification-method';

export const VERIFICATION_TTL_SEC = 600;
export const VERIFICATION_RESEND_COOLDOWN_SEC = 60;
export const VERIFICATION_MAX_CODE_ATTEMPTS = 5;

@Injectable()
export class VerificationPolicy {
  readonly confirmationRequired: boolean;
  readonly method: VerificationMethod;
  readonly ttlSec = VERIFICATION_TTL_SEC;
  readonly resendCooldownSec = VERIFICATION_RESEND_COOLDOWN_SEC;

  constructor(config: ConfigService) {
    this.confirmationRequired =
      String(config.get('REGISTRATION_CONFIRMATION_REQUIRED')) === 'true';
    this.method = config.get(
      'REGISTRATION_CONFIRMATION_METHOD',
    ) as VerificationMethod;
  }

  maxAttemptsFor(method: VerificationMethod): number {
    return method === VERIFICATION_METHODS.OTP
      ? VERIFICATION_MAX_CODE_ATTEMPTS
      : 1;
  }

  expiresAt(now: Date): Date {
    return new Date(now.getTime() + this.ttlSec * 1000);
  }

  isExpired(attempt: VerificationAttemptEntity, now: Date): boolean {
    return attempt.expiresAt.getTime() <= now.getTime();
  }

  isExhausted(attempt: VerificationAttemptEntity): boolean {
    return attempt.failedAttempts >= attempt.maxAttempts;
  }

  secondsUntilResend(attempt: VerificationAttemptEntity, now: Date): number {
    if (attempt.lastSentAt === null) {
      return 0;
    }
    const remainingMs =
      this.resendCooldownSec * 1000 -
      (now.getTime() - attempt.lastSentAt.getTime());
    return remainingMs > 0 ? Math.ceil(remainingMs / 1000) : 0;
  }
}
