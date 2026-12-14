import { Injectable } from '@nestjs/common';
import { ConfigService } from '@/core/config/config.service';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '../entities/verification-attempt.entity';
import type { LoginChallengeEntity } from '../entities/login-challenge.entity';

export const LOGIN_CHALLENGE_TTL_SEC = 600;
export const LOGIN_CHALLENGE_RESEND_COOLDOWN_SEC = 60;
export const LOGIN_CHALLENGE_MAX_OTP_ATTEMPTS = 5;

export interface LoginConfirmationSettings {
  enabled: boolean;
  method: VerificationMethod;
}

@Injectable()
export class LoginChallengePolicy {
  readonly ttlSec = LOGIN_CHALLENGE_TTL_SEC;
  readonly resendCooldownSec = LOGIN_CHALLENGE_RESEND_COOLDOWN_SEC;
  readonly maxOtpAttempts = LOGIN_CHALLENGE_MAX_OTP_ATTEMPTS;

  constructor(private readonly config: ConfigService) {}

  currentSettings(): LoginConfirmationSettings {
    const method =
      this.config.get('LOGIN_EMAIL_CONFIRMATION_METHOD') ===
      VERIFICATION_METHODS.MAGIC_LINK
        ? VERIFICATION_METHODS.MAGIC_LINK
        : VERIFICATION_METHODS.OTP;
    return {
      enabled:
        String(this.config.get('LOGIN_EMAIL_CONFIRMATION_ENABLED')) === 'true',
      method,
    };
  }

  isExpired(challenge: LoginChallengeEntity, now: Date): boolean {
    return now.getTime() >= challenge.lastSentAt.getTime() + this.ttlSec * 1000;
  }

  secondsUntilResend(challenge: LoginChallengeEntity, now: Date): number {
    const remainingMs =
      challenge.lastSentAt.getTime() +
      this.resendCooldownSec * 1000 -
      now.getTime();
    return remainingMs > 0 ? Math.ceil(remainingMs / 1000) : 0;
  }

  isExhaustedAfterFailure(challenge: LoginChallengeEntity): boolean {
    return challenge.attempts >= this.maxOtpAttempts;
  }
}
