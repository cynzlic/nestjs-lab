import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { VERIFICATION_METHODS } from '../entities/verification-attempt.entity';

export type VerificationMode = 'none' | 'code' | 'link';

@Injectable()
export class VerificationPolicy {
  readonly mode: VerificationMode;
  readonly ttlSec: number;
  readonly maxCodeAttempts: number;

  constructor(config: ConfigService) {
    this.mode = config.get<VerificationMode>(
      'REGISTRATION_VERIFICATION_MODE',
      VERIFICATION_METHODS.CODE,
    );
    this.ttlSec = Number(config.get<number>('VERIFICATION_TTL_SEC', 900));
    this.maxCodeAttempts = Number(
      config.get<number>('VERIFICATION_MAX_ATTEMPTS', 5),
    );
  }

  expiresAt(now = new Date()): Date {
    return new Date(now.getTime() + this.ttlSec * 1000);
  }
}
