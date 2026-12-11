import { Inject, Injectable, Logger } from '@nestjs/common';
import { DataSource } from 'typeorm';
import {
  HMAC_SECRET_PORT,
  type HmacSecretPort,
} from '@auth/application/ports/hmac-secret.port';
import {
  MAIL_SENDER_PORT,
  type MailSenderPort,
} from '@auth/application/ports/mail-sender.port';
import {
  VERIFICATION_METHODS,
  VerificationAttemptEntity,
  type VerificationMethod,
} from '@auth/domain/entities/verification-attempt.entity';
import { MailDeliveryFailedError } from '@auth/domain/errors/auth.errors';

export interface IssuedSecret {
  raw: string;
  hmac: string;
}

@Injectable()
export class VerificationDispatchService {
  private readonly logger = new Logger(VerificationDispatchService.name);

  constructor(
    private readonly dataSource: DataSource,
    @Inject(HMAC_SECRET_PORT)
    private readonly hmacSecret: HmacSecretPort,
    @Inject(MAIL_SENDER_PORT)
    private readonly mailSender: MailSenderPort,
  ) {}

  issueSecret(method: VerificationMethod): IssuedSecret {
    const raw =
      method === VERIFICATION_METHODS.OTP
        ? this.hmacSecret.generateSixDigitCode()
        : this.hmacSecret.generateLinkToken();
    return { raw, hmac: this.hmacSecret.computeHmacHex(raw) };
  }

  async dispatch(
    attempt: VerificationAttemptEntity,
    to: string,
    rawSecret: string,
  ): Promise<void> {
    try {
      if (attempt.method === VERIFICATION_METHODS.OTP) {
        await this.mailSender.sendVerificationCode({ to, code: rawSecret });
      } else {
        await this.mailSender.sendVerificationLink({ to, token: rawSecret });
      }
    } catch (error) {
      this.logger.warn(
        `verification.dispatch_failed attemptId=${attempt.id} method=${attempt.method}`,
      );
      await this.clearCooldown(attempt);
      throw error instanceof MailDeliveryFailedError
        ? error
        : new MailDeliveryFailedError();
    }

    this.logger.log(
      `verification.dispatched attemptId=${attempt.id} method=${attempt.method}`,
    );
  }

  private async clearCooldown(
    attempt: VerificationAttemptEntity,
  ): Promise<void> {
    try {
      await this.dataSource
        .getRepository(VerificationAttemptEntity)
        .update({ id: attempt.id }, { lastSentAt: null });
      attempt.lastSentAt = null;
    } catch {
      this.logger.error(
        `verification.cooldown_reset_failed attemptId=${attempt.id}`,
      );
    }
  }
}
