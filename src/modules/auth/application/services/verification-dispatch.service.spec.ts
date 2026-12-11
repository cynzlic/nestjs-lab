import type { DataSource } from 'typeorm';
import type { HmacSecretPort } from '@auth/application/ports/hmac-secret.port';
import type { MailSenderPort } from '@auth/application/ports/mail-sender.port';
import {
  VERIFICATION_METHODS,
  VerificationAttemptEntity,
} from '@auth/domain/entities/verification-attempt.entity';
import { MailDeliveryFailedError } from '@auth/domain/errors/auth.errors';
import { VerificationDispatchService } from './verification-dispatch.service';

function setup() {
  const repository = { update: jest.fn(() => Promise.resolve()) };
  const dataSource = {
    getRepository: jest.fn(() => repository),
  } as unknown as DataSource;
  const hmacSecret: HmacSecretPort = {
    generateSixDigitCode: jest.fn(() => '123456'),
    generateLinkToken: jest.fn(() => 'T'.repeat(43)),
    computeHmacHex: jest.fn((s: string) => `hmac:${s}`),
    constantTimeEqualHex: jest.fn(),
  };
  const sendCode = jest.fn(() => Promise.resolve());
  const sendLink = jest.fn(() => Promise.resolve());
  const mailSender: MailSenderPort = {
    sendVerificationCode: sendCode,
    sendVerificationLink: sendLink,
  };
  const service = new VerificationDispatchService(
    dataSource,
    hmacSecret,
    mailSender,
  );
  const attempt = new VerificationAttemptEntity();
  attempt.id = 'attempt-1';
  attempt.method = VERIFICATION_METHODS.OTP;
  attempt.lastSentAt = new Date();
  return { service, repository, sendCode, sendLink, attempt };
}

describe('VerificationDispatchService', () => {
  it('issues a 6-digit OTP or a 32-byte link token together with its HMAC', () => {
    const { service } = setup();

    expect(service.issueSecret(VERIFICATION_METHODS.OTP)).toEqual({
      raw: '123456',
      hmac: 'hmac:123456',
    });
    expect(service.issueSecret(VERIFICATION_METHODS.MAGIC_LINK)).toEqual({
      raw: 'T'.repeat(43),
      hmac: `hmac:${'T'.repeat(43)}`,
    });
  });

  it('sends the code mail for OTP and the link mail for magic link', async () => {
    const { service, sendCode, sendLink, attempt } = setup();

    await service.dispatch(attempt, 'user@example.com', '123456');
    expect(sendCode).toHaveBeenCalledWith({
      to: 'user@example.com',
      code: '123456',
    });

    attempt.method = VERIFICATION_METHODS.MAGIC_LINK;
    await service.dispatch(attempt, 'user@example.com', 'tok');
    expect(sendLink).toHaveBeenCalledWith({
      to: 'user@example.com',
      token: 'tok',
    });
  });

  it('on delivery failure keeps the attempt, clears the cooldown and throws 503', async () => {
    const { service, sendCode, repository, attempt } = setup();
    sendCode.mockRejectedValueOnce(new Error('smtp down'));

    await expect(
      service.dispatch(attempt, 'user@example.com', '123456'),
    ).rejects.toBeInstanceOf(MailDeliveryFailedError);
    expect(repository.update).toHaveBeenCalledWith(
      { id: 'attempt-1' },
      { lastSentAt: null },
    );
    expect(attempt.lastSentAt).toBeNull();
  });
});
