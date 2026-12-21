import { type ArgumentsHost, HttpStatus } from '@nestjs/common';
import {
  type AuthDomainError,
  CsrfRejectedError,
  InvalidCredentialsError,
  InvalidSessionError,
  LoginChallengeAttemptsExhaustedError,
  LoginChallengeCooldownError,
  LoginChallengeDeliveryFailedError,
  LoginChallengeInvalidError,
  LoginChallengeLockedError,
  ServiceUnavailableError,
  EmailAlreadyTakenError,
  MailDeliveryFailedError,
  ResendCooldownError,
  ResendNotAvailableError,
  VerificationAttemptsExceededError,
  VerificationInvalidError,
} from '@auth/domain/errors/auth.errors';
import { AuthExceptionFilter } from './auth-exception.filter';

function setup() {
  const reply = {
    header: jest.fn().mockReturnThis(),
    code: jest.fn().mockReturnThis(),
    send: jest.fn().mockReturnThis(),
  };
  const host = {
    switchToHttp: () => ({ getResponse: () => reply }),
  } as unknown as ArgumentsHost;
  return { filter: new AuthExceptionFilter(), reply, host };
}

describe('AuthExceptionFilter', () => {
  it.each<[string, AuthDomainError, HttpStatus]>([
    ['duplicate email', new EmailAlreadyTakenError(), HttpStatus.CONFLICT],
    [
      'invalid, expired or used code/token',
      new VerificationInvalidError(),
      HttpStatus.BAD_REQUEST,
    ],
    [
      'resend without a pending registration',
      new ResendNotAvailableError(),
      HttpStatus.BAD_REQUEST,
    ],
    [
      'exhausted code attempts',
      new VerificationAttemptsExceededError(),
      HttpStatus.TOO_MANY_REQUESTS,
    ],
    [
      'resend cooldown',
      new ResendCooldownError(40),
      HttpStatus.TOO_MANY_REQUESTS,
    ],
    [
      'mail delivery failure',
      new MailDeliveryFailedError(),
      HttpStatus.SERVICE_UNAVAILABLE,
    ],
    ['invalid session', new InvalidSessionError(), HttpStatus.UNAUTHORIZED],
    ['CSRF rejection', new CsrfRejectedError(), HttpStatus.FORBIDDEN],
    [
      'unavailable database or signing',
      new ServiceUnavailableError('token_signing'),
      HttpStatus.SERVICE_UNAVAILABLE,
    ],
  ])('maps %s to %i with only code and message', (_case, error, status) => {
    const { filter, reply, host } = setup();

    filter.catch(error, host);

    expect(reply.code).toHaveBeenCalledWith(status);
    expect(reply.send).toHaveBeenCalledWith({
      code: error.code,
      message: error.message,
    });
  });

  it('sets Retry-After to the remaining cooldown seconds', () => {
    const { filter, reply, host } = setup();

    filter.catch(new ResendCooldownError(40), host);

    expect(reply.header).toHaveBeenCalledWith('Retry-After', '40');
  });

  it.each<[string, AuthDomainError, HttpStatus, string]>([
    [
      'bad credentials',
      new InvalidCredentialsError(),
      401,
      'invalid_credentials',
    ],
    [
      'invalid challenge',
      new LoginChallengeInvalidError('expired'),
      400,
      'invalid_challenge',
    ],
    [
      '5th wrong OTP',
      new LoginChallengeAttemptsExhaustedError(),
      400,
      'attempts_exhausted',
    ],
    [
      'exhausted attempt reuse',
      new LoginChallengeLockedError(),
      429,
      'attempts_exhausted',
    ],
    [
      'login resend cooldown',
      new LoginChallengeCooldownError(12),
      429,
      'resend_cooldown',
    ],
  ])('maps login %s to %i %s', (_case, error, status, code) => {
    const { filter, reply, host } = setup();

    filter.catch(error, host);

    expect(reply.code).toHaveBeenCalledWith(status);
    expect(reply.send).toHaveBeenCalledWith(expect.objectContaining({ code }));
  });

  it('does not reveal the internal challenge failure reason', () => {
    const { filter, reply, host } = setup();
    filter.catch(new LoginChallengeInvalidError('user_inactive'), host);
    expect(JSON.stringify(reply.send.mock.calls[0])).not.toContain('inactive');
  });

  it('returns 503 with retry details and Retry-After on SMTP failure', () => {
    const { filter, reply, host } = setup();

    filter.catch(
      new LoginChallengeDeliveryFailedError({
        method: 'otp',
        attemptId: 'attempt-1',
        retryAfterSeconds: 60,
      }),
      host,
    );

    expect(reply.code).toHaveBeenCalledWith(503);
    expect(reply.header).toHaveBeenCalledWith('Retry-After', '60');
    expect(reply.send).toHaveBeenCalledWith({
      code: 'mail_delivery_failed',
      message:
        'Failed to send the confirmation email. Retry via /auth/login/resend.',
      confirmationRequired: true,
      method: 'otp',
      attemptId: 'attempt-1',
      retryAfterSeconds: 60,
    });
  });

  it('includes retryAfterSeconds in the login cooldown body', () => {
    const { filter, reply, host } = setup();
    filter.catch(new LoginChallengeCooldownError(12), host);
    expect(reply.header).toHaveBeenCalledWith('Retry-After', '12');
    expect(reply.send).toHaveBeenCalledWith(
      expect.objectContaining({ retryAfterSeconds: 12 }),
    );
  });

  it('never exposes which dependency was unavailable', () => {
    const { filter, reply, host } = setup();

    filter.catch(new ServiceUnavailableError('database'), host);

    expect(JSON.stringify(reply.send.mock.calls[0])).not.toContain('database');
  });

  it('does not set Retry-After for other errors', () => {
    const { filter, reply, host } = setup();

    filter.catch(new VerificationAttemptsExceededError(), host);

    expect(reply.header).not.toHaveBeenCalledWith(
      'Retry-After',
      expect.anything(),
    );
    expect(reply.header).toHaveBeenCalledWith('Cache-Control', 'no-store');
  });
});
