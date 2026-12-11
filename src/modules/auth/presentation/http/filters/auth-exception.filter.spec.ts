import { type ArgumentsHost, HttpStatus } from '@nestjs/common';
import {
  type AuthDomainError,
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

  it('does not set Retry-After for other errors', () => {
    const { filter, reply, host } = setup();

    filter.catch(new VerificationAttemptsExceededError(), host);

    expect(reply.header).not.toHaveBeenCalled();
  });
});
