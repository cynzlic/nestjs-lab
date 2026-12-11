import { HttpStatus, RequestMethod } from '@nestjs/common';
import {
  HTTP_CODE_METADATA,
  METHOD_METADATA,
  PATH_METADATA,
} from '@nestjs/common/constants';
import type { FastifyReply } from 'fastify';
import { RegisterUserCommand } from '@auth/application/commands/register-user.command';
import { ResendVerificationCommand } from '@auth/application/commands/resend-verification.command';
import { VerifyRegistrationCodeCommand } from '@auth/application/commands/verify-registration-code.command';
import { VerifyRegistrationLinkCommand } from '@auth/application/commands/verify-registration-link.command';
import type { RegistrationService } from '@auth/application/services/registration.service';
import type { VerificationService } from '@auth/application/services/verification.service';
import { RegistrationController } from './registration.controller';

const ACTIVE = { id: 'user-1', email: 'user@example.com', status: 'active' };
const PENDING = {
  confirmationRequired: true,
  method: 'otp',
  attemptId: 'attempt-1',
  expiresInSeconds: 600,
  resendAfterSeconds: 60,
};

describe('RegistrationController routes', () => {
  const handlers = Object.getOwnPropertyNames(
    RegistrationController.prototype,
  ).filter((name) => name !== 'constructor');

  const routes = handlers.map((name) => {
    const handler = (
      RegistrationController.prototype as unknown as Record<string, object>
    )[name];
    return {
      name,
      path: Reflect.getMetadata(PATH_METADATA, handler) as string,
      method: Reflect.getMetadata(METHOD_METADATA, handler) as RequestMethod,
    };
  });

  it('exposes register, confirm and resend under /auth/register', () => {
    expect(Reflect.getMetadata(PATH_METADATA, RegistrationController)).toBe(
      'auth/register',
    );
    expect(routes.map((r) => r.path).sort()).toEqual(
      ['/', 'confirm', 'resend'].sort(),
    );
  });

  it('accepts only POST, so opening a magic link (GET) can never activate an account', () => {
    expect(routes.every((r) => r.method === RequestMethod.POST)).toBe(true);
  });
});

describe('RegistrationController handlers', () => {
  function setup() {
    const execute = jest.fn();
    const verifyCode = jest.fn(() => Promise.resolve(ACTIVE));
    const verifyLink = jest.fn(() => Promise.resolve(ACTIVE));
    const resend = jest.fn(() => Promise.resolve(PENDING));
    const status = jest.fn();
    const controller = new RegistrationController(
      { execute } as unknown as RegistrationService,
      { verifyCode, verifyLink, resend } as unknown as VerificationService,
    );
    const reply = { status } as unknown as FastifyReply;
    return {
      controller,
      execute,
      verifyCode,
      verifyLink,
      resend,
      status,
      reply,
    };
  }

  const body = { email: 'user@example.com', password: '  Pass1word  ' };

  it('register: replies 201 with the active user when confirmation is off', async () => {
    const { controller, execute, status, reply } = setup();
    execute.mockResolvedValue(ACTIVE);

    await expect(controller.register(body, reply)).resolves.toEqual(ACTIVE);

    expect(execute).toHaveBeenCalledWith(
      new RegisterUserCommand('user@example.com', '  Pass1word  '),
    );
    expect(status).toHaveBeenCalledWith(HttpStatus.CREATED);
  });

  it('register: replies 202 with the attempt info when confirmation is on', async () => {
    const { controller, execute, status, reply } = setup();
    execute.mockResolvedValue(PENDING);

    await expect(controller.register(body, reply)).resolves.toEqual(PENDING);

    expect(status).toHaveBeenCalledWith(HttpStatus.ACCEPTED);
  });

  it('register: sets no status when the service fails, leaving it to the error filter', async () => {
    const { controller, execute, status, reply } = setup();
    execute.mockRejectedValue(new Error('boom'));

    await expect(controller.register(body, reply)).rejects.toThrow('boom');

    expect(status).not.toHaveBeenCalled();
  });

  it('confirm: an attemptId + code body goes to the OTP check', async () => {
    const { controller, verifyCode, verifyLink } = setup();

    await expect(
      controller.confirm({ attemptId: 'attempt-1', code: '123456' }),
    ).resolves.toEqual(ACTIVE);

    expect(verifyCode).toHaveBeenCalledWith(
      new VerifyRegistrationCodeCommand('attempt-1', '123456'),
    );
    expect(verifyLink).not.toHaveBeenCalled();
  });

  it('confirm: a token body goes to the magic-link check', async () => {
    const { controller, verifyCode, verifyLink } = setup();
    const token = 'A'.repeat(43);

    await controller.confirm({ token });

    expect(verifyLink).toHaveBeenCalledWith(
      new VerifyRegistrationLinkCommand(token),
    );
    expect(verifyCode).not.toHaveBeenCalled();
  });

  it('resend: passes the email on and returns the attempt info', async () => {
    const { controller, resend } = setup();

    await expect(
      controller.resend({ email: 'user@example.com' }),
    ).resolves.toEqual(PENDING);

    expect(resend).toHaveBeenCalledWith(
      new ResendVerificationCommand('user@example.com'),
    );
  });

  it('declares 200 for confirm and 202 for resend', () => {
    const httpCode = (name: 'confirm' | 'resend') =>
      Reflect.getMetadata(
        HTTP_CODE_METADATA,
        RegistrationController.prototype[name],
      ) as number;

    expect(httpCode('confirm')).toBe(HttpStatus.OK);
    expect(httpCode('resend')).toBe(HttpStatus.ACCEPTED);
  });
});
