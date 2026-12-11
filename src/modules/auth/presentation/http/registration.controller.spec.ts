import { RequestMethod } from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { RegistrationController } from './registration.controller';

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
