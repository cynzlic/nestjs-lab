import type { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  ThrottlerGuard,
  type ThrottlerModuleOptions,
  type ThrottlerRequest,
  type ThrottlerStorage,
} from '@nestjs/throttler';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { REGISTRATION_RATE_LIMIT_KEY } from '../decorators/registration-rate-limit.decorator';
import { RegistrationThrottlerGuard } from './registration-throttler.guard';

class TestableGuard extends RegistrationThrottlerGuard {
  run(props: ThrottlerRequest): Promise<boolean> {
    return this.handleRequest(props);
  }
}

function setup(marked: boolean) {
  const reflector = new Reflector();
  jest
    .spyOn(reflector, 'getAllAndOverride')
    .mockImplementation((key: unknown) =>
      key === REGISTRATION_RATE_LIMIT_KEY ? marked : undefined,
    );
  const guard = new TestableGuard(
    [] as unknown as ThrottlerModuleOptions,
    {} as ThrottlerStorage,
    reflector,
  );
  Object.assign(guard, {
    config: makeConfig({
      REGISTRATION_RATE_LIMIT: '3',
      REGISTRATION_RATE_TTL_MS: '120000',
    }),
  });
  const parent = jest
    .spyOn(
      ThrottlerGuard.prototype as unknown as {
        handleRequest: (p: ThrottlerRequest) => Promise<boolean>;
      },
      'handleRequest',
    )
    .mockResolvedValue(true);
  const props = {
    context: {
      getHandler: () => undefined,
      getClass: () => undefined,
    } as unknown as ExecutionContext,
    limit: 10,
    ttl: 60_000,
    blockDuration: 60_000,
  } as ThrottlerRequest;
  return { guard, parent, props };
}

describe('RegistrationThrottlerGuard', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('applies the configured registration limit, ttl and block duration', async () => {
    const { guard, parent, props } = setup(true);

    await guard.run(props);

    expect(parent).toHaveBeenCalledWith(
      expect.objectContaining({
        limit: 3,
        ttl: 120_000,
        blockDuration: 120_000,
      }),
    );
  });

  it('keeps the route limit on handlers without @RegistrationRateLimit', async () => {
    const { guard, parent, props } = setup(false);

    await guard.run(props);

    expect(parent).toHaveBeenCalledWith(props);
  });
});
