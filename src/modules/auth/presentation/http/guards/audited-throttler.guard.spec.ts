import type { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  ThrottlerException,
  type ThrottlerLimitDetail,
  type ThrottlerStorage,
} from '@nestjs/throttler';
import { AuditedThrottlerGuard } from './audited-throttler.guard';

class ExposedGuard extends AuditedThrottlerGuard {
  trigger(context: ExecutionContext, detail: ThrottlerLimitDetail) {
    return this.throwThrottlingException(context, detail);
  }
}

describe('AuditedThrottlerGuard', () => {
  it('audits the rate-limit trigger with the IP, then throws 429', async () => {
    const audit = { record: jest.fn() };
    const guard = new ExposedGuard([], {} as ThrottlerStorage, new Reflector());
    Object.assign(guard, { audit });
    const context = {
      switchToHttp: () => ({
        getRequest: () => ({ ip: '203.0.113.8', body: { password: 'x' } }),
      }),
    } as unknown as ExecutionContext;

    await expect(
      guard.trigger(context, {
        timeToBlockExpire: 42,
      } as ThrottlerLimitDetail),
    ).rejects.toThrow(ThrottlerException);
    expect(audit.record).toHaveBeenCalledWith('auth.rate_limited', {
      reason: 'ip_limit',
      ip: '203.0.113.8',
      retryAfterSeconds: 42,
    });
  });
});
