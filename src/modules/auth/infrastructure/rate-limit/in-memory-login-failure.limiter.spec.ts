import { InMemoryLoginFailureLimiter } from './in-memory-login-failure.limiter';

const T0 = new Date('2026-12-11T12:00:00Z');
const at = (seconds: number) => new Date(T0.getTime() + seconds * 1000);

describe('InMemoryLoginFailureLimiter', () => {
  it('allows up to 5 failures in 15 minutes, then reports the wait', () => {
    const limiter = new InMemoryLoginFailureLimiter();
    for (let i = 0; i < 4; i += 1) {
      limiter.recordFailure('a@example.com', '1.1.1.1', at(i * 60));
    }
    expect(limiter.retryAfterSeconds('a@example.com', '1.1.1.1', at(240))).toBe(
      0,
    );

    limiter.recordFailure('a@example.com', '1.1.1.1', at(240));

    expect(limiter.retryAfterSeconds('a@example.com', '1.1.1.1', at(300))).toBe(
      600,
    );
  });

  it('frees a slot once the oldest failure leaves the 15-minute window', () => {
    const limiter = new InMemoryLoginFailureLimiter();
    for (let i = 0; i < 5; i += 1) {
      limiter.recordFailure('a@example.com', '1.1.1.1', at(i));
    }
    expect(
      limiter.retryAfterSeconds('a@example.com', '1.1.1.1', at(899)),
    ).toBeGreaterThan(0);
    expect(limiter.retryAfterSeconds('a@example.com', '1.1.1.1', at(900))).toBe(
      0,
    );
  });

  it('keys by (normalized email, ip)', () => {
    const limiter = new InMemoryLoginFailureLimiter();
    for (let i = 0; i < 5; i += 1) {
      limiter.recordFailure(' A@Example.com', '1.1.1.1', at(0));
    }
    expect(
      limiter.retryAfterSeconds('a@example.com', '1.1.1.1', at(1)),
    ).toBeGreaterThan(0);
    expect(limiter.retryAfterSeconds('a@example.com', '2.2.2.2', at(1))).toBe(
      0,
    );
    expect(limiter.retryAfterSeconds('b@example.com', '1.1.1.1', at(1))).toBe(
      0,
    );
  });

  it('does not keep plaintext emails as keys', () => {
    const limiter = new InMemoryLoginFailureLimiter();
    limiter.recordFailure('secret.person@example.com', '1.1.1.1', at(0));
    const keys = [
      ...(
        limiter as unknown as { failures: Map<string, number[]> }
      ).failures.keys(),
    ];
    expect(keys.join()).not.toContain('secret.person');
  });

  it('sweeps expired keys once the map grows large', () => {
    const limiter = new InMemoryLoginFailureLimiter();
    for (let i = 0; i <= 10_000; i += 1) {
      limiter.recordFailure(`u${i}@example.com`, '1.1.1.1', at(0));
    }
    limiter.recordFailure('late@example.com', '1.1.1.1', at(901));
    const size = (limiter as unknown as { failures: Map<string, number[]> })
      .failures.size;
    expect(size).toBe(1);
  });
});
