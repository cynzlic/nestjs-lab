import { makeConfig } from '@auth/testing/auth-config.fixture';
import { LoginChallengeSecretService } from './login-challenge-secret.service';

const ATTEMPT = '0b6f3c1e-2d4a-4f5b-8c7d-9e0f1a2b3c4d';

describe('LoginChallengeSecretService', () => {
  const service = new LoginChallengeSecretService(makeConfig());

  it('generates 6-digit OTP codes', () => {
    for (let i = 0; i < 50; i += 1) {
      expect(service.generate('otp')).toMatch(/^\d{6}$/);
    }
  });

  it('generates 32 random bytes as base64url for magic links', () => {
    const secret = service.generate('magic_link');
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(secret, 'base64url')).toHaveLength(32);
    expect(service.generate('magic_link')).not.toBe(secret);
  });

  it('stores a 64-hex HMAC that does not contain the secret', () => {
    const hash = service.hash(ATTEMPT, '123456');
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toContain('123456');
  });

  it('matches only the same secret for the same attempt', () => {
    const hash = service.hash(ATTEMPT, '123456');
    expect(service.matches(hash, ATTEMPT, '123456')).toBe(true);
    expect(service.matches(hash, ATTEMPT, '123457')).toBe(false);
    expect(
      service.matches(hash, '1b6f3c1e-2d4a-4f5b-8c7d-9e0f1a2b3c4d', '123456'),
    ).toBe(false);
    expect(service.matches('', ATTEMPT, '123456')).toBe(false);
  });

  it('depends on LOGIN_CHALLENGE_HMAC_KEY', () => {
    const other = new LoginChallengeSecretService(
      makeConfig({
        LOGIN_CHALLENGE_HMAC_KEY: 'Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0-alt-key',
      }),
    );
    expect(other.hash(ATTEMPT, '123456')).not.toBe(
      service.hash(ATTEMPT, '123456'),
    );
  });
});
