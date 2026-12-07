import { ConfigService } from '@nestjs/config';
import { Argon2PasswordHasher } from './argon2-password.hasher';
import { HmacSecretService } from './hmac-secret.service';

describe('Auth crypto layer', () => {
  const passwordHasher = new Argon2PasswordHasher();
  const configService = {
    getOrThrow: jest
      .fn()
      .mockReturnValue('test-hmac-secret-at-least-32-bytes-long!'),
  } as unknown as ConfigService;
  const hmacService = new HmacSecretService(configService);

  it('hashes password with unique salt ($argon2id$) and verifies valid password', async () => {
    const hash1 = await passwordHasher.hash('Secret123!');
    const hash2 = await passwordHasher.hash('Secret123!');

    expect(hash1).toMatch(/^\$argon2id\$/);
    expect(hash2).toMatch(/^\$argon2id\$/);
    expect(hash1).not.toBe(hash2);

    await expect(passwordHasher.verify(hash1, 'Secret123!')).resolves.toBe(
      true,
    );
    await expect(passwordHasher.verify(hash1, 'WrongPassword')).resolves.toBe(
      false,
    );
  });

  it('generates 6-digit code and 43-char base64url link token without attemptId', () => {
    const code = hmacService.generateSixDigitCode();
    const token = hmacService.generateLinkToken();

    expect(code).toMatch(/^\d{6}$/);
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('computes deterministic HMAC and compares in constant time', () => {
    const hmacA1 = hmacService.computeHmacHex('482910');
    const hmacA2 = hmacService.computeHmacHex('482910');
    const hmacB = hmacService.computeHmacHex('482911');

    expect(hmacA1).toBe(hmacA2);
    expect(hmacA1).not.toBe(hmacB);
    expect(hmacService.constantTimeEqualHex(hmacA1, hmacA2)).toBe(true);
    expect(hmacService.constantTimeEqualHex(hmacA1, hmacB)).toBe(false);
  });
});
