import type { ConfigService } from '@/core/config/config.service';
import type { Config } from '@/core/config/config.types';

export const TEST_AUTH_ENV = {
  JWT_ACCESS_SECRET: 'qK7vP2xR9mT4wZ8nB3cF6hJ1sL5dG0yA-acc-Q9e',
  JWT_REFRESH_SECRET: 'Zt4Lm8Qp2Wx6Rv0Nc3Hb7Ks1Fj5Gd9Ye-ref-X2u',
  LOGIN_CHALLENGE_HMAC_KEY: 'Hn3Bv7Cx1Mz5Lq9Pw2Ok6Ij0Uy4Tr8Ee-chl-K4o',
  VERIFICATION_HMAC_SECRET: 'Rf6Tg0Yh4Uj8Ik2Ol5Pz9Ax3Sc7Dv1Wb-ver-M7i',
  JWT_ISSUER: 'https://auth.test.local',
  JWT_AUDIENCE: 'nestjs-lab-api',
  AUTH_COOKIE_SAME_SITE: 'strict',
  AUTH_TRUSTED_ORIGINS: 'https://app.trusted.test',
  APP_PUBLIC_URL: 'https://api.test.local',
} as const;

export type TestConfigOverrides = Partial<Record<keyof Config, unknown>>;

export function makeConfig(overrides: TestConfigOverrides = {}): ConfigService {
  const values: Record<string, unknown> = { ...TEST_AUTH_ENV, ...overrides };
  return { get: (key: string) => values[key] } as unknown as ConfigService;
}
