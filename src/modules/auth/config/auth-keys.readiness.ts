import { Injectable } from '@nestjs/common';
import { ConfigService } from '@/core/config/config.service';
import type {
  ReadinessIndicator,
  ReadinessStatus,
} from '@/core/health/readiness-indicator';
import {
  AUTH_SIGNING_KEY_NAMES,
  findAuthKeyProblems,
} from './auth-keys.validation';

const READINESS_KEY_NAMES = [
  ...AUTH_SIGNING_KEY_NAMES,
  'VERIFICATION_HMAC_SECRET',
] as const;

@Injectable()
export class AuthKeysReadinessIndicator implements ReadinessIndicator {
  readonly key = 'auth_keys';

  constructor(private readonly config: ConfigService) {}

  check(): ReadinessStatus {
    const env: Record<string, unknown> = {};
    for (const name of READINESS_KEY_NAMES) {
      env[name] = this.config.get(name);
    }
    const problems = findAuthKeyProblems(env);
    return problems.length === 0
      ? { ready: true }
      : { ready: false, details: { problems: problems.length } };
  }
}
