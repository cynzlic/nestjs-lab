import { Injectable } from '@nestjs/common';
import {
  HealthCheckResult,
  HealthCheckService,
  HealthIndicatorResult,
  HealthIndicatorService,
  TypeOrmHealthIndicator,
} from '@nestjs/terminus';

import { ConfigService } from '@/core/config/config.service';
import {
  AUTH_SIGNING_KEY_NAMES,
  findAuthKeyProblems,
} from '@/core/config/auth-keys.validation';
import { AuthorizationHealthService } from '@/modules/authorization/application/services/authorization-health.service';

const READINESS_KEY_NAMES = [
  ...AUTH_SIGNING_KEY_NAMES,
  'VERIFICATION_HMAC_SECRET',
] as const;

@Injectable()
export class HealthService {
  constructor(
    private readonly healthCheckService: HealthCheckService,
    private readonly healthIndicatorService: HealthIndicatorService,
    private readonly database: TypeOrmHealthIndicator,
    private readonly config: ConfigService,
    private readonly authorization: AuthorizationHealthService,
  ) {}

  getEmptyResponse(): HealthCheckResult {
    return {
      status: 'ok',
      details: {},
    };
  }

  checkHealth() {
    return this.healthCheckService.check([() => this.checkAuditChannel()]);
  }

  checkReadiness(): Promise<HealthCheckResult> {
    return this.healthCheckService.check([
      () => this.checkAuthKeys(),
      () => this.checkAuthorizationRoutes(),
      () => this.database.pingCheck('database'),
    ]);
  }

  checkAuthorizationRoutes(): HealthIndicatorResult {
    const { ready, routeDefects } = this.authorization.readiness();
    const indicator = this.healthIndicatorService.check('authorization');
    return ready ? indicator.up() : indicator.down({ routeDefects });
  }

  checkAuditChannel(): HealthIndicatorResult {
    const { healthy, consecutiveFailures } =
      this.authorization.auditChannelStatus();
    const indicator = this.healthIndicatorService.check('audit_log');
    return healthy ? indicator.up() : indicator.down({ consecutiveFailures });
  }

  checkAuthKeys(): HealthIndicatorResult {
    const env: Record<string, unknown> = {};
    for (const name of READINESS_KEY_NAMES) {
      env[name] = this.config.get(name);
    }
    const problems = findAuthKeyProblems(env);
    const indicator = this.healthIndicatorService.check('auth_keys');
    return problems.length === 0
      ? indicator.up()
      : indicator.down({ problems: problems.length });
  }
}
