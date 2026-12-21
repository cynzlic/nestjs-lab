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
import { PhotoStorageHealthService } from '@/modules/users/application/services/photo-storage-health.service';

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
    private readonly photoStorage: PhotoStorageHealthService,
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
      () => this.checkPhotoStorage(),
    ]);
  }

  async checkPhotoStorage(): Promise<HealthIndicatorResult> {
    const indicator = this.healthIndicatorService.check('photo_storage');
    return (await this.photoStorage.isHealthy())
      ? indicator.up()
      : indicator.down();
  }

  checkAuthorizationRoutes(): HealthIndicatorResult {
    const indicator = this.healthIndicatorService.check('authorization');
    return this.authorization.readiness().ready
      ? indicator.up()
      : indicator.down();
  }

  checkAuditChannel(): HealthIndicatorResult {
    const indicator = this.healthIndicatorService.check('audit_log');
    return this.authorization.auditChannelStatus().healthy
      ? indicator.up()
      : indicator.down();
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
