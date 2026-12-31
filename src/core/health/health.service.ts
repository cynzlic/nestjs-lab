import { Inject, Injectable, Optional } from '@nestjs/common';
import {
  HealthCheckResult,
  HealthCheckService,
  HealthIndicatorResult,
  HealthIndicatorService,
  TypeOrmHealthIndicator,
} from '@nestjs/terminus';

import {
  READINESS_INDICATORS,
  type ReadinessIndicator,
} from './readiness-indicator';

@Injectable()
export class HealthService {
  constructor(
    private readonly healthCheckService: HealthCheckService,
    private readonly healthIndicatorService: HealthIndicatorService,
    private readonly database: TypeOrmHealthIndicator,
    @Optional()
    @Inject(READINESS_INDICATORS)
    private readonly indicators: readonly ReadinessIndicator[] = [],
  ) {}

  getEmptyResponse(): HealthCheckResult {
    return {
      status: 'ok',
      details: {},
    };
  }

  checkHealth() {
    return this.healthCheckService.check([]);
  }

  checkReadiness(): Promise<HealthCheckResult> {
    return this.healthCheckService.check([
      ...this.indicators.map((indicator) => () => this.evaluate(indicator)),
      () => this.database.pingCheck('database'),
    ]);
  }

  private async evaluate(
    indicator: ReadinessIndicator,
  ): Promise<HealthIndicatorResult> {
    const { ready, details } = await indicator.check();
    const result = this.healthIndicatorService.check(indicator.key);
    return ready ? result.up() : result.down(details);
  }
}
