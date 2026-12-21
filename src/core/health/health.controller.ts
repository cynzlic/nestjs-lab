import { Controller, Get } from '@nestjs/common';
import { HealthCheck } from '@nestjs/terminus';

import { HealthService } from './health.service';
import { ConfigService } from '@/core/config/config.service';
import { PublicOperation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';

@Controller('health')
export class HealthController {
  constructor(
    private readonly healthService: HealthService,
    private readonly configService: ConfigService,
  ) {}

  @PublicOperation('health.check')
  @Get()
  @HealthCheck()
  async check() {
    const healthCheckEnabled = this.configService.get('HEALTH_CHECK_ENABLED');

    if (!healthCheckEnabled) {
      return this.healthService.getEmptyResponse();
    }

    return this.healthService.checkHealth();
  }

  @PublicOperation('health.ready')
  @Get('ready')
  @HealthCheck()
  ready() {
    return this.healthService.checkReadiness();
  }
}
