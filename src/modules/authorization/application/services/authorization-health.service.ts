import { Injectable } from '@nestjs/common';
import { AuditChannelHealthService } from './audit-channel-health.service';
import { OperationRegistryService } from './operation-registry.service';

export interface AuthorizationReadiness {
  readonly ready: boolean;
  readonly routeDefects: number;
}

export interface AuditChannelStatus {
  readonly healthy: boolean;
  readonly consecutiveFailures: number;
}

@Injectable()
export class AuthorizationHealthService {
  constructor(
    private readonly registry: OperationRegistryService,
    private readonly auditChannel: AuditChannelHealthService,
  ) {}

  readiness(): AuthorizationReadiness {
    return {
      ready: this.registry.isReady(),
      routeDefects: this.registry.defects().length,
    };
  }

  auditChannelStatus(): AuditChannelStatus {
    return {
      healthy: this.auditChannel.isHealthy(),
      consecutiveFailures: this.auditChannel.failures(),
    };
  }
}
