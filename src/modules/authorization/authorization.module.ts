import { Module } from '@nestjs/common';
import { APP_FILTER, APP_GUARD, DiscoveryModule } from '@nestjs/core';
import { AuthModule } from '@auth/auth.module';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { AUDIT_SINK_PORT } from './application/ports/audit-sink.port';
import { AUTHORIZATION_AUDIT_PORT } from './application/ports/authorization-audit.port';
import {
  RECEIPT_VERIFIERS,
  type ReceiptVerifierRegistry,
} from './application/ports/receipt-verifier.port';
import { AuditChannelHealthService } from './application/services/audit-channel-health.service';
import { AuthorizationHealthService } from './application/services/authorization-health.service';
import { OperationRegistryService } from './application/services/operation-registry.service';
import { RequestAuthorizationService } from './application/services/request-authorization.service';
import { ResourceAccessService } from './application/services/resource-access.service';
import { NestLoggerAuditSink } from './infrastructure/audit/nest-logger.audit-sink';
import { StructuredAuthorizationAuditLogger } from './infrastructure/audit/structured-authorization-audit.logger';
import { AuthorizationExceptionFilter } from './presentation/http/filters/authorization-exception.filter';
import { AuthorizationGuard } from './presentation/http/guards/authorization.guard';
import { RouteDeclarationScanner } from './presentation/http/route-declaration.scanner';

const NO_RECEIPT_VERIFIERS: ReceiptVerifierRegistry = new Map();

@Module({
  imports: [DiscoveryModule, AuthModule, RbacModule],
  providers: [
    { provide: RECEIPT_VERIFIERS, useValue: NO_RECEIPT_VERIFIERS },
    { provide: AUDIT_SINK_PORT, useClass: NestLoggerAuditSink },
    {
      provide: AUTHORIZATION_AUDIT_PORT,
      useClass: StructuredAuthorizationAuditLogger,
    },
    AuditChannelHealthService,
    AuthorizationHealthService,
    OperationRegistryService,
    RequestAuthorizationService,
    ResourceAccessService,
    RouteDeclarationScanner,
    AuthorizationGuard,
    { provide: APP_GUARD, useExisting: AuthorizationGuard },
    { provide: APP_FILTER, useClass: AuthorizationExceptionFilter },
  ],
  exports: [ResourceAccessService, AuthorizationHealthService],
})
export class AuthorizationModule {}
