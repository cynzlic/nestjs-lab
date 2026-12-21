import {
  type CanActivate,
  type ExecutionContext,
  Inject,
  Injectable,
} from '@nestjs/common';
import type {} from '@fastify/cookie';
import type { FastifyRequest } from 'fastify';
import { SESSION_COOKIES } from '@auth/domain/policies/session.policy';
import { CsrfOriginVerifier } from '@/core/http/csrf-origin.verifier';
import {
  AUTHORIZATION_AUDIT_EVENTS,
  AUTHORIZATION_AUDIT_PORT,
  type AuthorizationAuditPort,
} from '@/modules/authorization/application/ports/authorization-audit.port';
import { OperationRegistryService } from '@/modules/authorization/application/services/operation-registry.service';
import {
  RequestAuthorizationService,
  type AuthorizationGrant,
} from '@/modules/authorization/application/services/request-authorization.service';
import {
  AUTHORIZATION_DEPENDENCIES,
  AuthorizationUnavailableError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import {
  DECLARATION_DEFECTS,
  type DeclarationResolution,
} from '@/modules/authorization/domain/policies/operation-declaration.policy';

export type AuthorizationRequest = FastifyRequest & {
  auth?: { userId: string };
  authorization?: AuthorizationGrant;
};

function headerOccurrences(request: FastifyRequest, name: string): number {
  const raw = request.raw?.rawHeaders ?? [];
  let count = 0;
  for (let index = 0; index < raw.length; index += 2) {
    if (raw[index].toLowerCase() === name) {
      count += 1;
    }
  }
  return count;
}

function receiptHeader(
  request: FastifyRequest,
  header: string,
): string | undefined {
  const name = header.toLowerCase();
  const value = request.headers[name];
  if (Array.isArray(value) || headerOccurrences(request, name) > 1) {
    return '';
  }
  return value;
}

export function routePatternOf(request: FastifyRequest): string | undefined {
  const pattern = request.routeOptions?.url;
  return pattern === undefined ? undefined : `${request.method} ${pattern}`;
}

@Injectable()
export class AuthorizationGuard implements CanActivate {
  constructor(
    private readonly registry: OperationRegistryService,
    private readonly authorization: RequestAuthorizationService,
    private readonly csrf: CsrfOriginVerifier,
    @Inject(AUTHORIZATION_AUDIT_PORT)
    private readonly audit: AuthorizationAuditPort,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthorizationRequest>();
    const requestId = String(request.id ?? '');
    const resolution = this.resolve(context);
    if (!resolution.ok) {
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.UNAVAILABLE, {
        requestId,
        dependency: AUTHORIZATION_DEPENDENCIES.ROUTE_CONFIG,
        defect: resolution.defect,
      });
      throw new AuthorizationUnavailableError(
        AUTHORIZATION_DEPENDENCIES.ROUTE_CONFIG,
      );
    }

    const { operation } = resolution;
    if (operation.kind === 'public') {
      return true;
    }

    const grant = await this.authorization.authorize({
      requestId,
      operation,
      accessToken: request.cookies?.[SESSION_COOKIES.ACCESS],
      receipt:
        operation.kind === 'receipt'
          ? receiptHeader(request, operation.receipt.header)
          : undefined,
      csrfPassed: this.csrf.isAllowed(request),
      ip: request.ip,
      route: routePatternOf(request),
    });
    request.authorization = grant;
    if (grant.mode === 'session') {
      request.auth = { userId: grant.userId };
    }
    return true;
  }

  private resolve(context: ExecutionContext): DeclarationResolution {
    if (context.getType() !== 'http') {
      return { ok: false, defect: DECLARATION_DEFECTS.MALFORMED };
    }
    return this.registry.resolve(context.getHandler(), context.getClass());
  }
}
