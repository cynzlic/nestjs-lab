import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  HttpStatus,
  Inject,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@auth/domain/errors/auth.errors';
import { AuthorizationError } from '@/modules/authorization/domain/errors/authorization.errors';
import type { AuthorizationRequest } from '@/modules/authorization/presentation/http/guards/authorization.guard';
import { AuthorizationExceptionFilter } from '@/modules/authorization/presentation/http/filters/authorization-exception.filter';
import {
  RBAC_AUDIT_EVENTS,
  RBAC_AUDIT_PORT,
  type RbacAuditPort,
} from '@/modules/rbac/application/ports/rbac-audit.port';
import { translateRbacStoreError } from '@/modules/rbac/application/services/rbac-mutation.service';
import {
  RbacConflictError,
  RbacDomainError,
  RbacNotFoundError,
  RbacValidationError,
} from '@/modules/rbac/domain/errors/rbac.errors';

type AccessError = AuthorizationError | InvalidSessionError | CsrfRejectedError;

interface Rendered {
  readonly status: number;
  readonly body: unknown;
  readonly code: string;
}

const INTERNAL_ERROR = {
  code: 'internal_error',
  message: 'An unexpected error occurred.',
} as const;

function isAccessError(exception: unknown): exception is AccessError {
  return (
    exception instanceof AuthorizationError ||
    exception instanceof InvalidSessionError ||
    exception instanceof CsrfRejectedError
  );
}

function rbacStatus(exception: RbacDomainError): number {
  if (exception instanceof RbacValidationError) {
    return HttpStatus.BAD_REQUEST;
  }
  if (exception instanceof RbacNotFoundError) {
    return HttpStatus.NOT_FOUND;
  }
  if (exception instanceof RbacConflictError) {
    return HttpStatus.CONFLICT;
  }
  return HttpStatus.SERVICE_UNAVAILABLE;
}

function renderRbac(exception: RbacDomainError): Rendered {
  const base = { code: exception.code, message: exception.message };
  return {
    status: rbacStatus(exception),
    code: exception.code,
    body:
      exception instanceof RbacValidationError
        ? { ...base, details: [{ field: exception.field, issue: 'invalid' }] }
        : base,
  };
}

function codeOf(response: unknown, status: number): string {
  if (typeof response === 'object' && response !== null) {
    const code: unknown = (response as Record<string, unknown>).code;
    if (typeof code === 'string') {
      return code;
    }
  }
  return status === Number(HttpStatus.BAD_REQUEST)
    ? 'bad_request'
    : `http_${status}`;
}

function renderHttp(exception: HttpException): Rendered {
  const status = exception.getStatus();
  const body = exception.getResponse();
  return { status, body, code: codeOf(body, status) };
}

function renderUnexpected(exception: unknown): Rendered {
  const translated =
    exception instanceof Error ? translateRbacStoreError(exception) : null;
  if (translated instanceof RbacDomainError) {
    return renderRbac(translated);
  }
  return {
    status: HttpStatus.INTERNAL_SERVER_ERROR,
    code: INTERNAL_ERROR.code,
    body: INTERNAL_ERROR,
  };
}

@Catch()
export class RbacAdminExceptionFilter implements ExceptionFilter {
  private readonly access = new AuthorizationExceptionFilter();

  constructor(
    @Inject(RBAC_AUDIT_PORT)
    private readonly audit: RbacAuditPort,
  ) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const request = http.getRequest<AuthorizationRequest>();

    if (isAccessError(exception)) {
      this.reject(request, this.accessStatus(exception), exception.code);
      this.access.catch(exception, host);
      return;
    }
    const rendered = this.render(exception);
    this.reject(request, rendered.status, rendered.code);
    void http
      .getResponse<FastifyReply>()
      .header('Cache-Control', 'no-store')
      .code(rendered.status)
      .send(rendered.body);
  }

  private render(exception: unknown): Rendered {
    if (exception instanceof RbacDomainError) {
      return renderRbac(exception);
    }
    if (exception instanceof HttpException) {
      return renderHttp(exception);
    }
    return renderUnexpected(exception);
  }

  private accessStatus(exception: AccessError): number {
    if (exception instanceof AuthorizationError) {
      return exception.status;
    }
    return exception instanceof InvalidSessionError
      ? HttpStatus.UNAUTHORIZED
      : HttpStatus.FORBIDDEN;
  }

  private reject(
    request: AuthorizationRequest,
    status: number,
    code: string,
  ): void {
    this.audit.record(RBAC_AUDIT_EVENTS.ADMIN_REJECTED, {
      requestId: String(request.id ?? ''),
      actorUserId: request.auth?.userId,
      operation: request.authorization?.operation,
      method: request.method,
      route: request.routeOptions?.url,
      status,
      code,
    });
  }
}
