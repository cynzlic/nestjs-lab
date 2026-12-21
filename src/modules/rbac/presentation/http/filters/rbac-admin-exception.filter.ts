import {
  type ArgumentsHost,
  BadRequestException,
  Catch,
  type ExceptionFilter,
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
import {
  RbacConflictError,
  RbacDomainError,
  RbacNotFoundError,
  RbacValidationError,
} from '@/modules/rbac/domain/errors/rbac.errors';

type AccessError = AuthorizationError | InvalidSessionError | CsrfRejectedError;
type HandledError = RbacDomainError | BadRequestException | AccessError;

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

function rbacBody(exception: RbacDomainError): Record<string, unknown> {
  const body = { code: exception.code, message: exception.message };
  return exception instanceof RbacValidationError
    ? { ...body, details: [{ field: exception.field, issue: 'invalid' }] }
    : body;
}

function codeOf(response: unknown): string {
  if (typeof response === 'object' && response !== null) {
    const code: unknown = (response as Record<string, unknown>).code;
    if (typeof code === 'string') {
      return code;
    }
  }
  return 'bad_request';
}

@Catch(
  RbacDomainError,
  BadRequestException,
  AuthorizationError,
  InvalidSessionError,
  CsrfRejectedError,
)
export class RbacAdminExceptionFilter implements ExceptionFilter<HandledError> {
  private readonly access = new AuthorizationExceptionFilter();

  constructor(
    @Inject(RBAC_AUDIT_PORT)
    private readonly audit: RbacAuditPort,
  ) {}

  catch(exception: HandledError, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const request = http.getRequest<AuthorizationRequest>();
    const reply = http.getResponse<FastifyReply>();

    if (exception instanceof RbacDomainError) {
      this.reject(request, rbacStatus(exception), exception.code);
      this.send(reply, rbacStatus(exception), rbacBody(exception));
      return;
    }
    if (exception instanceof BadRequestException) {
      const response = exception.getResponse();
      this.reject(request, HttpStatus.BAD_REQUEST, codeOf(response));
      this.send(reply, HttpStatus.BAD_REQUEST, response);
      return;
    }
    this.reject(request, this.accessStatus(exception), exception.code);
    this.access.catch(exception, host);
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

  private send(reply: FastifyReply, status: number, body: unknown): void {
    void reply.header('Cache-Control', 'no-store').code(status).send(body);
  }
}
