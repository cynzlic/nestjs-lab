import {
  type CanActivate,
  type ExecutionContext,
  Inject,
  Injectable,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import {
  AUTH_AUDIT_EVENTS,
  AUTH_AUDIT_PORT,
  type AuthAuditPort,
} from '@auth/application/ports/auth-audit.port';
import { CsrfRejectedError } from '@auth/domain/errors/auth.errors';
import { CsrfOriginVerifier } from '@/core/http/csrf-origin.verifier';

export { CSRF_HEADER } from '@/core/http/csrf-origin.verifier';

@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(
    private readonly verifier: CsrfOriginVerifier,
    @Inject(AUTH_AUDIT_PORT)
    private readonly audit: AuthAuditPort,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<FastifyRequest>();
    if (this.verifier.isAllowed(request)) {
      return true;
    }
    this.audit.record(AUTH_AUDIT_EVENTS.CSRF_REJECTED, { ip: request.ip });
    throw new CsrfRejectedError();
  }
}
