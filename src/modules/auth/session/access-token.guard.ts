import {
  type CanActivate,
  type ExecutionContext,
  Injectable,
} from '@nestjs/common';
import type {} from '@fastify/cookie';
import type { FastifyRequest } from 'fastify';
import {
  SessionAccessService,
  type AuthenticatedPrincipal,
} from './session-access.service';
import { SESSION_COOKIES } from './session.constants';
import type { RbacPrincipalRequest } from '@/modules/rbac';

export type AuthenticatedRequest = FastifyRequest & {
  auth: AuthenticatedPrincipal;
};

@Injectable()
export class AccessTokenGuard implements CanActivate {
  constructor(private readonly sessionAccess: SessionAccessService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context
      .switchToHttp()
      .getRequest<FastifyRequest & RbacPrincipalRequest>();
    const principal = await this.sessionAccess.authenticate(
      request.cookies?.[SESSION_COOKIES.ACCESS],
      { ip: request.ip },
    );
    request.auth = { userId: principal.userId };
    return true;
  }
}
