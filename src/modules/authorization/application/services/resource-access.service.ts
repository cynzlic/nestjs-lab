import { Inject, Injectable } from '@nestjs/common';
import {
  AUTHORIZATION_AUDIT_EVENTS,
  AUTHORIZATION_AUDIT_PORT,
  AUTHORIZATION_DECISIONS,
  type AuthorizationAuditPort,
} from '@/modules/authorization/application/ports/authorization-audit.port';
import {
  OwnershipDeniedError,
  ResourceNotFoundError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type { AuthorizationGrant } from './request-authorization.service';

export interface ResourceAccessRequest<T> {
  readonly resourceId: string;
  readonly load: () => Promise<T | null>;
  readonly isAccessibleBy: (resource: T, grant: AuthorizationGrant) => boolean;
}

@Injectable()
export class ResourceAccessService {
  constructor(
    @Inject(AUTHORIZATION_AUDIT_PORT)
    private readonly audit: AuthorizationAuditPort,
  ) {}

  async loadAuthorized<T>(
    grant: AuthorizationGrant,
    request: ResourceAccessRequest<T>,
  ): Promise<T> {
    const resource = await request.load();
    if (resource === null) {
      throw new ResourceNotFoundError();
    }
    const fields = {
      requestId: grant.requestId,
      operation: grant.operation,
      actorUserId: grant.mode === 'session' ? grant.userId : grant.subjectId,
      resourceId: request.resourceId,
    };
    if (!request.isAccessibleBy(resource, grant)) {
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.OWNERSHIP_DENIED, {
        ...fields,
        decision: AUTHORIZATION_DECISIONS.DENY,
      });
      throw new OwnershipDeniedError();
    }
    if (grant.critical) {
      this.audit.record(AUTHORIZATION_AUDIT_EVENTS.RESOURCE_ALLOWED, {
        ...fields,
        decision: AUTHORIZATION_DECISIONS.ALLOW,
      });
    }
    return resource;
  }
}
