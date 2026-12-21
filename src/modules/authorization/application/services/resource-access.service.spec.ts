import {
  OwnershipDeniedError,
  ResourceNotFoundError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type {
  ReceiptGrant,
  SessionGrant,
} from './request-authorization.service';
import { ResourceAccessService } from './resource-access.service';

const SESSION: SessionGrant = {
  requestId: 'req-2',
  operation: 'docs.read',
  mode: 'session',
  critical: false,
  userId: 'u1',
  required: { permission: 'docs', action: 'read' },
  policyVersion: '3',
};

interface Doc {
  ownerId: string;
  secret: string;
}

describe('ResourceAccessService', () => {
  const audit = { record: jest.fn() };
  const service = new ResourceAccessService(audit);
  const owns = (doc: Doc, grant: SessionGrant | ReceiptGrant) =>
    grant.mode === 'session' && doc.ownerId === grant.userId;

  beforeEach(() => audit.record.mockReset());

  it('returns the resource when the caller owns it', async () => {
    const doc = { ownerId: 'u1', secret: 's' };
    await expect(
      service.loadAuthorized(SESSION, {
        resourceId: 'd1',
        load: () => Promise.resolve(doc),
        isAccessibleBy: owns,
      }),
    ).resolves.toBe(doc);
    expect(audit.record).not.toHaveBeenCalled();
  });

  it('returns 404 for a missing resource', async () => {
    await expect(
      service.loadAuthorized(SESSION, {
        resourceId: 'd1',
        load: () => Promise.resolve(null),
        isAccessibleBy: owns,
      }),
    ).rejects.toBeInstanceOf(ResourceNotFoundError);
  });

  it('returns 403 ownership_denied and logs the resource id only', async () => {
    await expect(
      service.loadAuthorized(SESSION, {
        resourceId: 'd1',
        load: () => Promise.resolve({ ownerId: 'u2', secret: 'top-secret' }),
        isAccessibleBy: owns,
      }),
    ).rejects.toBeInstanceOf(OwnershipDeniedError);
    expect(audit.record).toHaveBeenCalledWith('authz.ownership.denied', {
      requestId: 'req-2',
      operation: 'docs.read',
      actorUserId: 'u1',
      resourceId: 'd1',
      decision: 'deny',
    });
    expect(JSON.stringify(audit.record.mock.calls)).not.toContain('top-secret');
  });

  it('logs critical allows with the resource id', async () => {
    const receipt: ReceiptGrant = {
      requestId: 'req-3',
      operation: 'users.delete_self',
      mode: 'receipt',
      critical: true,
      subjectId: 'u5',
    };
    await service.loadAuthorized(receipt, {
      resourceId: 'u5',
      load: () => Promise.resolve({ ownerId: 'u5', secret: '' }),
      isAccessibleBy: () => true,
    });
    expect(audit.record).toHaveBeenCalledWith('authz.resource.allowed', {
      requestId: 'req-3',
      operation: 'users.delete_self',
      actorUserId: 'u5',
      resourceId: 'u5',
      decision: 'allow',
    });
  });

  it('passes handler load errors through unchanged', async () => {
    const failure = new Error('db read failed');
    await expect(
      service.loadAuthorized(SESSION, {
        resourceId: 'd1',
        load: () => Promise.reject(failure),
        isAccessibleBy: owns,
      }),
    ).rejects.toBe(failure);
  });
});
