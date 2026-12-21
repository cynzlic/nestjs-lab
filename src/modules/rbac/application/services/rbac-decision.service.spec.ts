import type { RbacPolicyStorePort } from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import { buildRbacSnapshot } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';
import { RbacDecisionService } from './rbac-decision.service';
import type { RbacSnapshotService } from './rbac-snapshot.service';

describe('RbacDecisionService', () => {
  const snapshot = buildRbacSnapshot('9', [
    { roleId: 'r-user', permission: 'profile', action: 'read' },
  ]);
  const current = jest.fn();
  const readUserRoleIds = jest.fn();
  const service = new RbacDecisionService(
    { current } as unknown as RbacSnapshotService,
    { readUserRoleIds } as unknown as RbacPolicyStorePort,
  );

  beforeEach(() => {
    current.mockReset().mockResolvedValue(snapshot);
    readUserRoleIds.mockReset().mockResolvedValue(['r-user']);
  });

  it('allows when a currently assigned role grants the pair', async () => {
    await expect(
      service.decide({ userId: 'u1', permission: 'profile', action: 'read' }),
    ).resolves.toEqual({ allowed: true, policyVersion: '9' });
    expect(readUserRoleIds).toHaveBeenCalledWith('u1');
  });

  it('denies unknown permissions and actions instead of failing validation', async () => {
    await expect(
      service.decide({ userId: 'u1', permission: 'ghost', action: 'read' }),
    ).resolves.toEqual({ allowed: false, policyVersion: '9' });
  });

  it('denies when the role was revoked server-side', async () => {
    readUserRoleIds.mockResolvedValue([]);
    await expect(
      service.decide({ userId: 'u1', permission: 'profile', action: 'read' }),
    ).resolves.toMatchObject({ allowed: false });
  });

  it('fails closed when role assignments cannot be read', async () => {
    readUserRoleIds.mockRejectedValue(new Error('db down'));
    await expect(
      service.decide({ userId: 'u1', permission: 'profile', action: 'read' }),
    ).rejects.toMatchObject({ reason: 'role_lookup_failure' });
  });

  it('propagates snapshot unavailability without reading roles', async () => {
    current.mockRejectedValue(new RbacPolicyUnavailableError('store_failure'));
    await expect(
      service.decide({ userId: 'u1', permission: 'profile', action: 'read' }),
    ).rejects.toBeInstanceOf(RbacPolicyUnavailableError);
    expect(readUserRoleIds).not.toHaveBeenCalled();
  });
});
