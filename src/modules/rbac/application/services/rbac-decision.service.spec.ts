import type { RbacPolicyStorePort } from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import { buildRbacSnapshot } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';
import { RbacDecisionService, isRbacUserId } from './rbac-decision.service';
import type { RbacSnapshotService } from './rbac-snapshot.service';

const USER = '0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10';

describe('RbacDecisionService', () => {
  const snapshot = buildRbacSnapshot('9', {
    roleIds: ['r-user', 'r-admin'],
    permissions: [
      { id: 'p-users', name: 'users', actions: ['read', 'delete', 'list'] },
      { id: 'p-rbac', name: 'rbac', actions: ['manage'] },
    ],
    grants: [
      {
        roleId: 'r-user',
        permissionId: 'p-users',
        allActions: false,
        actions: ['read'],
      },
      {
        roleId: 'r-admin',
        permissionId: 'p-rbac',
        allActions: true,
        actions: [],
      },
    ],
  });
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
      service.decide({ userId: USER, permission: 'users', action: 'read' }),
    ).resolves.toEqual({ allowed: true, policyVersion: '9' });
    expect(readUserRoleIds).toHaveBeenCalledWith(USER);
  });

  it('normalizes permission and action casing in authorize', async () => {
    await expect(service.authorize(USER, ' Users ', 'READ')).resolves.toEqual({
      allowed: true,
      policyVersion: '9',
    });
  });

  it('unions grants across all held roles', async () => {
    readUserRoleIds.mockResolvedValue(['r-user', 'r-admin']);
    await expect(service.authorize(USER, 'rbac', 'manage')).resolves.toEqual(
      expect.objectContaining({ allowed: true }),
    );
    await expect(service.authorize(USER, 'users', 'read')).resolves.toEqual(
      expect.objectContaining({ allowed: true }),
    );
  });

  it('denies actions outside an explicit grant', async () => {
    await expect(service.authorize(USER, 'users', 'delete')).resolves.toEqual(
      expect.objectContaining({ allowed: false }),
    );
  });

  it('denies unknown permissions and actions instead of failing validation', async () => {
    await expect(
      service.decide({ userId: USER, permission: 'ghost', action: 'read' }),
    ).resolves.toEqual({ allowed: false, policyVersion: '9' });
  });

  it.each([
    ['not-a-uuid', 'users', 'read'],
    [USER, 'users@x', 'read'],
    [USER, 'users', ''],
  ])(
    'denies malformed input %p %p %p without reading roles',
    async (u, p, a) => {
      await expect(service.authorize(u, p, a)).resolves.toEqual({
        allowed: false,
        policyVersion: '9',
      });
      expect(readUserRoleIds).not.toHaveBeenCalled();
    },
  );

  it('denies when the role was revoked server-side', async () => {
    readUserRoleIds.mockResolvedValue([]);
    await expect(
      service.decide({ userId: USER, permission: 'users', action: 'read' }),
    ).resolves.toMatchObject({ allowed: false });
  });

  it('fails closed when role assignments cannot be read', async () => {
    readUserRoleIds.mockRejectedValue(new Error('db down'));
    await expect(
      service.decide({ userId: USER, permission: 'users', action: 'read' }),
    ).rejects.toMatchObject({ reason: 'role_lookup_failure' });
  });

  it('propagates snapshot unavailability without reading roles', async () => {
    current.mockRejectedValue(new RbacPolicyUnavailableError('store_failure'));
    await expect(
      service.decide({ userId: USER, permission: 'users', action: 'read' }),
    ).rejects.toBeInstanceOf(RbacPolicyUnavailableError);
    expect(readUserRoleIds).not.toHaveBeenCalled();
  });

  it('recognizes uuid user ids only', () => {
    expect(isRbacUserId(USER)).toBe(true);
    expect(isRbacUserId(42)).toBe(false);
  });
});
