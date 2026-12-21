import {
  buildRbacSnapshot,
  isNewerPolicyVersion,
  isPolicyVersion,
  snapshotGrants,
} from './rbac-snapshot.policy';

describe('rbac snapshot policy', () => {
  const snapshot = buildRbacSnapshot('7', [
    { roleId: 'r-user', permission: 'profile', action: 'read' },
    { roleId: 'r-admin', permission: 'users', action: 'delete' },
    { roleId: 'r-admin', permission: 'profile', action: 'read' },
  ]);

  it('is frozen and carries its version', () => {
    expect(Object.isFrozen(snapshot)).toBe(true);
    expect(snapshot.version).toBe('7');
  });

  it('grants only when a held role grants the exact pair', () => {
    expect(
      snapshotGrants(snapshot, ['r-user'], {
        permission: 'profile',
        action: 'read',
      }),
    ).toBe(true);
    expect(
      snapshotGrants(snapshot, ['r-user'], {
        permission: 'users',
        action: 'delete',
      }),
    ).toBe(false);
    expect(
      snapshotGrants(snapshot, ['r-user', 'r-admin'], {
        permission: 'users',
        action: 'delete',
      }),
    ).toBe(true);
  });

  it('denies unknown roles, permissions and actions', () => {
    expect(
      snapshotGrants(snapshot, [], { permission: 'profile', action: 'read' }),
    ).toBe(false);
    expect(
      snapshotGrants(snapshot, ['r-ghost'], {
        permission: 'profile',
        action: 'read',
      }),
    ).toBe(false);
    expect(
      snapshotGrants(snapshot, ['r-admin'], {
        permission: 'profile',
        action: 'write',
      }),
    ).toBe(false);
  });

  it('validates and orders versions numerically', () => {
    expect(isPolicyVersion('12')).toBe(true);
    expect(isPolicyVersion('v1')).toBe(false);
    expect(isPolicyVersion(3)).toBe(false);
    expect(isNewerPolicyVersion('10', '9')).toBe(true);
    expect(isNewerPolicyVersion('9', '10')).toBe(false);
    expect(isNewerPolicyVersion('1', undefined)).toBe(true);
  });
});
