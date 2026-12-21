import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import {
  buildRbacSnapshot,
  isNewerPolicyVersion,
  isPolicyVersion,
  snapshotGrants,
  type RbacPolicyData,
} from './rbac-snapshot.policy';

const DATA: RbacPolicyData = {
  roleIds: ['r-user', 'r-admin'],
  permissions: [
    { id: 'p-users', name: 'users', actions: ['read', 'delete'] },
    { id: 'p-docs', name: 'docs', actions: ['read'] },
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
      permissionId: 'p-users',
      allActions: true,
      actions: [],
    },
  ],
};

describe('rbac snapshot policy', () => {
  const snapshot = buildRbacSnapshot('7', DATA);

  it('is frozen and carries its version', () => {
    expect(Object.isFrozen(snapshot)).toBe(true);
    expect(snapshot.version).toBe('7');
  });

  it('grants explicit actions only and unions roles', () => {
    const read = { permission: 'users', action: 'read' };
    const remove = { permission: 'users', action: 'delete' };
    expect(snapshotGrants(snapshot, ['r-user'], read)).toBe(true);
    expect(snapshotGrants(snapshot, ['r-user'], remove)).toBe(false);
    expect(snapshotGrants(snapshot, ['r-user', 'r-admin'], remove)).toBe(true);
  });

  it('lets allActions grants cover every currently declared action only', () => {
    expect(
      snapshotGrants(snapshot, ['r-admin'], {
        permission: 'users',
        action: 'delete',
      }),
    ).toBe(true);
    expect(
      snapshotGrants(snapshot, ['r-admin'], {
        permission: 'users',
        action: 'purge',
      }),
    ).toBe(false);
    const widened = buildRbacSnapshot('8', {
      ...DATA,
      permissions: [
        { id: 'p-users', name: 'users', actions: ['read', 'delete', 'purge'] },
      ],
    });
    expect(
      snapshotGrants(widened, ['r-admin'], {
        permission: 'users',
        action: 'purge',
      }),
    ).toBe(true);
    expect(
      snapshotGrants(widened, ['r-user'], {
        permission: 'users',
        action: 'purge',
      }),
    ).toBe(false);
  });

  it('denies unknown roles, permissions and actions', () => {
    expect(
      snapshotGrants(snapshot, [], { permission: 'users', action: 'read' }),
    ).toBe(false);
    expect(
      snapshotGrants(snapshot, ['r-ghost'], {
        permission: 'users',
        action: 'read',
      }),
    ).toBe(false);
    expect(
      snapshotGrants(snapshot, ['r-user'], {
        permission: 'docs',
        action: 'read',
      }),
    ).toBe(false);
    expect(
      snapshotGrants(snapshot, ['r-user'], {
        permission: 'ghost',
        action: 'read',
      }),
    ).toBe(false);
  });

  it.each<[string, RbacPolicyData]>([
    ['unknown role', { ...DATA, roleIds: ['r-user'] }],
    ['unknown permission', { ...DATA, permissions: [DATA.permissions[1]] }],
    [
      'duplicate permission name',
      {
        ...DATA,
        permissions: [
          ...DATA.permissions,
          { id: 'p-x', name: 'docs', actions: [] },
        ],
      },
    ],
    [
      'invalid action name',
      {
        ...DATA,
        permissions: [
          { id: 'p-users', name: 'users', actions: ['Bad Action'] },
        ],
      },
    ],
    [
      'undeclared explicit action',
      {
        ...DATA,
        grants: [
          {
            roleId: 'r-user',
            permissionId: 'p-users',
            allActions: false,
            actions: ['purge'],
          },
        ],
      },
    ],
    [
      'empty explicit grant',
      {
        ...DATA,
        grants: [
          {
            roleId: 'r-user',
            permissionId: 'p-users',
            allActions: false,
            actions: [],
          },
        ],
      },
    ],
    [
      'allActions with explicit actions',
      {
        ...DATA,
        grants: [
          {
            roleId: 'r-user',
            permissionId: 'p-users',
            allActions: true,
            actions: ['read'],
          },
        ],
      },
    ],
    [
      'duplicate grant for a role',
      { ...DATA, grants: [DATA.grants[0], DATA.grants[0]] },
    ],
  ])('rejects invalid links: %s', (_label, data) => {
    expect(() => buildRbacSnapshot('1', data)).toThrow(
      RbacPolicyUnavailableError,
    );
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
