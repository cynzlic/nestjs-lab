import {
  isPermissionSegment,
  parsePermissionAction,
  permissionKey,
} from './permission.policy';

describe('permission policy', () => {
  it('parses a server permission@action pair', () => {
    expect(parsePermissionAction('users@delete')).toEqual({
      permission: 'users',
      action: 'delete',
    });
  });

  it.each([
    undefined,
    42,
    '',
    'users',
    'users@',
    '@delete',
    'users@delete@all',
    'Users@delete',
    'users@de lete',
    '*@*',
    `users@${'a'.repeat(65)}`,
  ])('rejects malformed pair %p', (value) => {
    expect(parsePermissionAction(value)).toBeNull();
  });

  it('builds the canonical key', () => {
    expect(permissionKey({ permission: 'profile', action: 'read' })).toBe(
      'profile@read',
    );
  });

  it('validates individual segments', () => {
    expect(isPermissionSegment('read_self')).toBe(true);
    expect(isPermissionSegment('1read')).toBe(false);
    expect(isPermissionSegment(null)).toBe(false);
  });
});
