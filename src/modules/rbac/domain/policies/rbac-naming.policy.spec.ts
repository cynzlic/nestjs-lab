import { RbacValidationError } from '@/modules/rbac/domain/errors/rbac.errors';
import {
  assertUniqueIds,
  isRbacId,
  normalizeActionList,
  normalizeDescription,
  normalizePermissionActions,
  normalizeRbacName,
} from './rbac-naming.policy';

describe('rbac naming policy', () => {
  it('trims and lowercases names', () => {
    expect(normalizeRbacName('  Users.Admin-1_x ')).toBe('users.admin-1_x');
  });

  it.each(['', '1abc', 'a b', 'a@b', 'a'.repeat(65), 7])(
    'rejects invalid name %p',
    (value) => {
      expect(() => normalizeRbacName(value)).toThrow(RbacValidationError);
    },
  );

  it('normalizes descriptions', () => {
    expect(normalizeDescription(undefined)).toBeNull();
    expect(normalizeDescription(null)).toBeNull();
    expect(normalizeDescription('   ')).toBeNull();
    expect(normalizeDescription(' hi ')).toBe('hi');
    expect(() => normalizeDescription('x'.repeat(501))).toThrow(
      RbacValidationError,
    );
    expect(() => normalizeDescription(5)).toThrow(RbacValidationError);
  });

  it('normalizes action lists and rejects duplicates and overflow', () => {
    expect(normalizeActionList(['Write', 'read'])).toEqual(['read', 'write']);
    expect(() => normalizeActionList(['read', ' READ'])).toThrow(
      RbacValidationError,
    );
    expect(() =>
      normalizeActionList(Array.from({ length: 65 }, (_, i) => `a${i}`)),
    ).toThrow(RbacValidationError);
    expect(() => normalizePermissionActions([])).toThrow(RbacValidationError);
    expect(() => normalizePermissionActions('read')).toThrow(
      RbacValidationError,
    );
  });

  it('rejects duplicate ids', () => {
    expect(() => assertUniqueIds(['a', 'a'], 'roleIds')).toThrow(
      RbacValidationError,
    );
    expect(() => assertUniqueIds(['a', 'b'], 'roleIds')).not.toThrow();
  });

  it('accepts canonical uuids only', () => {
    expect(isRbacId('0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10')).toBe(true);
    for (const lax of [
      '{0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10}',
      '0b6c6f2e8a514a4f9d553f1c2b7a9e10',
      'urn:uuid:0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10',
      42,
    ]) {
      expect(isRbacId(lax)).toBe(false);
    }
  });
});
