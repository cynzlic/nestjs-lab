import { USER_STATUSES } from '@auth/domain/entities/user.entity';
import { isSafePhotoKey } from './photo-key.policy';
import { USER_ID_MAX_LENGTH, isValidUserId } from './user-id.policy';
import {
  buildPhotoUrl,
  toPublicProfile,
  visiblePhotoKey,
  type UserProfileRecord,
} from './user-profile.policy';
import { READ_SCOPES, readScopeOf } from './user-read.policy';

describe('user id policy', () => {
  it.each(['a', 'A-z_09', 'x'.repeat(USER_ID_MAX_LENGTH)])(
    'accepts %s',
    (id) => {
      expect(isValidUserId(id)).toBe(true);
    },
  );

  it.each([
    '',
    'x'.repeat(USER_ID_MAX_LENGTH + 1),
    'a.b',
    'a/b',
    'é',
    'a b',
    '%41',
    undefined,
    42,
  ])('rejects %p', (id) => {
    expect(isValidUserId(id)).toBe(false);
  });
});

describe('read scope policy', () => {
  it('compares ids verbatim without case folding', () => {
    expect(readScopeOf('abc', 'abc')).toBe(READ_SCOPES.SELF);
    expect(readScopeOf('ABC', 'abc')).toBe(READ_SCOPES.FOREIGN);
    expect(readScopeOf('abc ', 'abc')).toBe(READ_SCOPES.FOREIGN);
  });
});

describe('photo key policy', () => {
  it.each(['a', 'photos/user-1.webp', 'a/b/c_d-e'])('accepts %s', (key) => {
    expect(isSafePhotoKey(key)).toBe(true);
  });

  it.each([
    '',
    '../etc/passwd',
    'a/../b',
    '/abs',
    'a//b',
    'a\\b',
    'a.png',
    'x'.repeat(513),
    null,
  ])('rejects %p', (key) => {
    expect(isSafePhotoKey(key)).toBe(false);
  });
});

describe('user profile policy', () => {
  const record: UserProfileRecord = {
    id: 'user_1',
    email: 'a@example.com',
    displayName: '  Ann  ',
    photoKey: 'photos/k.webp',
    status: USER_STATUSES.ACTIVE,
    createdAt: new Date('2026-01-01T00:00:00.000Z'),
    updatedAt: new Date('2026-01-02T00:00:00.000Z'),
  };

  it('builds an encoded https photo url without duplicate slashes', () => {
    expect(buildPhotoUrl('https://api.test/', 'a_b-1')).toBe(
      'https://api.test/users/a_b-1/photo',
    );
    expect(buildPhotoUrl('https://api.test', 'a b')).toBe(
      'https://api.test/users/a%20b/photo',
    );
  });

  it('maps exactly the seven public fields and keeps displayName as stored', () => {
    expect(toPublicProfile(record, 'https://api.test')).toEqual({
      id: 'user_1',
      email: 'a@example.com',
      displayName: '  Ann  ',
      photoUrl: 'https://api.test/users/user_1/photo',
      status: 'active',
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-02T00:00:00.000Z',
    });
  });

  it.each([
    [USER_STATUSES.ACTIVE, 'photos/k.webp'],
    [USER_STATUSES.PENDING, 'photos/k.webp'],
    [USER_STATUSES.BLOCKED, 'photos/k.webp'],
    [USER_STATUSES.DELETING, null],
    [USER_STATUSES.DELETED, null],
  ])('hides the photo for %s users as needed', (status, expected) => {
    expect(visiblePhotoKey({ status, photoKey: 'photos/k.webp' })).toBe(
      expected,
    );
  });

  it('returns no photo url when photo_key is null', () => {
    expect(
      toPublicProfile({ ...record, photoKey: null }, 'https://api.test')
        .photoUrl,
    ).toBeNull();
  });
});
